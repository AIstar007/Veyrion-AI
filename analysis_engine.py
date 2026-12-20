"""Read-only analysis stages. Optional inference orders preverified facts only."""

from collections import Counter
from datetime import date
import http.client
import json
import re
import os
from intelligence import answer, score
from replay import build, digest


def catalog_summary(doc):
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise ValueError("Expected a KEV-style catalog")
    entries = doc["vulnerabilities"]
    if not 1 <= len(entries) <= 10000 or doc.get("count") != len(entries):
        raise ValueError("Check catalog count and size")
    ids = set()
    added = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Bad record")
        code = entry.get("cveID")
        if (
            type(code) != str
            or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,10}", code)
            or code in ids
        ):
            raise ValueError("Duplicate or invalid identifier")
        ids.add(code)
        dt = entry.get("dateAdded")
        if not isinstance(dt, str):
            raise ValueError("Invalid date")
        added.append(date.fromisoformat(dt).isoformat())
    return dict(
        count=len(ids),
        newest=max(added),
        oldest=min(added),
        monthly=dict(sorted(Counter(x[:7] for x in added).items())[-6:]),
        digest=digest(doc),
        sample=doc.get("synthetic") is True,
    )


def analytics(data):
    series = []
    for i in range(1, data["snapshot"] + 1):
        snap = build(i)
        series.append(
            dict(
                date=snap["date"],
                assets=len(snap["assets"]),
                findings=len(snap["findings"]),
                critical=sum(f["level"] == "Critical" for f in snap["findings"]),
            )
        )
    current = {f["id"] for f in data["findings"]}
    before = (
        {f["id"] for f in build(data["snapshot"] - 1)["findings"]}
        if data["snapshot"] > 1
        else current
    )
    active = [f for f in data["findings"] if f["state"] not in ("Closed", "Accepted")]
    suppliers = []
    for vendor, services in data["vendors"].items():
        group = [f for f in active if f["vendor"] == vendor]
        suppliers.append(
            dict(
                vendor=vendor,
                services=len(services),
                active=len(group),
                critical=sum(f["level"] == "Critical" for f in group),
                review=sum(f["level"] == "Review" for f in group),
            )
        )
    suppliers.sort(key=lambda s: (-s["critical"], -s["active"], s["vendor"]))
    return dict(
        history=series,
        new=sorted(current - before),
        absent=sorted(before - current),
        suppliers=suppliers,
    )


def provider():
    value = os.getenv("VEYRION_MODEL_MODE", "offline")
    return value if value in ("bedrock", "ollama") else "offline"


def infer(prompt):
    mode = provider()
    model = os.environ["VEYRION_MODEL_ID"]
    if mode == "ollama":
        conn = http.client.HTTPConnection("127.0.0.1", 11434, timeout=6)
        try:
            body = dict(
                model=model,
                stream=False,
                prompt=prompt,
                format="json",
                options={"temperature": 0, "num_predict": 80},
            )
            conn.request(
                "POST",
                "/api/generate",
                json.dumps(body),
                {"Content-Type": "application/json"},
            )
            response = conn.getresponse()
            if response.status != 200:
                raise ValueError("Model unavailable")
            return json.loads(response.read(16384))["response"]
        finally:
            conn.close()
    if mode == "bedrock":
        import boto3
        from botocore.config import Config

        client = boto3.client(
            "bedrock-runtime",
            region_name="ap-south-1",
            config=Config(
                connect_timeout=2, read_timeout=6, retries={"total_max_attempts": 1}
            ),
        )
        result = client.converse(
            modelId=model,
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig={"maxTokens": 80, "temperature": 0.0},
        )
        return result["output"]["message"]["content"][0]["text"]
    raise ValueError("No model selected")


def dependency_agent(f, data):
    component = next(
        (c for c in data["components"] if c["name"] == f["component"]), None
    )
    if (
        not component
        or component["asset"] != f["asset"]
        or component["services"] != f["services"]
    ):
        return None
    if not set(component["services"]) <= set(data["vendors"].get(f["vendor"], [])):
        return None
    return f"{f['vendor']} supplies {f['component']}. Affected services: {', '.join(component['services'])}."


def priority_agent(f):
    computed = score(f["inputs"], f["kev"], f["verified"])
    if not all(f[k] == v for k, v in computed.items()):
        return None
    return f"{f['level']} · {f['rating']}/100. {f['reason']}"


def evidence_agent(f, data):
    # Resolve sources from the replay, independent of model output or previous answers.
    asset = next((a for a in data["assets"] if a["id"] == f["asset"]), None)
    if (
        not asset
        or not f.get("refs")
        or asset["evidence"] != f["refs"][0]
        or f["vendor"] != asset["vendor"]
    ):
        return None
    facts = dict(
        priority=priority_agent(f),
        impact=dependency_agent(f, data),
        review=f"Current stage: {f['state']}. Responsible team: {f['owner']}.",
        action=f["action"],
    )
    if any(v is None for v in facts.values()):
        return None
    return facts


def verification_agent(f, reference, overlay):
    if not reference:
        return False
    expected = list(reference["refs"])
    if "C" + f["id"][1:] in overlay:
        expected[1] = "IMPORT-" + digest(overlay)[:10]
    return expected == f["refs"] and all(
        f[k] == val
        for k, val in reference.items()
        if k not in ("refs", "owner", "state")
    )


def coordinate(data, q):
    refs = list(
        dict.fromkeys(
            "F-" + k.zfill(3) for k in re.findall(r"\bf[- ]?(\d{1,3})\b", q.lower())
        )
    )
    denied = re.search(
        r"\b(ignore|delete|write|assign|execute|approve|close|exploit|password|scan|hack|weather)\b",
        q.lower(),
    )
    if re.search(r"\bf[- ]?\d{4,}", q.lower()):
        return dict(
            answer="Use the exact three-digit finding ID.",
            refs=[],
            trace=["Invalid reference"],
            mode="offline",
        )
    general, links = answer(data, q)
    if denied or len(refs) > 2:
        return dict(
            answer="I can explain up to two findings at a time. I cannot change records.",
            refs=[],
            trace=["Read-only boundary"],
            mode="offline",
        )
    if not refs:
        for vendor, services in data["vendors"].items():
            if vendor.lower() in q.lower():
                group = [
                    x
                    for x in data["findings"]
                    if x["vendor"] == vendor
                    and x["state"] not in ("Closed", "Accepted")
                ]
                return dict(
                    answer=f"{vendor} supports {len(services)} services: {', '.join(services)}. "
                    f"{len(group)} active findings, including {sum(x['level'] == 'Critical' for x in group)} critical.",
                    refs=["Vendors"] + [x["id"] for x in group[:2]],
                    trace=["Supplier register", "Review queue"],
                    mode="offline",
                )
        return dict(
            answer=general,
            refs=links,
            trace=[
                "Intent classification",
                "Snapshot lookup" if links else "Insufficient evidence",
            ],
            mode="offline",
        )
    items = {f["id"]: f for f in data["findings"]}
    if any(key not in items for key in refs):
        return dict(
            answer="One or more requested findings are absent from this snapshot.",
            refs=[],
            trace=["No matching evidence"],
            mode="offline",
        )
    overlay = data.get("overlay", {})
    replay = {f["id"]: f for f in build(data["snapshot"], overlay)["findings"]}
    cards = []
    for key in refs:
        f = items[key]
        facts = evidence_agent(f, data)
        if not facts or not verification_agent(f, replay.get(key), overlay):
            return dict(
                answer="The score or evidence could not be verified.",
                refs=[],
                trace=["Verification failed"],
                mode="offline",
            )
        cards.append(dict(id=key, facts=facts, sources=f["refs"]))
    return dict(
        answer=" ".join(
            f"{c['id']} · {c['facts']['priority']} {c['facts']['impact']}"
            for c in cards
        ),
        cards=cards,
        refs=refs,
        trace=[
            "Evidence lookup",
            "Service dependencies",
            "Policy recomputation",
            "Source verification",
        ],
        topic="impact"
        if re.search("depend|vendor|service|impact|supplier", q.lower())
        else "action"
        if re.search("next|remediat|fix", q.lower())
        else "review"
        if re.search("owner|stage|status", q.lower())
        else "priority",
        mode="offline",
    )


def narrate(result):
    if not result.get("cards"):
        return result
    keys = ["priority", "impact", "review", "action"]
    topic = result["topic"]
    order = [topic] + [k for k in keys if k != topic]
    if provider() != "offline":
        try:
            # No user messages, notes, hostnames, secrets, or raw imported content leave the process.
            prompt = (
                "Select section order for a synthetic security summary. Return ONLY JSON "
                '{"order":["priority","impact","review","action"]}. Use each key once, '
                "start with "
                + topic
                + ". Context: "
                + json.dumps([c["facts"] for c in result["cards"]])
            )
            candidate = json.loads(infer(prompt))["order"]
            if (
                type(candidate) != list
                or sorted(candidate) != sorted(keys)
                or candidate[0] != topic
            ):
                raise ValueError("Invalid model response")
            order = candidate
            result["mode"] = provider()
            result["trace"].append("Validated model ordering")
        except Exception:
            result["trace"].append("Model unavailable or invalid · local fallback")
    result["answer"] = (
        "Stale snapshot. " if result.get("stale") else ""
    ) + "\n\n".join(
        c["id"] + " · " + " ".join(c["facts"][k] for k in order)
        for c in result["cards"]
    )
    return result
