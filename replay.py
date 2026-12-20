"""Synthetic snapshots, evidence lineage and restricted SBOM inputs."""

from hashlib import sha256
import json
from intelligence import env_model, assess, score, levels

SERVICES = [
    "Payments",
    "Cards",
    "Mobile banking",
    "Deposits",
    "Onboarding",
    "Loans",
    "Rewards",
    "Transfers",
    "Statements",
    "Support",
    "Identity",
    "Treasury",
]
VENDORS = [
    "Orchid Cloud",
    "Aster Systems",
    "Cirrus Works",
    "Slate Labs",
    "Finch Digital",
    "Tide Networks",
    "Cedar Data",
    "Lumen Bridge",
]
KINDS = ["REST", "Website", "GraphQL", "SOAP", "SaaS"]
DATES = ["2026-12-15", "2026-12-16", "2026-12-17"]
NAMES = [
    "Relay",
    "Ledger",
    "Stream",
    "Atlas",
    "Connect",
    "Bridge",
    "Mesh",
    "Token",
    "Cache",
    "Queue",
    "Forms",
    "Sync",
]
TEAMS = ["Digital channels", "Platform", "Core banking", "Identity"]
ENV = [
    "live customer stable",
    "preview acceptance",
    "sandbox test",
    "prod retail",
    "stage rehearsal",
    "dev build",
]
ROOT = "harbor.example"
POLICY = "VR-1.0"


def digest(item):
    return sha256(json.dumps(item, sort_keys=True).encode()).hexdigest()


def observations(n):
    for i in range(1, 61):
        if (i == 22 and n < 3) or (i == 57 and n == 1):
            continue
        j = i - 1
        labels = ENV[j % 6]
        vendor = VENDORS[j % 8]
        if i == 14:
            vendor = "Orchid Cloud" if n >= 2 else "Slate Labs"
        if i == 9 and n == 3:
            labels = "live stable"
        service = SERVICES[j % 12] if i != 14 else "Payments"
        yield dict(
            id=f"A-{i:03}",
            host=f"{service.split()[0].lower()}-{i:02}.{ROOT}",
            service=service,
            kind=KINDS[j % 5],
            vendor=vendor,
            owner=TEAMS[j % 4] if i != 22 else "Unverified",
            labels=labels,
            evidence=f"OBS-{n}-{i:03}",
            ip=f"192.0.2.{i}",
            certificate=f"CERT-{j // 4 + 1:02}",
            hosting=["Private cloud", "Managed edge", "Hosted SaaS"][j % 3],
            auth=["Session", "Federated", "Token"][j % 3],
            api="v2" if j % 5 in (0, 2, 3) else "—",
            source=["Certificate record", "Service register", "DNS record"][j % 3],
        )
    if n == 1:
        yield dict(
            next(observations(3)),
            id="A-061",
            host="legacy.harbor.example",
            evidence="OBS-1-061",
            ip="192.0.2.61",
        )


def recorded_feed(n):
    """Mix duplicate and out-of-scope controls into a closed lab feed."""
    for row in observations(n):
        yield row
        if row["id"] in ("A-001", "A-014", "A-035"):
            yield dict(row, host=row["host"].upper() + ".")
    yield {"id": "OUTSIDE", "host": "harbor.example.invalid"}


def normalize(rows):
    allowed = {a["host"]: a["id"] for s in (1, 2, 3) for a in observations(s)}
    assets = {}
    duplicates = excluded = 0
    for row in rows:
        host = row["host"].lower().rstrip(".")
        if allowed.get(host) != row["id"]:
            excluded += 1
            continue
        a = dict(row, host=host)
        if a["id"] in assets:
            if digest(a) != assets[a["id"]]["hash"]:
                raise ValueError("Conflicting fixture identities")
            duplicates += 1
            continue
        env, conf = env_model.predict(a["labels"])
        assets[a["id"]] = {**a, "env": env, "confidence": conf, "hash": digest(a)}
    return assets, dict(duplicates=duplicates, excluded=excluded, unique=len(assets))


def components(n):
    for i in range(1, 151):
        version = "2.1" if i <= 31 and i != 30 else "3.0"
        if i == 14 and n < 3 or i == 31 and n == 1:
            version = "3.0"
        if i == 19:
            version = None
        yield dict(
            id=f"C-{i:03}",
            name=NAMES[(i - 1) % 12] + f" {i:02}",
            version=version,
            affected="2.1",
            patched=i in (6, 28),
            prerequisite=i != 13,
            asset=f"A-{(i - 1) % 60 + 1:03}",
            license="Review" if i % 17 == 0 else "Approved",
            relation="Transitive" if i % 2 == 0 else "Direct",
        )


def sbom(doc):
    if type(doc) != dict:
        raise ValueError("Expected a JSON object")
    if doc.get("bomFormat") == "CycloneDX" and doc.get("specVersion") == "1.5":
        rows, field = doc.get("components"), "version"
    elif doc.get("spdxVersion") == "SPDX-2.3":
        rows, field = doc.get("packages"), "versionInfo"
    else:
        raise ValueError("Use the included CycloneDX 1.5 or SPDX 2.3 lab format")
    if type(rows) != list or not 1 <= len(rows) <= 150:
        raise ValueError("Expected 1–150 components")
    allowed = {c["name"]: c["id"] for c in components(3)}
    result = {}
    for row in rows:
        if (
            type(row) != dict
            or type(row.get("name")) != str
            or row["name"] not in allowed
        ):
            raise ValueError("Outside the authorized component catalog")
        key = allowed[row["name"]]
        if key in result or field not in row or row[field] not in ("2.1", "3.0", None):
            raise ValueError("Duplicate or invalid lab release")
        result[key] = row[field]
    return result


def build(n, patch=None):
    assets, ingestion = normalize(recorded_feed(n))
    inventory = []
    vendors = {v: set() for v in VENDORS}
    for a in assets.values():
        vendors[a["vendor"]].add(a["service"])
    signals = []
    findings = []
    for c in components(n):
        a = assets.get(c["asset"])
        if not a:
            continue
        i = int(c["id"][2:])
        if patch and c["id"] in patch:
            c["version"] = patch[c["id"]]
        c.update(status=assess(c), vendor=a["vendor"], service=a["service"])
        services = list(
            dict.fromkeys(
                [a["service"]]
                + ([SERVICES[i % 12], SERVICES[(i + 1) % 12]] if i % 2 == 0 else [])
            )
        )
        if i == 14:
            services = ["Payments", "Cards", "Transfers"]
        c["services"] = services
        vendors[a["vendor"]].update(services)
        inventory.append(c)
        if c["status"] not in ("Applicable", "Unknown"):
            continue
        verified = c["status"] == "Applicable" and a["owner"] != "Unverified"
        values = [
            (3 + i * 7 % 8) / 10,
            round((i * 17 % 95) / 100, 2),
            [0.15, 1, 0.55][i % 3],
            [0.25, 0.65, 0.95, 0.8][i % 4],
            len(services) / 5,
        ]
        if i == 14:
            values = [0.9, 0.4, 1, 0.8, 0.6]
        if i == 31:
            values = [0.8, 0.35, 1, 0.85, 0.2]
        if i == 4:
            values[1] = None
        if i == 12:
            values = [0.2, 0.1, 0.2, 0.3, 0.2]
        kev = i in (14, 25)
        inputs = dict(
            zip(
                ["Severity", "Likelihood", "Exposure", "Business", "Dependency"], values
            )
        )
        result = score(inputs, kev, verified)
        rating = (
            str(result["low"])
            if result["low"] == result["high"]
            else f"{result['low']}–{result['high']}"
        )
        reason = (
            "A simulated known-exploited flag and confirmed public exposure override the numeric band."
            if result["override"]
            else "Ownership is unverified."
            if i == 22
            else "Version evidence is missing."
            if not verified
            else "Likelihood is unavailable. The interval covers all possible values."
            if values[1] is None
            else f"Release 2.1 matches the lab advisory. {len(services)} service(s) depend on it."
        )
        action = (
            "Request the missing evidence before assigning priority."
            if result["level"] == "Review"
            else "Ask the owner to validate release 3.0 in staging, then attach verification evidence."
        )
        hint = i in (14, 7, 25)
        refs = [a["evidence"], f"BOM-{n}-{i:03}", f"SIM-{i:03}"]
        if hint:
            refs.append(f"INT-{i:03}")
            signals.append(
                dict(
                    id=refs[-1],
                    title="Supplier bulletin" if i != 7 else "Unverified leak mention",
                    vendor=a["vendor"],
                    source="Lab · advisory desk" if i != 7 else "Lab · redacted tip",
                    date=DATES[n - 1] if i != 7 else "2026-11-20",
                    confidence=0.94 if i != 7 else 0.38,
                    status="Corroborated" if i != 7 else "Stale lead",
                    finding=f"F-{i:03}",
                )
            )
        findings.append(
            dict(
                **result,
                verified=verified,
                id=f"F-{i:03}",
                asset=a["id"],
                component=c["name"],
                service=a["service"],
                vendor=a["vendor"],
                services=services,
                owner=a["owner"],
                state="Open",
                refs=refs,
                inputs=inputs,
                kev=kev,
                signal=hint and i != 7,
                reason=reason,
                action=action,
                rating=rating,
                proof=digest(
                    [
                        {k: v for k, v in a.items() if k not in ("hash", "evidence")},
                        c,
                        inputs,
                        kev,
                        services,
                        POLICY,
                    ]
                ),
                relation=c["relation"],
            )
        )
    findings.sort(
        key=lambda f: (
            levels.index(f["level"]),
            not f["override"],
            -f["low"],
            not f["signal"],
            f["id"],
        )
    )
    return dict(
        ingestion=ingestion,
        snapshot=n,
        date=DATES[n - 1],
        assets=list(assets.values()),
        components=inventory,
        vendors={k: sorted(v) for k, v in vendors.items()},
        findings=findings,
        signals=signals,
        policy=POLICY,
    )


def changes(previous, now):
    out = []
    for key, fields in [("assets", ["vendor", "labels"]), ("components", ["version"])]:
        old = {x["id"]: x for x in previous[key]}
        new = {x["id"]: x for x in now[key]}
        for uid in sorted(set(old) | set(new)):
            item = new.get(uid) or old[uid]
            name = item.get("host", item.get("name"))
            if uid not in old or uid not in new:
                kind = "Added" if uid in new else "Removed"
                out.append(dict(id=uid, kind=kind, detail=f"{kind} {name}."))
            else:
                for field in fields:
                    if old[uid][field] != item[field]:
                        out.append(
                            dict(
                                id=uid,
                                kind="Changed",
                                detail=f"{name} · {field} changed from {old[uid][field]} to {item[field]}.",
                            )
                        )
    return out
