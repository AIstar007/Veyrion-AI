"""Offline classifiers and replay policy. Every identifier belongs to a fictional lab."""

import math
import re
from collections import Counter


def words(text):
    return re.findall("[a-z]+", text.lower())


class Bayes:
    """Multinomial naive Bayes with a uniform prior and Laplace smoothing."""

    def __init__(self, documents):
        self.freq = {label: Counter(words(t)) for label, t in documents.items()}
        self.vocab = set().union(*self.freq.values())

    def predict(self, text):
        tokens = [w for w in words(text) if w in self.vocab]
        if not tokens:
            return "Unknown", 0
        scores = {
            label: sum(
                math.log((counts[w] + 1) / (sum(counts.values()) + len(self.vocab)))
                for w in tokens
            )
            for label, counts in self.freq.items()
        }
        best = max(scores, key=scores.get)
        return best, round(
            1 / sum(math.exp(v - scores[best]) for v in scores.values()), 3
        )


env_model = Bayes(
    {
        "Production": "prod production live stable customer release live payments public stable retail live",
        "Staging": "stage staging preview acceptance release preprod rehearsal canary uat preview acceptance",
        "Development": "dev development sandbox build debug test internal test sandbox local lab build",
    }
)
intent_model = Bayes(
    {
        "priority": "urgent prioritize first top priority highest risk critical priorities triage focus severe highest",
        "change": "changes changed new removed added since last snapshot updates different changed",
        "vendor": "supplier vendor shared dependencies services downstream impact dependency vendors providers",
        "review": "unknown uncertain unverified review review need missing owner attribution candidate incomplete verification",
        "signal": "threat intelligence signals mentions leak claims feed incident threats corroborated",
        "explain": "why explain scoring score reason evidence factors critical rating finding calculated",
    }
)
weights = dict(Severity=25, Likelihood=20, Exposure=20, Business=25, Dependency=10)
levels = ["Critical", "High", "Medium", "Low", "Review"]


def assess(c):
    # Toy advisory contract: one affected release per fictional component.
    if c["version"] is None or c["prerequisite"] is None:
        return "Unknown"
    if c["version"] != c["affected"]:
        return "Other release"
    if c["patched"]:
        return "Backport recorded"
    if not c["prerequisite"]:
        return "Prerequisite absent"
    return "Applicable"


def score(inputs, kev=False, verified=True):
    if set(inputs) != set(weights) or any(
        v is not None and not 0 <= v <= 1 for v in inputs.values()
    ):
        raise ValueError("Invalid risk inputs")
    parts = {
        k: None if inputs[k] is None else round(w * inputs[k], 3)
        for k, w in weights.items()
    }
    low = round(sum(n or 0 for n in parts.values()), 1)
    high = round(low + sum(weights[k] for k, n in parts.items() if n is None), 1)
    override = bool(verified and kev and inputs["Exposure"] == 1)
    level = (
        "Critical"
        if override
        else "Review"
        if not verified or low != high
        else "Critical"
        if low >= 80
        else "High"
        if low >= 60
        else "Medium"
        if low >= 35
        else "Low"
    )
    return dict(parts=parts, low=low, high=high, level=level, override=override)


def answer(data, question):
    query = question.lower()
    intent, prob = intent_model.predict(query)
    ref = re.search(r"\bf[- ]?(\d+)\b", query)
    abstain = (
        "I can only support questions about this replay’s findings, changes, suppliers and signals. Try “Why is F-014 critical?”",
        [],
    )
    if re.search(
        r"\b(delete|close|ignore|approve|assign|execute|exploit|password|scan|hack|weather|change status)\b",
        query,
    ):
        return abstain
    if ref:
        f = next(
            (f for f in data["findings"] if f["id"] == f"F-{int(ref[1]):03}"), None
        )
        if not f:
            return ("That finding is absent from this snapshot.", [])
        if intent == "vendor":
            return (
                f"{f['vendor']} supplies {f['component']} to {', '.join(f['services'])}.",
                [f["id"]],
            )
        if intent not in ("explain", "priority", "review", "Unknown") or (
            intent == "Unknown" and len(words(query)) > 1
        ):
            return abstain
        return (
            f"{f['id']} · {f['level']} · {f['rating']}/100. {f['reason']} {f['action']}",
            [f["id"]],
        )
    if (
        prob < 0.32
        or intent in ("Unknown", "explain")
        or re.search(r"\d|\.example", query)
    ):
        return abstain
    fs = data["findings"]
    if intent == "change":
        if not data["changes"]:
            return ("This is the first snapshot.", [])
        return (
            f"{len(data['changes'])} differences from the preceding snapshot. "
            + " ".join(x["detail"] for x in data["changes"][:3]),
            ["Changes"],
        )
    if intent == "signal":
        return (
            f"{len(data['signals'])} simulated signals. Only corroborated, current signals break score ties. Unverified mentions remain leads.",
            ["Signals"],
        )
    if intent == "vendor":
        name, paths = max(data["vendors"].items(), key=lambda x: len(x[1]))
        return (
            f"{name} has the widest recorded service footprint across {len(paths)} services, including {', '.join(paths[:3])}.",
            ["Vendors"],
        )
    group = [
        f
        for f in fs
        if f["state"] not in ("Closed", "Accepted")
        and (f["level"] == "Review" if intent == "review" else f["level"] != "Review")
    ]
    return (
        f"{len(group)} active {'uncertain cases' if intent == 'review' else 'ranked findings'}. "
        + " ".join(
            f"{f['id']} · {f['service']} · {f['level']} ({f['rating']})."
            for f in group[:3]
        ),
        [f["id"] for f in group[:3]],
    )
