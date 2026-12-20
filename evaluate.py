"""Small deterministic challenge set. Labels are manually assigned and separate from training."""

from intelligence import env_model, words, assess
from replay import build, changes
import json

CASES = {
    "Production": [
        "stable retail",
        "customer prod",
        "live release",
        "public live",
        "prod",
        "retail stable release",
        "public preview stable customer",
        "release customer",
        "blue traffic",
    ],
    "Staging": [
        "stage",
        "uat release",
        "preview canary",
        "acceptance stable rehearsal",
        "stage uat",
        "preprod preview",
        "rehearsal canary",
        "uat build preview",
        "validation area",
    ],
    "Development": [
        "dev",
        "build test",
        "dev sandbox",
        "test internal",
        "build preview sandbox",
        "lab debug",
        "local internal",
        "dev build test",
        "playground",
    ],
}
APPLICABILITY = [
    ("2.1", False, True, True),
    ("2.1", True, True, False),
    ("2.1", False, False, False),
    ("3.0", False, True, False),
    ("2.1", False, None, None),
    (None, False, True, None),
    ("2.1", True, False, False),
    ("2.1", False, True, True),
    ("3.0", True, True, False),
    ("2.1", False, True, True),
    ("3.0", False, False, False),
    (None, True, False, None),
]


def baseline(text):
    return next(
        (
            label
            for term, label in zip(
                ["prod", "dev", "stage"], ["Production", "Development", "Staging"]
            )
            if term in words(text)
        ),
        "Unknown",
    )


def classify(model):
    cases = [(label, model(x)) for label, examples in CASES.items() for x in examples]
    correct = sum(x == y for x, y in cases)
    predictions = sum(y != "Unknown" for x, y in cases)
    return dict(
        correct=correct,
        total=len(cases),
        abstentions=len(cases) - predictions,
        precision=round(correct / max(1, predictions), 3),
        recall=round(correct / len(cases), 3),
    )


def applicability(context):
    tp = fp = fn = tn = unknown = 0
    for version, fix, flag, label in APPLICABILITY:
        actual = (
            assess(
                dict(version=version, affected="2.1", patched=fix, prerequisite=flag)
            )
            if context
            else ("Applicable" if version == "2.1" else "Other release")
        )
        if label is None:
            unknown += actual == "Unknown"
            continue
        match = actual == "Applicable"
        tp += match and label
        fp += match and not label
        fn += not match and label
        tn += not match and not label
    return dict(
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        unknown_correct=unknown,
        unknown_total=3,
        precision=round(tp / max(1, tp + fp), 3),
        recall=round(tp / max(1, tp + fn), 3),
    )


def evaluate():
    return dict(
        environment={
            "rules": classify(baseline),
            "model": classify(lambda t: env_model.predict(t)[0]),
        },
        applicability={"version": applicability(False), "context": applicability(True)},
    )


if __name__ == "__main__":
    import time, statistics

    timing = []
    for i in range(50):
        start = time.perf_counter()
        data = build(3)
        data["changes"] = changes(build(2), data)
        timing.append((time.perf_counter() - start) * 1000)
    print(
        json.dumps(
            dict(
                evaluate(),
                replay_ms_median=round(statistics.median(timing), 3),
                replay_ms_p95=round(sorted(timing)[47], 3),
            ),
            indent=2,
        )
    )
