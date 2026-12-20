import copy
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import analysis_engine as engine
import app
from replay import build


class Assistant(unittest.TestCase):
    def setUp(self):
        self.data = build(3)
        self.mode = patch.dict(os.environ, VEYRION_MODEL_MODE="offline")
        self.mode.start()
        self.addCleanup(self.mode.stop)

    def test_comparison(self):
        out = engine.narrate(engine.coordinate(self.data, "Compare F-014 and F-031"))
        self.assertEqual(out["refs"], ["F-014", "F-031"])
        self.assertIn("76.5", out["answer"])
        self.assertIn("70.2", out["answer"])
        self.assertIn("Transfers", out["answer"])

    def test_guard(self):
        for q in [
            "F-014 F-031 F-022",
            "F-999",
            "F-014 delete",
            "F-00014",
            "F-014 and F-999",
        ]:
            self.assertFalse(engine.coordinate(self.data, q)["refs"])

    def test_vendor(self):
        result = engine.coordinate(
            self.data, "Which services does Orchid Cloud support?"
        )
        self.assertIn("Orchid Cloud", result["answer"])
        self.assertIn("F-014", result["refs"])

    def test_bad_evidence(self):
        for key, value in [
            ("rating", "99.9"),
            ("refs", []),
            ("refs", ["bad"]),
            ("reason", "invented"),
            ("services", []),
            ("low", 0),
        ]:
            data = copy.deepcopy(self.data)
            data["findings"][0][key] = value
            self.assertFalse(engine.coordinate(data, "Why F-014?")["refs"])

    def test_model_only_selects_permitted_fields(self):
        selected = ["impact", "review", "action", "priority"]
        with (
            patch.dict(os.environ, VEYRION_MODEL_MODE="ollama"),
            patch.object(
                engine, "infer", return_value=json.dumps({"order": selected})
            ) as provider,
        ):
            result = engine.narrate(
                engine.coordinate(
                    self.data, "What services depend on F-014? private-note-42"
                )
            )
            self.assertEqual(result["mode"], "ollama")
            self.assertNotIn("private-note", provider.call_args.args[0])
            self.assertIn("76.5", result["answer"])
            self.assertEqual(provider.call_count, 1)

    def test_bad_model_fallback(self):
        for value in ["not JSON", '{"order":["invented"]}', '{"order":null}']:
            with (
                patch.dict(os.environ, VEYRION_MODEL_MODE="bedrock"),
                patch.object(engine, "infer", return_value=value),
            ):
                out = engine.narrate(engine.coordinate(self.data, "F-014"))
                self.assertEqual(out["mode"], "offline")
                self.assertIn("76.5", out["answer"])
                self.assertNotIn("invented", out["answer"])

    def test_timeout(self):
        with (
            patch.dict(os.environ, VEYRION_MODEL_MODE="ollama"),
            patch.object(engine, "infer", side_effect=TimeoutError()),
        ):
            out = engine.narrate(engine.coordinate(self.data, "Why F-014?"))
            self.assertIn("fallback", out["trace"][-1])

    def test_history(self):
        before = engine.analytics(self.data)
        after = engine.analytics(build(3, {"C-014": "3.0"}))
        self.assertIn("F-014", before["new"])
        self.assertNotIn("F-014", after["new"])
        self.assertEqual(before["history"], after["history"])


class Catalog(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((app.BASE / "samples/catalog.json").read_text())
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        db = patch.object(app, "DB", Path(td.name) / "demo.sqlite")
        db.start()
        self.addCleanup(db.stop)
        app.init()

    def test_stored_aggregate(self):
        previous = build(3)["findings"][0]
        with sqlite3.connect(app.DB) as db:
            status, data = app.process(
                db, "Analyst", "catalog", dict(revision=0, document=self.doc)
            )
            self.assertEqual(status, 200)
            self.assertEqual(data["catalog"]["count"], 3)
            self.assertEqual(data["findings"][0]["proof"], previous["proof"])
            self.assertNotIn("CVE-2099", json.dumps(data))
            self.assertEqual(
                app.process(db, "Analyst", "catalog", dict(revision=1, document={}))[0],
                400,
            )
            self.assertEqual(
                app.process(
                    db, "Viewer", "catalog", dict(revision=1, document=self.doc)
                )[0],
                403,
            )
            self.assertEqual(
                app.process(db, "Viewer", "state", {})[1]["catalog"], data["catalog"]
            )

    def test_validation(self):
        for key, value in [
            ("cveID", "wrong"),
            ("dateAdded", "2026-02-30"),
            ("cveID", "CVE-2099-90002"),
        ]:
            doc = copy.deepcopy(self.doc)
            doc["vulnerabilities"][0][key] = value
            with self.assertRaises(ValueError):
                engine.catalog_summary(doc)


class ProviderContract(unittest.TestCase):
    def test_ollama_contract(self):
        from unittest.mock import MagicMock

        response = MagicMock(status=200)
        response.read.return_value = b'{"response":"sample"}'
        with (
            patch.dict(
                os.environ, VEYRION_MODEL_MODE="ollama", VEYRION_MODEL_ID="fixture"
            ),
            patch("analysis_engine.http.client.HTTPConnection") as local,
        ):
            local.return_value.getresponse.return_value = response
            self.assertEqual(engine.infer("demo"), "sample")
            local.assert_called_once_with("127.0.0.1", 11434, timeout=6)
            local.return_value.close.assert_called_once()

    def test_bedrock_contract(self):
        try:
            import boto3
            from botocore.stub import Stubber
        except ImportError:
            self.skipTest("Optional AWS SDK not installed")
        client = boto3.client(
            "bedrock-runtime",
            region_name="ap-south-1",
            aws_access_key_id="test",
            aws_secret_access_key="test",
        )
        with (
            Stubber(client) as stub,
            patch.dict(
                os.environ, VEYRION_MODEL_MODE="bedrock", VEYRION_MODEL_ID="test-model"
            ),
            patch.object(boto3, "client", return_value=client),
        ):
            stub.add_response(
                "converse",
                {
                    "output": {
                        "message": {
                            "role": "assistant",
                            "content": [{"text": "demo result"}],
                        }
                    },
                    "stopReason": "end_turn",
                    "usage": {"inputTokens": 1, "outputTokens": 1, "totalTokens": 2},
                    "metrics": {"latencyMs": 1},
                },
                {
                    "modelId": "test-model",
                    "messages": [{"role": "user", "content": [{"text": "demo"}]}],
                    "inferenceConfig": {"maxTokens": 80, "temperature": 0.0},
                },
            )
            self.assertEqual(engine.infer("demo"), "demo result")
            stub.assert_no_pending_responses()
