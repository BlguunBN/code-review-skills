"""V5 D2 adapter tests: packet delivery, identity binding, reusable V5 steps."""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "code-quality-gate" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import model_adapter
import providers
import review_findings
import scanners

FINDING = {"rule": "x-rule", "path": "src/a.ts", "title": "t", "severity": "high"}


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _sha(packet):
    return hashlib.sha256(_canonical(packet).encode("utf-8")).hexdigest()


def make_packet():
    return {"version": 1, "plan_id": "plan-1", "snapshot_id": "snap-1", "mode": "DEEP",
            "signals": ["tenant"], "graph_status": "unavailable", "graph_version": None,
            "inventory_sha256": "inv", "anchors": [], "edges": [], "excerpts": [], "omissions": []}


def make_job(**overrides):
    base = {"job_id": "job-1", "role": "primary", "kind": "local", "provider": "local",
            "model": "m1", "effort": "high", "level": "test", "consent": True, "remote": False,
            "policy": {}, "max_tokens": 1000, "timeout_seconds": 30, "attempts": 0}
    base.update(overrides)
    return base


def ok_parsed(packet, **overrides):
    base = {"job_id": "job-1", "plan_id": packet["plan_id"], "snapshot_id": packet["snapshot_id"],
            "packet_sha256": _sha(packet), "status": "passed", "findings": [dict(FINDING)],
            "coverage_paths": ["src/a.ts"], "usage": {"prompt_tokens": 3, "completion_tokens": 2}}
    base.update(overrides)
    return base


def envelope(parsed, **meta_overrides):
    meta = {"provider": "prov", "model": "m1", "session_id": "sess-1",
            "revision": "rev-1", "execution_receipt": "receipt-1"}
    meta.update(meta_overrides)
    return {"data": json.dumps(parsed), "meta": meta}


class RecordingTransport:
    def __init__(self, parsed=None, packet=None, error=None):
        self.calls = []
        self.parsed = parsed
        self.packet = packet
        self.error = error

    def __call__(self, raw, kind, timeout):
        self.calls.append((raw, kind, timeout))
        if self.error is not None:
            raise self.error
        return envelope(self.parsed)


class RequestDenialTests(unittest.TestCase):

    def test_decisive_api_without_remote_denied_before_transport(self):
        packet = make_packet()
        job = make_job(kind="api", remote=False)
        transport = RecordingTransport(ok_parsed(packet), packet)
        with self.assertRaises(ValueError):
            model_adapter.invoke(job, packet, transport)
        self.assertEqual(job["attempts"], 0)
        self.assertEqual(transport.calls, [])

    def test_request_does_not_increment_attempts(self):
        packet = make_packet()
        job = make_job()
        raw = model_adapter.request(job, packet)
        self.assertEqual(job["attempts"], 0)
        payload = json.loads(raw)
        self.assertEqual(payload["job_id"], "job-1")
        self.assertEqual(payload["packet_sha256"], _sha(packet))
        self.assertEqual(payload["plan_id"], "plan-1")

    def test_consent_false_denied(self):
        packet = make_packet()
        job = make_job(consent=False)
        transport = RecordingTransport(ok_parsed(packet), packet)
        with self.assertRaises(ValueError):
            model_adapter.invoke(job, packet, transport)
        self.assertEqual(job["attempts"], 0)
        self.assertEqual(transport.calls, [])

    def test_level_read_denied(self):
        packet = make_packet()
        job = make_job(level="read")
        with self.assertRaises(ValueError):
            model_adapter.request(job, packet)

    def test_remote_api_without_destination_denied(self):
        packet = make_packet()
        job = make_job(kind="api", remote=True, destination=None)
        with self.assertRaises(ValueError):
            model_adapter.request(job, packet)

    def test_remote_api_destination_not_export_approved_denied(self):
        packet = make_packet()
        job = make_job(kind="api", remote=True, destination="https://api.example", policy={})
        with self.assertRaises(ValueError):
            model_adapter.request(job, packet)

    def test_remote_api_export_approved_allowed(self):
        packet = make_packet()
        job = make_job(kind="api", remote=True, destination="https://api.example",
                       policy={"export": ["https://api.example"]})
        transport = RecordingTransport(ok_parsed(packet), packet)
        result = model_adapter.invoke(job, packet, transport)
        self.assertEqual(job["attempts"], 1)
        self.assertEqual(result["provider"], "prov")
        self.assertEqual(result["model"], "m1")
        self.assertEqual(result["session_id"], "sess-1")
        self.assertEqual(result["usage"], {"prompt_tokens": 3, "completion_tokens": 2})

    def test_huge_int_ceiling_rejected_without_overflow(self):
        job = make_job(max_tokens=10 ** 400)
        with self.assertRaises(ValueError):
            model_adapter.request(job, make_packet())
        self.assertEqual(job["attempts"], 0)


class InvokeBindingTests(unittest.TestCase):

    def test_cli_success_missing_usage_unknown(self):
        packet = make_packet()
        parsed = ok_parsed(packet)
        del parsed["usage"]
        job = make_job(kind="cli")
        result = model_adapter.invoke(job, packet, RecordingTransport(parsed, packet))
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["usage"], {"prompt_tokens": None, "completion_tokens": None})
        self.assertEqual(len(result["findings"]), 1)

    def test_malformed_json_rejected_after_one_attempt(self):
        packet = make_packet()
        job = make_job()

        def transport(raw, kind, timeout):
            return {"data": "{bad json", "meta": {"provider": "p", "model": "m", "session_id": "s"}}

        with self.assertRaises(ValueError):
            model_adapter.invoke(job, packet, transport)
        self.assertEqual(job["attempts"], 1)

    def test_duplicate_keys_rejected(self):
        packet = make_packet()
        job = make_job()

        def transport(raw, kind, timeout):
            return {"data": '{"a": 1, "a": 2}', "meta": {"provider": "p", "model": "m", "session_id": "s"}}

        with self.assertRaises(ValueError):
            model_adapter.invoke(job, packet, transport)
        self.assertEqual(job["attempts"], 1)

    def test_identity_mismatch_rejected(self):
        packet = make_packet()
        job = make_job()
        transport = RecordingTransport(ok_parsed(packet, plan_id="other-plan"), packet)
        with self.assertRaises(ValueError):
            model_adapter.invoke(job, packet, transport)

    def test_meta_requires_revision_and_receipt_and_rejects_body_impersonation(self):
        packet = make_packet()
        job = make_job()
        for field in ("revision", "execution_receipt"):
            def transport(raw, kind, timeout, field=field):
                return envelope(ok_parsed(packet), **{field: ""})
            with self.subTest(field=field), self.assertRaises(ValueError):
                model_adapter.invoke(job, packet, transport)
        def impersonate(raw, kind, timeout):
            return envelope(ok_parsed(packet, model="other-model"))
        with self.assertRaises(ValueError):
            model_adapter.invoke(job, packet, impersonate)

    def test_meta_missing_session_rejected(self):
        packet = make_packet()
        job = make_job()

        def transport(raw, kind, timeout):
            return envelope(ok_parsed(packet), session_id="")

        with self.assertRaises(ValueError):
            model_adapter.invoke(job, packet, transport)

    def test_partial_preserves_findings_clears_coverage(self):
        packet = make_packet()
        job = make_job()
        transport = RecordingTransport(ok_parsed(packet, partial=True), packet)
        result = model_adapter.invoke(job, packet, transport)
        self.assertTrue(result["partial"])
        self.assertEqual(result["coverage_paths"], [])
        self.assertEqual(len(result["findings"]), 1)

    def test_timeout_structured_single_attempt(self):
        packet = make_packet()
        job = make_job()
        transport = RecordingTransport(error=TimeoutError("slow"))
        result = model_adapter.invoke(job, packet, transport)
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error"], "timeout")
        self.assertEqual(result["attempts"], 1)
        self.assertEqual(len(transport.calls), 1)

    def test_permission_error_unavailable_auth(self):
        packet = make_packet()
        job = make_job()
        transport = RecordingTransport(error=PermissionError("denied"))
        result = model_adapter.invoke(job, packet, transport)
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["error"], "unavailable-auth")
        self.assertEqual(result["attempts"], 1)


class ParseV5Tests(unittest.TestCase):

    def test_parse_v5_roundtrip(self):
        packet = make_packet()
        parsed = ok_parsed(packet)
        with tempfile.TemporaryDirectory() as tmp:
            found = model_adapter.parse_v5(parsed, Path(tmp))
            self.assertEqual(len(found), 1)
            self.assertTrue(found[0]["rule"].endswith("x-rule"))
            found2 = review_findings.PARSERS["review-v5"](parsed, Path(tmp))
            self.assertEqual(len(found2), 1)
            self.assertTrue(found2[0]["rule"].endswith("x-rule"))


class StepReusableBindingTests(unittest.TestCase):

    def test_v5_binding_exact_match_only(self):
        packet = make_packet()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "a.ts").write_text("x\n", encoding="utf-8")
            raw_dir = root / "raw"
            raw_dir.mkdir()
            binding = {"role": "primary", "model": "m1", "model_revision": "m1",
                       "prompt_sha256": "p" * 64, "approval_id": "consent",
                       "provider": "prov", "session_id": "sess-1"}
            ctx = {"repo": root, "source": root, "run_dir": root, "raw_dir": raw_dir,
                   "plan": {"plan_id": "plan-1", "snapshot_id": "snap-1", "paths": ["src/a.ts"],
                            "snapshot": {"base": "b", "head": "h"}},
                   "versions": {"review-v5": "m1"}, "config": {},
                   "config_sha256": "c" * 64, "implementation_sha256": "d" * 64,
                   "packet_sha256": _sha(packet), "v5_binding": dict(binding)}
            raw_file = raw_dir / "primary.json"
            raw_file.write_text(json.dumps(ok_parsed(packet)), encoding="utf-8")
            step = scanners.Step("review:primary", "review-v5", "m1")
            scanners.bind_step(step, "review-v5", ctx)
            step.data["findings"] = review_findings.parse_v5(ok_parsed(packet), root)
            step.data["outcome"] = "findings"
            step.data["exit_code"] = 0
            stored = scanners.store_step(step, root, [raw_file])
            self.assertEqual(stored["v5_binding"]["provider"], "prov")
            self.assertTrue(scanners.step_reusable(stored, ctx))
            other = dict(ctx)
            other["v5_binding"] = {**binding, "role": "boundary"}
            self.assertFalse(scanners.step_reusable(stored, other))


class RunV5ReviewTests(unittest.TestCase):

    def _ctx(self, root, packet):
        (root / "src").mkdir(exist_ok=True)
        (root / "src" / "a.ts").write_text("x\n", encoding="utf-8")
        raw_dir = root / "raw"
        raw_dir.mkdir(exist_ok=True)
        return {"repo": root, "source": root, "run_dir": root, "raw_dir": raw_dir,
                "plan": {"plan_id": "plan-1", "snapshot_id": "snap-1", "paths": ["src/a.ts"],
                         "snapshot": {"base": "b", "head": "h"}},
                "versions": {}, "config": {}, "config_sha256": "c" * 64,
                "implementation_sha256": "d" * 64, "packet_sha256": _sha(packet)}

    def test_run_v5_review_delivered_with_findings(self):
        packet = make_packet()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = self._ctx(root, packet)
            transport = RecordingTransport(ok_parsed(packet), packet)
            with mock.patch.object(providers, "disposable_copy", return_value=root), \
                    mock.patch.object(providers, "discard_copy", return_value=None), \
                    mock.patch.object(providers._workspace, "verify_workspace", return_value=None):
                step = providers.run_v5_review(make_job(), ctx, transport, packet)
            self.assertEqual(step["outcome"], "findings")
            self.assertEqual(step["context_delivery"], "delivered")
            self.assertEqual(step["v5_binding"]["provider"], "prov")
            self.assertEqual(step["v5_binding"]["session_id"], "sess-1")
            refs = sorted(a["reference"] for a in step["artifacts"])
            self.assertEqual(len(refs), 2)
            self.assertTrue(any(r.endswith(".log") for r in refs))
            self.assertTrue(any(r.endswith(".json") for r in refs))

    def test_run_v5_review_denial_error_step_no_transport(self):
        packet = make_packet()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = self._ctx(root, packet)
            transport = RecordingTransport(ok_parsed(packet), packet)
            step = providers.run_v5_review(make_job(consent=False), ctx, transport, packet)
            self.assertEqual(step["outcome"], "error")
            self.assertIn("adapter denied", step["status_note"])
            self.assertEqual(transport.calls, [])


class Round1FixTests(unittest.TestCase):

    def test_job_level_cannot_be_overridden_by_policy(self):
        packet = make_packet()
        for level in ("bogus", "read"):
            with self.subTest(level=level):
                job = make_job(level=level, policy={"level": "test"})
                with self.assertRaises(ValueError):
                    model_adapter.request(job, packet)
                self.assertEqual(job["attempts"], 0)

    def test_api_broker_remote_false_denied(self):
        job = make_job(kind="api-broker", remote=False)
        seen = []
        with self.assertRaises(ValueError):
            model_adapter.invoke(job, make_packet(), lambda *a: seen.append(a))
        self.assertEqual(job["attempts"], 0)
        self.assertEqual(seen, [])

    def test_declared_packet_sha_mismatch_denied(self):
        packet = make_packet()
        packet["packet_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            model_adapter.request(make_job(), packet)

    def test_response_snapshot_and_sha_mismatch_rejected(self):
        packet = make_packet()
        for overrides in ({"snapshot_id": "wrong"}, {"packet_sha256": "0" * 64}):
            with self.subTest(overrides=overrides):
                job = make_job()
                with self.assertRaises(ValueError):
                    model_adapter.invoke(job, packet, lambda *a: envelope(ok_parsed(packet, **overrides)))
                self.assertEqual(job["attempts"], 1)

    def test_oserror_transport_structured(self):
        def transport(*args):
            raise OSError("bridge down")
        result = model_adapter.invoke(make_job(), make_packet(), transport)
        self.assertEqual(result["status"], "error")
        self.assertIn("transport-error", result["error"])
        self.assertEqual(result["attempts"], 1)

    def test_bool_and_huge_timeout_ceilings_rejected(self):
        for overrides in ({"max_tokens": True}, {"timeout_seconds": float("inf")}, {"timeout_seconds": 10 ** 9}):
            with self.subTest(overrides=overrides):
                with self.assertRaises(ValueError):
                    model_adapter.request(make_job(**overrides), make_packet())

    def test_usage_negative_rejected(self):
        packet = make_packet()
        parsed = ok_parsed(packet, usage={"prompt_tokens": -1, "completion_tokens": 2})
        with self.assertRaises(ValueError):
            model_adapter.invoke(make_job(), packet, lambda *a: envelope(parsed))

    def test_role_traversal_denied_before_transport(self):
        job = make_job(role="../evilrole")
        seen = []
        with self.assertRaises(ValueError):
            model_adapter.invoke(job, make_packet(), lambda *a: seen.append(a))
        self.assertEqual(job["attempts"], 0)
        self.assertEqual(seen, [])

    def test_scope_mismatch_clears_coverage(self):
        packet = make_packet()
        helper = RunV5ReviewTests()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = helper._ctx(root, packet)

            def transport(*args):
                return envelope(ok_parsed(packet, base="WRONG"))
            with mock.patch.object(providers, "disposable_copy", return_value=root), \
                    mock.patch.object(providers, "discard_copy", return_value=None), \
                    mock.patch.object(providers._workspace, "verify_workspace", return_value=None):
                step = providers.run_v5_review(make_job(), ctx, transport, packet)
        self.assertEqual(step["outcome"], "error")
        self.assertEqual(step["coverage_paths"], [])


if __name__ == "__main__":
    unittest.main()
