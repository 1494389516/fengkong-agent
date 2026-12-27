"""An approved Agent proposal becomes a draft release; people still pass every gate."""
import copy
import hashlib
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent import release_draft
from agent.compute_admission import DEFAULT_CONTRACT, SCENARIOS
from agent.control_plane import ReleaseController, digest
from agent.release_publisher import SignedBundleReader, publish
from agent.tenancy import authenticate, data_context
from agent.tools import actions
from agent.tools.policy import policy_history
from agent.tools.featurelib import FEATURE_CATALOG_VERSION

ROOT = Path(__file__).resolve().parent.parent
SCOPE = "tenant:t/app:a"
CAPACITY = {"target_qps": 10, "cpu_cores": 1, "max_utilization": 0.5,
            "max_rss_bytes": 1 << 30, "max_p99_ms": 50}


class ReleaseDraftTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.data = self.root / "data"
        self.data.mkdir()
        for path in (ROOT / "data").glob("*.json"):
            shutil.copy(path, self.data)
        for name in ("blacklist.json", "thresholds.json"):
            (self.data / name).write_text("[]")
        def row(name, permissions):
            return {"principal": name, "tenant": "t", "app": "a", "data_dir": str(self.data),
                    "source_kind": "test", "permissions": permissions, "expires_at": time.time() + 3600}
        (self.root / "auth.json").write_text(json.dumps({
            hashlib.sha256(name.encode()).hexdigest(): row(name, permissions)
            for name, permissions in (("approver", ["proposals.approve"]), ("analyst", ["cases.read"]),
                                      ("agent", ["agent.run", "proposals.approve"]))}))
        patcher = mock.patch.dict(os.environ, {
            "FK_AUTH_CONFIG": str(self.root / "auth.json"), "FK_AGENT_STATE_ROOT": str(self.root / "state"),
            "FK_DATA_DIR": str(self.data), "FK_ENV": "production", "FK_STORAGE_BACKEND": "sqlite"})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.approver = authenticate("Bearer approver")

        roles = {"drafter": ["proposer", "reviewer"], "ci": ["validator", "shadow_runner"],
                 "reviewer": ["reviewer"], "operator": ["release_controller"]}
        self.controller = ReleaseController(self.root / "journal.json", {
            hashlib.sha256(name.encode()).hexdigest(): {
                "principal": name, "roles": granted, "scopes": [SCOPE], "expires_at": time.time() + 3600}
            for name, granted in roles.items()}, strict=True, scope=SCOPE, compute_capacity=CAPACITY)
        self.base = {
            "rules": {"R001": "1"}, "features": "f1", "sdk_contract": "s1", "challenge": "c1",
            "fallback": "review", "code_digest": "code", "data_digest": "data",
            "canary_max_false_positive_delta": 0.01,
            "policy": {}, "strategy": {}, "model": {}, "graph": {},
            "feature": {"catalog_version": FEATURE_CATALOG_VERSION, "compute_contract": DEFAULT_CONTRACT},
            "list": {"records": []}, "versions": {"policy": "p1", "list": "l1"}}

    def advance(self, record, *targets):
        tokens = {"Validated": "ci", "Shadow": "ci", "Approved": "reviewer",
                  "Canary": "operator", "Active": "operator"}
        scenario = {"sample_count": 1000, "offered_qps": 20, "completed_qps": 20, "cpu_ms_per_request": 1,
                    "p99_ms": 5, "peak_rss_bytes": 1000, "timeout_rate": 0, "degraded_rate": 0,
                    "bounded_resources": True, "fallback_verified": True}
        evidence = {"scope": SCOPE, "expires_at": time.time() + 600, "sample_count": 1000,
                    "compute_performance": {"admission_digest": digest(record["compute_admission"]),
                                            "capacity_digest": digest(record["compute_capacity"]),
                                            "scenarios": {name: scenario for name in SCENARIOS}}}
        proof = {"bundle_digest": record["digest"], "passed": True, "false_positive_delta": 0,
                 "baseline_activation": record["baseline_activation"],
                 "evidence": evidence, "evidence_digest": digest(evidence)}
        for target in targets:
            record = self.controller.transition(tokens[target], record["id"], target, proof)
        return record

    GATES = ("Validated", "Shadow", "Approved", "Canary", "Active")

    def activate_base(self, **changes):
        return self.advance(self.controller.propose("drafter", dict(self.base, **changes)), *self.GATES)

    def propose(self, call, *args, **kwargs):
        with data_context(self.approver):
            result = call(*args, **kwargs)
        self.assertEqual(result["status"], "pending_confirmation", result)
        return result["action_id"]

    def approve(self, action_id):
        return release_draft.approve(self.approver, action_id)["request"]

    def blacklist(self, value="1.2.3.4"):
        return self.propose(actions.blacklist_add, "ip", value, "fraud\u2028ring", list="black")

    def test_blacklist_proposal_reaches_the_signed_bundle_only_after_every_gate(self):
        self.activate_base()
        action_id = self.blacklist()
        request = self.approve(action_id)
        with data_context(self.approver):
            self.assertEqual(actions.list_pending(), [])
        self.assertEqual(json.loads((self.data / "blacklist.json").read_text()), [])
        audit = json.loads((self.data / "audit.jsonl").read_text().strip().split("\n")[-1])
        self.assertEqual((audit["decided_by"], audit["applied_detail"]),
                         ("approver", {"release_request": request, "activated": False}))

        active = self.controller.snapshot()["active"]
        draft = self.controller.draft("drafter", request)
        self.assertEqual(draft["state"], "Proposal")
        self.assertEqual(self.controller.snapshot()["active"], active)
        self.assertEqual(self.controller.draft("drafter", request)["id"], draft["id"])
        for field in ("policy", "strategy", "model", "feature", "graph"):
            self.assertEqual(draft["bundle"][field], self.base[field])
        with self.assertRaisesRegex(ValueError, "cannot be skipped"):
            self.advance(draft, "Active")
        checked = self.advance(draft, "Validated", "Shadow")
        proof = checked["history"][-1]["proof"]
        with self.assertRaisesRegex(PermissionError, "own bundle"):
            self.controller.transition("drafter", draft["id"], "Approved", proof)
        self.advance(checked, "Approved", "Canary", "Active")

        self.publish()
        bundle = SignedBundleReader(self.root / "bundles", self.root / "key.pub").read()["bundle"]
        self.assertEqual([r["value"] for r in bundle["list"]["records"]], ["1.2.3.4"])
        self.assertEqual(bundle["versions"], {"policy": "p1", "list": "l1+" + request["request_digest"][:12]})
        self.assertEqual(bundle["source_proposal"]["approved_by"], "approver")

    def publish(self):
        if not (self.root / "key.pem").exists():
            key = Ed25519PrivateKey.generate()
            (self.root / "key.pem").write_bytes(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            (self.root / "key.pub").write_bytes(key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        publish(self.root / "journal.json", self.root / "bundles", self.root / "key.pem")

    def test_proposals_see_what_earlier_releases_changed(self):
        rows = [{"dimension": "ip", "value": "1.1.1.1", "list": "black", "reason": "x"}]
        self.activate_base(list={"records": rows}, policy={"monitor_burst_min": 10})
        self.publish()
        with mock.patch.dict(os.environ, {"FK_RUNTIME_BUNDLE_DIR": str(self.root / "bundles"),
                                          "FK_RUNTIME_PUBLIC_KEY": str(self.root / "key.pub"),
                                          "FK_RUNTIME_CACHE_DIR": str(self.root)}):
            with data_context(self.approver):
                self.assertEqual(actions.blacklist_add("ip", "1.1.1.1", "x", list="black")["status"], "already_listed")
                self.assertEqual(policy_history("monitor_burst_min")["values"], {"monitor_burst_min": 10})
            removal = self.approve(self.propose(actions.blacklist_remove, "ip", "1.1.1.1", "appeal", list="black"))
            tuning = self.approve(self.propose(actions.threshold_propose, {"monitor_burst_min": 12}, "noisy"))
        self.assertEqual(self.controller.draft("drafter", removal)["bundle"]["list"]["records"], [])
        self.assertEqual(self.controller.draft("drafter", tuning)["bundle"]["policy"], {"monitor_burst_min": 12})

    def test_threshold_proposal_is_refused_when_online_values_moved(self):
        # Monitor thresholds need no shadow backtest, which keeps this about release drafting.
        action_id = self.propose(actions.threshold_propose, {"monitor_burst_min": 10}, "too noisy")
        request = self.approve(action_id)
        self.activate_base()
        draft = self.controller.draft("drafter", request)
        self.assertEqual(draft["bundle"]["policy"], {"monitor_burst_min": 10})
        self.advance(draft, *self.GATES)
        with self.assertRaisesRegex(ValueError, "differ from the evaluated baseline"):
            self.controller.draft("drafter", request)

    def test_another_changed_threshold_also_invalidates_the_backtest(self):
        request = self.approve(self.propose(actions.threshold_propose, {"monitor_burst_min": 10}, "too noisy"))
        self.activate_base(policy={"monitor_ip_churn_min": 4})
        with self.assertRaisesRegex(ValueError, "monitor_ip_churn_min"):
            self.controller.draft("drafter", request)

    def test_threshold_hidden_by_the_active_strategy_is_refused(self):
        request = self.approve(self.propose(actions.threshold_propose, {"monitor_burst_min": 10}, "too noisy"))
        self.activate_base(strategy={"strategy_thresholds": {"monitor_burst_min": 6}})
        with self.assertRaisesRegex(ValueError, "strategy overrides"):
            self.controller.draft("drafter", request)

    def test_failed_approval_leaves_no_request_and_a_lost_file_is_recoverable(self):
        action_id = self.blacklist()
        with mock.patch.object(actions, "append_jsonl", side_effect=OSError("disk full")), \
                self.assertRaises(OSError):
            self.approve(action_id)
        self.assertFalse((self.data / "release_requests").exists())
        request = self.approve(action_id)
        shutil.rmtree(self.data / "release_requests")
        self.assertEqual(self.approve(action_id), request)
        self.assertEqual(len((self.data / "audit.jsonl").read_text().strip().split("\n")), 1)

    def test_blacklist_removal_drops_only_the_named_record(self):
        rows = [{"dimension": "ip", "value": v, "list": "black", "reason": "x"} for v in ("1.1.1.1", "2.2.2.2")]
        (self.data / "blacklist.json").write_text(json.dumps(rows))
        request = self.approve(self.propose(actions.blacklist_remove, "ip", "1.1.1.1", "appeal", list="black"))
        self.activate_base(list={"records": rows})
        self.assertEqual(self.controller.draft("drafter", request)["bundle"]["list"]["records"], rows[1:])

    def test_tampered_foreign_or_baseless_requests_are_refused(self):
        request = self.approve(self.blacklist())
        with self.assertRaisesRegex(ValueError, "active bundle required"):
            self.controller.draft("drafter", request)
        self.activate_base()
        changed = copy.deepcopy(request)
        changed["record"]["value"] = "9.9.9.9"
        with self.assertRaisesRegex(ValueError, "changed after approval"):
            self.controller.draft("drafter", changed)
        foreign = {k: v for k, v in request.items() if k != "request_digest"}
        foreign["scope"] = "tenant:other/app:a"
        foreign["request_digest"] = release_draft.digest(foreign)
        with self.assertRaises(PermissionError):
            self.controller.draft("drafter", foreign)
        with self.assertRaises(PermissionError):
            self.controller.draft("operator", request)

    def test_only_a_human_approver_can_release_and_failures_keep_the_proposal(self):
        action_id = self.blacklist()
        for token in ("analyst", "agent"):
            with self.assertRaises(PermissionError):
                release_draft.approve(authenticate("Bearer " + token), action_id)
        with data_context(self.approver):
            with self.assertRaisesRegex(ValueError, "external release controller"):
                actions.decide(action_id, True)
            unsupported = actions.mutate_pending(lambda items: items.append(
                {"action_id": 99, "kind": "model_promote", "name": "m", "version": "1"}) or 99)
            older = actions.mutate_pending(lambda items: items.append(
                {"action_id": 99, "kind": "threshold_change", "values": {"monitor_burst_min": 10}}) or 99)
        with self.assertRaisesRegex(ValueError, "unsupported release kind"):
            self.approve(unsupported)
        with self.assertRaisesRegex(ValueError, "resubmit"):
            self.approve(older)
        with self.assertRaises(PermissionError):
            release_draft.deny(authenticate("Bearer agent"), older)
        release_draft.deny(self.approver, older)
        replacement = self.propose(actions.threshold_propose, {"monitor_burst_min": 10}, "too noisy")
        with data_context(self.approver):
            self.assertEqual({a["action_id"] for a in actions.list_pending()}, {action_id, unsupported, replacement})


if __name__ == "__main__":
    unittest.main()
