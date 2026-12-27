"""The queue worker runs each current case, retries within limits, then hands over to a human."""
import hashlib
import json
import os
import re
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from agent import case_review, investigation_worker, investigations
from agent.core import Agent
from agent.run_ledger import AmbiguousExternalCall
from agent.tenancy import authenticate


class InvestigationQueueTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "data").mkdir()
        registry = {}
        for name, permissions in (("worker", ["cases.run", "cases.read"]),
                                  ("reviewer", ["cases.read", "cases.review"])):
            registry[hashlib.sha256(name.encode()).hexdigest()] = {
                "principal": name, "tenant": "t", "app": "a", "data_dir": str(root / "data"),
                "source_kind": "test", "permissions": permissions, "expires_at": time.time() + 3600,
                "tools": ["feature_stats", "get_event_evidence"]}
        (root / "auth.json").write_text(json.dumps(registry))
        patcher = mock.patch.dict(os.environ, {
            "FK_AUTH_CONFIG": str(root / "auth.json"), "FK_AGENT_STATE_ROOT": str(root / "state"),
            "FK_DATA_DIR": str(root / "data"), "FK_STORAGE_BACKEND": "sqlite"})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.worker = authenticate("Bearer worker")
        self.reviewer = authenticate("Bearer reviewer")

    def db(self):
        from agent.tenancy import data_context
        with data_context(self.worker):
            db = investigations._db()
        self.addCleanup(db.close)
        return db

    def add(self, task_id, status="queued", *, current=True, starts=(), lease=0, result=None):
        db = self.db()
        case_id = "case-" + task_id
        db.execute("INSERT INTO cases(case_id,tenant,app,entity,bucket,body) VALUES(?,?,?,?,?,?)",
                   (case_id, "t", "a", task_id, 0, json.dumps({
                       "case_id": case_id, "task_id": task_id if current else "newer",
                       "entity_ref": task_id, "current_revision": 1})))
        db.execute("INSERT INTO investigation_tasks VALUES(?,?,?,?,?,?,?)",
                   (task_id, case_id, json.dumps({"case_id": case_id, "revision": 1, "snapshot_id": "s-" + task_id}),
                    status, json.dumps(result) if result else None, lease, None))
        for number, started in enumerate(starts, 1):
            db.execute("INSERT INTO investigation_runs VALUES(?,?,?,?,?,?,?,?)",
                       ("%s-%d" % (task_id, number), task_id, number, number, "tok", started, started + 300, "failed"))
        db.commit()

    def task(self, task_id):
        status, result = self.db().execute(
            "SELECT status,result FROM investigation_tasks WHERE task_id=?", (task_id,)).fetchone()
        return status, json.loads(result) if result else None

    def test_oldest_current_task_runs_and_superseded_evidence_is_skipped(self):
        self.add("old-evidence", current=False)
        self.add("first")
        self.add("second")
        self.assertEqual(investigations.claim_next(self.worker), "first")
        self.assertEqual(self.task("old-evidence")[0], "superseded")
        self.assertEqual(self.task("first")[0], "queued")

    def test_failed_and_abandoned_attempts_retry_with_backoff(self):
        now = time.time()
        self.add("failed", "failed", starts=[now])
        self.assertIsNone(investigations.claim_next(self.worker, now=now + 29))
        self.assertEqual(investigations.claim_next(self.worker, now=now + 30), "failed")
        self.add("live", "running", starts=[now], lease=now + 100)
        self.add("crashed", "running", starts=[now - 60], lease=now - 1)
        self.assertEqual(investigations.claim_next(self.worker, now=now), "crashed")

    def test_exhausted_and_unsafe_retries_go_to_a_human(self):
        now = time.time()
        self.add("three", "failed", starts=[now - 200, now - 150, now - 100], result={"error": "OSError"})
        self.add("late", "running", starts=[now - 901], lease=now - 1)
        self.add("ambiguous", "interrupted", starts=[now], result={"error": "AmbiguousExternalCall"})
        self.add("budget", "budget_stop", starts=[now], result={"error": "ResourceBudgetExceeded"})
        self.assertIsNone(investigations.claim_next(self.worker, now=now))
        reasons = {}
        for task_id in ("three", "late", "ambiguous", "budget"):
            status, result = self.task(task_id)
            self.assertEqual(status, "needs_human")
            reasons[task_id] = result["reason"]
        self.assertEqual(reasons, {"three": "retries_exhausted", "late": "retries_exhausted",
                                   "ambiguous": "interrupted", "budget": "budget_stop"})
        with self.assertRaises(RuntimeError):
            investigations.run_task("three", self.worker)

    def test_human_can_review_a_handed_off_case_but_the_worker_cannot(self):
        self.add("case", "interrupted", starts=[time.time()], result={"investigator_principal": "worker"})
        investigations.claim_next(self.worker)
        item = case_review.detail(self.reviewer, "case")
        request = {"task_id": "case", "result_digest": item["result_digest"], "verdict": "benign",
                   "note": "checked evidence", "matures_at": 0, "request_id": "r1"}
        self.assertEqual(case_review.review(self.reviewer, request)["verdict"], "benign")
        self.assertEqual(investigations.list_cases(self.reviewer)[0]["investigation_status"], "needs_human")
        import dataclasses
        same_person = dataclasses.replace(self.reviewer, principal="worker")
        with self.assertRaises(PermissionError):
            case_review.review(same_person, dict(request, request_id="r2"))

    def test_every_worker_that_tried_a_case_is_barred_from_reviewing_it(self):
        import dataclasses
        class Killed(BaseException):
            pass
        def die():
            self.expire()
            raise Killed
        self.add("case")
        db = self.db()
        body = json.loads(db.execute("SELECT snapshot FROM investigation_tasks").fetchone()[0])
        body.update(allowed_tools=["feature_stats"], budget={"max_tokens": 60000, "max_tool_calls": 12},
                    entity_ref="case", as_of=time.time(), tenant_id="t", app_id="a")
        db.execute("UPDATE investigation_tasks SET snapshot=?", (json.dumps(body),))
        db.commit()
        for principal in ("first", "second"):
            # Lease loss: the attempt dies without being able to store its own failure.
            with self.assertRaises(Killed):
                investigations.run_task("case", dataclasses.replace(self.worker, principal=principal),
                                        agent_factory=die)
        db.execute("UPDATE investigation_runs SET started_at=started_at-901")
        db.commit()
        investigations.claim_next(dataclasses.replace(self.worker, principal="third"))
        item = case_review.detail(self.reviewer, "case")
        self.assertEqual(item["status"], "needs_human")
        request = {"task_id": "case", "result_digest": item["result_digest"], "verdict": "benign",
                   "note": "checked evidence", "matures_at": 0, "request_id": "r1"}
        for principal in ("first", "second"):
            with self.assertRaises(PermissionError):
                case_review.review(dataclasses.replace(self.reviewer, principal=principal), request)
        case_review.review(self.reviewer, request)

    def expire(self):
        db = self.db()
        db.execute("UPDATE investigation_tasks SET lease_until=0")
        db.commit()

    def test_projected_decision_is_investigated_within_the_default_budget(self):
        from agent.tenancy import data_context
        from agent.tools import online_store
        report = {"verdict": "evidence_gap", "claims": [], "missing_evidence": ["x"],
                  "recommended_next_step": "human"}
        message = SimpleNamespace(content=json.dumps(report), tool_calls=None)
        response = SimpleNamespace(
            choices=[SimpleNamespace(message=message, finish_reason="stop")],
            usage=SimpleNamespace(prompt_tokens=100, completion_tokens=20, total_tokens=120))
        client = mock.Mock()
        client.with_options.return_value = client
        client.chat.completions.create.return_value = response
        now = time.time()
        event = {"event_id": "e1", "uid": "u1", "event_type": "order", "amount": 9999, "ts": now}
        with data_context(self.worker):
            online_store.decide(event, "op", lambda *_: {"action": "review", "hits": [], "degraded": False},
                                scope=("t", "a"), source_kind="business", received_at=now)
            self.assertEqual(investigations.consume_decision_outbox(), 1)
        with mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": "test"}), \
                mock.patch("agent.llm.make_client", return_value=client), \
                mock.patch.object(investigation_worker, "check_model"):
            result = investigation_worker.step(self.worker)
        self.assertEqual(result["event"], "completed", result)
        client.chat.completions.create.assert_called_once()

    def investigate(self, replies, **env):
        """Investigate one real projected decision; return the step event, result and requests."""
        from agent.tenancy import data_context
        from agent.tools import online_store
        requests, replies = [], iter(replies)
        def create(**request):
            requests.append(json.loads(json.dumps(request)))
            reply = next(replies)
            if callable(reply):
                reply = reply(json.dumps(request["messages"]))
            message = SimpleNamespace(content=reply, tool_calls=None)
            if isinstance(reply, tuple):
                call = {"id": "c1", "type": "function",
                        "function": {"name": reply[0], "arguments": json.dumps(reply[1])}}
                message = SimpleNamespace(content="", tool_calls=[SimpleNamespace(
                    id="c1", function=SimpleNamespace(**call["function"]), model_dump=lambda: call)])
            return SimpleNamespace(choices=[SimpleNamespace(message=message)], usage=SimpleNamespace(
                prompt_tokens=100, completion_tokens=20, total_tokens=120))
        client = mock.Mock()
        client.with_options.return_value = client
        client.chat.completions.create.side_effect = create
        now = time.time()
        event = {"event_id": "e1", "uid": "customer-77", "event_type": "order", "amount": 9999, "ts": now}
        with data_context(self.worker):
            online_store.decide(event, "op", lambda *_: {"action": "review", "hits": [], "degraded": False},
                                scope=("t", "a"), source_kind="business", received_at=now)
            investigations.consume_decision_outbox()
        with mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": "test", **env}), \
                mock.patch("agent.llm.make_client", return_value=client), \
                mock.patch.object(investigation_worker, "check_model"):
            outcome = investigation_worker.step(self.worker)
        result = self.db().execute("SELECT result FROM investigation_tasks").fetchone()[0]
        return outcome, json.loads(result), requests

    @staticmethod
    def report(gap):
        return json.dumps({"verdict": "evidence_gap", "claims": [], "missing_evidence": [gap],
                           "recommended_next_step": "human"})

    def test_three_agents_draft_independently_then_synthesis_reports(self):
        # Like a real model, repeat the masked identifier it was shown.
        def draft(prompt):
            return self.report("EVIDENCE-DRAFT " + re.search(r"UID_[0-9a-f]{16}", prompt).group())
        replies = [("feature_stats", {}), draft,
                   self.report("COUNTER-DRAFT"), self.report("FINAL")]
        outcome, result, requests = self.investigate(replies, FK_INVESTIGATION_AGENTS="3")
        self.assertEqual(outcome["event"], "completed", (outcome, result))
        self.assertEqual(result["investigation_agents"], 3)
        self.assertEqual([d["role"] for d in result["agent_drafts"]], ["evidence", "counterevidence"])
        self.assertIn("EVIDENCE-DRAFT customer-77", result["agent_drafts"][0]["summary"])
        self.assertIn("FINAL", result["summary"])
        self.assertEqual(result["budget_used"]["tokens"], 480)
        text = [json.dumps(r["messages"], ensure_ascii=False) for r in requests]
        self.assertNotIn("EVIDENCE-DRAFT", text[2])
        self.assertIn("EVIDENCE-DRAFT", text[3])
        self.assertIn("COUNTER-DRAFT", text[3])
        self.assertNotIn("tools", requests[3])
        offered = [{t["function"]["name"] for t in r["tools"]} for r in requests[:3]]
        self.assertEqual(offered[0], {"feature_stats", "get_event_evidence"})
        self.assertNotIn("customer-77", "".join(text))

    def test_retry_keeps_the_mode_of_an_unfinished_model_call(self):
        def killed(_):
            raise KeyboardInterrupt
        for first, second in (("3", "1"), ("1", "3")):
            with self.subTest(first=first):
                self.setUp()
                with self.assertRaises(KeyboardInterrupt):
                    self.investigate([killed], FK_INVESTIGATION_AGENTS=first)
                task_id = self.db().execute("SELECT task_id FROM investigation_tasks").fetchone()[0]
                client = mock.Mock()
                client.with_options.return_value = client
                with mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": "test", "FK_INVESTIGATION_AGENTS": second}), \
                        mock.patch("agent.llm.make_client", return_value=client), \
                        self.assertRaises(AmbiguousExternalCall):
                    investigations.run_task(task_id, self.worker)
                client.chat.completions.create.assert_not_called()

    def test_roles_share_the_configured_case_token_cap(self):
        seen = []
        limit = Agent._case_request_limit
        def spy(agent, *args):
            seen.append(agent._case_tokens)
            return limit(agent, *args)
        with mock.patch.object(Agent, "_case_request_limit", spy):
            self.investigate([self.report("a"), self.report("b"), self.report("c")], FK_INVESTIGATION_AGENTS="3")
        self.assertEqual(seen, [0, 120, 240])

    def test_last_drafting_round_must_answer_instead_of_calling_tools(self):
        replies = [("feature_stats", {})] * 4 + [self.report("DRAFT"), self.report("b"), self.report("FINAL")]
        outcome, result, requests = self.investigate(replies, FK_INVESTIGATION_AGENTS="3")
        self.assertEqual(outcome["event"], "completed", (outcome, result))
        self.assertEqual([r.get("tool_choice") for r in requests[:5]], [None] * 4 + ["none"])
        self.assertIn("DRAFT", result["agent_drafts"][0]["summary"])

    def test_synthesis_cannot_call_tools(self):
        replies = [self.report("a"), self.report("b"), ("feature_stats", {}), self.report("FINAL")]
        outcome, result, requests = self.investigate(replies, FK_INVESTIGATION_AGENTS="3")
        self.assertEqual(outcome["event"], "completed", (outcome, result))
        self.assertIn("error", requests[3]["messages"][-1]["content"])

    def test_single_agent_stays_the_default(self):
        outcome, result, requests = self.investigate([self.report("x")])
        self.assertEqual((outcome["event"], result["investigation_agents"], len(requests)), ("completed", 1, 1))
        self.assertNotIn("agent_drafts", result)

    def test_no_conclusion_goes_to_review_instead_of_success_or_paid_retry(self):
        outcome, result, requests = self.investigate(["", ""])
        task_id = outcome["task_id"]
        self.assertEqual(outcome["event"], "needs_human")
        self.assertEqual(self.task(task_id), ("needs_human", result))
        self.assertEqual(result["reason"], "invalid_report")
        self.assertIsNone(result["summary"])
        self.assertEqual(result["budget_used"]["tokens"], 240)
        self.assertEqual(len(requests), 2)
        self.assertIsNone(investigations.claim_next(self.worker))
        status = self.db().execute("SELECT status FROM investigation_runs WHERE task_id=?", (task_id,)).fetchone()
        self.assertEqual(status, ("needs_human",))
        item = case_review.detail(self.reviewer, task_id)
        review = case_review.review(self.reviewer, {
            "task_id": task_id, "result_digest": item["result_digest"], "verdict": "insufficient",
            "note": "no model report", "matures_at": 0, "request_id": "r1"})
        self.assertFalse(review["production_action_authorized"])

    def test_malformed_report_keeps_audit_but_is_not_a_completed_investigation(self):
        outcome, result, _ = self.investigate(['{"verdict":"needs_review"}'])
        self.assertEqual(outcome["event"], "needs_human")
        self.assertEqual(result["claim_evidence_audit"]["status"], "invalid_report")
        self.assertFalse(result["production_action_authorized"])

    def test_missing_draft_stops_before_synthesis(self):
        replies = [self.report("a"), "", "", self.report("FINAL")]
        outcome, result, requests = self.investigate(replies, FK_INVESTIGATION_AGENTS="3")
        self.assertEqual(outcome["event"], "needs_human")
        self.assertEqual(len(requests), 3)
        self.assertIsNone(result["investigation_report"])

    def test_model_check_uses_the_completion_endpoint(self):
        client = mock.Mock()
        client.with_options.return_value = client
        client.chat.completions.create.side_effect = OSError("503")
        self.add("case")
        with mock.patch("agent.llm.load_config", return_value={}), \
                mock.patch("agent.llm.make_client", return_value=client):
            result = investigation_worker.step(self.worker)
        self.assertEqual(result, {"event": "model_unavailable", "error": "OSError"})
        self.assertEqual(self.task("case")[0], "queued")

    def test_evidence_arriving_during_the_model_check_stops_the_old_task(self):
        self.add("old")
        def new_evidence():
            db = self.db()
            db.execute("UPDATE cases SET body=?", (json.dumps({"task_id": "newer"}),))
            db.commit()
        with mock.patch.object(investigation_worker, "check_model", side_effect=new_evidence):
            result = investigation_worker.step(self.worker)
        self.assertEqual(result, {"event": "superseded", "task_id": "old"})
        self.assertEqual(self.db().execute("SELECT COUNT(*) FROM investigation_runs").fetchone()[0], 0)

    def test_model_outage_does_not_consume_attempts(self):
        self.add("case")
        with mock.patch.object(investigation_worker, "run_task") as run, \
                mock.patch.object(investigation_worker, "check_model", side_effect=OSError("down")):
            result = investigation_worker.step(self.worker)
        self.assertEqual(result, {"event": "model_unavailable", "error": "OSError"})
        run.assert_not_called()
        self.assertEqual(self.task("case")[0], "queued")

    def test_watch_does_not_pause_between_handoff_and_ready_task(self):
        events = [{"event": kind} for kind in ("needs_human", "completed", "idle")]
        with mock.patch.object(investigation_worker, "step", side_effect=events) as step, \
                mock.patch.object(investigation_worker.time, "sleep") as sleep, mock.patch("builtins.print"):
            investigation_worker.watch(lambda: self.worker, 300, once=True)
        self.assertEqual(step.call_count, 3)
        sleep.assert_not_called()

    def test_watch_drains_queue_and_survives_a_failed_task(self):
        self.add("bad")
        self.add("good")
        def run(task_id, context, current_only):
            db = self.db()
            failed = task_id == "bad"
            db.execute("UPDATE investigation_tasks SET status=? WHERE task_id=?",
                       ("failed" if failed else "success", task_id))
            db.execute("INSERT INTO investigation_runs VALUES(?,?,1,1,'tok',?,?,'x')",
                       (task_id, task_id, time.time(), time.time() + 300))
            db.commit()
            if failed:
                raise ValueError("boom")
            return {"status": "success"}
        with mock.patch.object(investigation_worker, "run_task", side_effect=run) as calls, \
                mock.patch.object(investigation_worker, "check_model"), \
                mock.patch.object(investigation_worker.time, "sleep"), mock.patch("builtins.print"):
            investigation_worker.watch(lambda: self.worker, 0.1, once=True)
        self.assertEqual([c.args[0] for c in calls.call_args_list], ["bad", "good"])


if __name__ == "__main__":
    unittest.main()
