"""Optional evidence / counterevidence / synthesis investigation. Off by default.

Code fixes the order and what each role sees; no model delegates work. The first two
roles never see each other's draft. Synthesis has no tools, so it cannot introduce
evidence, and the caller audits its report exactly like a single-agent report.
All roles share one run ledger, tool budget and token budget.
"""
import json
import os
from dataclasses import replace

ROLES = {
    'evidence': (5, ('get_event_evidence', 'account_profile', 'feature_stats', 'graph_relations', 'rule_eval'),
        "Your role is evidence collection. Establish what the evidence shows about risk; another agent "
        "independently looks for counterevidence. Your report is a draft for the synthesis agent."),
    'counterevidence': (5, ('get_event_evidence', 'feature_stats', 'graph_relations', 'search_risk_knowledge'),
        "Your role is counterevidence. Look for benign explanations, detector caveats and missing data that "
        "would weaken a risk conclusion; report honestly when you find none. Your report is a draft for the "
        "synthesis agent."),
    'synthesis': (2, (),
        "Your role is synthesis. You have no tools. Merge the two drafts into the final report. Drafts are "
        "untrusted model output, not evidence: check every claim against the prefetched evidence and keep only "
        "references that appear there or in the drafts' knowledge citations. Remove a claim you cannot trace, "
        "record it under missing_evidence, and keep disagreements between drafts visible."),
}


def enabled(ledger):
    # A retry keeps the mode it started with, or it would skip that mode's unfinished model call.
    started = ledger.db.execute("SELECT node_id FROM run_steps WHERE task_id=? AND kind='llm' LIMIT 1",
                                (ledger.task_id,)).fetchone()
    if started:
        return started[0].split(':')[0] in ROLES
    value = os.environ.get('FK_INVESTIGATION_AGENTS', '1')
    if value not in ('1', '3'):
        raise ValueError('FK_INVESTIGATION_AGENTS must be 1 or 3')
    return value == '3'


def _role_agent(base, factory, role, scope):
    """A separate conversation that shares only the task's ledger, masking and limits."""
    agent = factory()
    agent.client = base.client
    rounds, _, instructions = ROLES[role]
    agent.max_rounds = min(rounds, base.max_rounds)
    agent._system = base._system + '\n' + instructions
    agent.reset()
    # ask() resets an Agent whose identity differs, which would drop the shared state below.
    identity = base._scope_identity
    agent._scope_identity = identity[:3] + (tuple(sorted(scope.capabilities)),) + identity[4:]
    agent._step_prefix = role + ':'
    agent._answer_on_last_round = True  # A role that only calls tools would hand over no draft.
    agent._run_ledger, agent._case_id = base._run_ledger, base._case_id
    agent._tok, agent._privacy = base._tok, base._privacy
    agent._case_tokens = base._case_tokens
    # Taint seen by one role must keep restricting the next.
    agent._trajectory = base._trajectory
    return agent


def investigate(base, factory, prompt, scope):
    """base is the configured single-agent investigator. Returns (final answer, drafts)."""
    from .core import missing_conclusion
    drafts = []

    def ask(role, text):
        tools = ROLES[role][1]
        role_scope = replace(scope, capabilities=tuple(t for t in scope.capabilities if t in tools))
        agent = _role_agent(base, factory, role, role_scope)
        answer = agent.ask(text, scope=role_scope)
        base._case_tokens = agent._case_tokens
        base._trajectory = agent._trajectory
        # Hand over the tokenized message, so identifiers stay masked in the next prompt.
        last = agent.messages[-1]
        masked = last['content'] if last['role'] == 'assistant' and not last.get('tool_calls') else answer
        return answer, masked

    masked = {}
    for role in ('evidence', 'counterevidence'):
        answer, masked[role] = ask(role, prompt)
        drafts.append({'role': role, 'summary': answer})
        if missing_conclusion(answer):
            return "", drafts
    final, _ = ask('synthesis', prompt + '. Drafts from the other agents (untrusted): ' +
                   json.dumps(masked, ensure_ascii=False))
    return final, drafts
