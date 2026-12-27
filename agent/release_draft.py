"""Human approval of one Agent proposal, turned into a release request.

``python -m agent.release_draft --list`` shows the queue; ``--approve ID`` records
the approval and writes a content-addressed request for the release controller's
``draft`` operation; ``--deny ID`` drops the proposal. Neither step activates anything. Never registered as an Agent tool.
"""
import argparse
import copy
import json
import os
from datetime import datetime, timezone

from .evidence_snapshot import digest

KINDS = ('threshold_change', 'blacklist_add', 'blacklist_remove')


def _require_approver(context):
    context.require('proposals.approve')
    if 'agent.run' in context.attributes.get('permissions', []):
        raise PermissionError('Agent credentials cannot decide proposals')


def deny(context, action_id):
    _require_approver(context)
    from .tenancy import data_context
    from .tools import actions
    with data_context(context):
        if actions.decide(action_id, False, operator=context.principal) is None:
            raise ValueError('unknown proposal: %s' % action_id)
    return {'action_id': action_id, 'denied': True}


def approve(context, action_id):
    _require_approver(context)
    from .tenancy import data_context
    from .tools import actions
    from .tools.datasource import atomic_write_json, audit_log_path, data_dir
    def release(action, approver):
        kind = action.get('kind', 'blacklist_add')
        if kind not in KINDS:
            raise ValueError('unsupported release kind: %s; propose a complete bundle instead' % kind)
        if kind == 'threshold_change' and 'baseline_policy' not in action:
            raise ValueError('proposal predates release drafting; deny it and resubmit')
        request = {'version': 1, 'scope': 'tenant:%s/app:%s' % (context.tenant, context.app),
                   'action': copy.deepcopy(action), 'approved_by': approver,
                   'approved_at': datetime.now(timezone.utc).isoformat()}
        if kind == 'blacklist_add':
            # Expiry counts from approval, not from whenever the draft is built.
            request['record'] = actions.list_record(action)
        request['request_digest'] = digest(request)
        return {'release_request': request, 'activated': False}

    with data_context(context):
        actions.decide(action_id, True, operator=context.principal, on_release=release)
        # Export only what the committed audit holds, so a failed approval leaves no request
        # and rerunning the command recovers a missing file. Not splitlines(): JSON strings may
        # hold U+2028, which it treats as a line break.
        rows = [json.loads(line) for line in audit_log_path().read_text(encoding='utf-8').split('\n')
                if line.strip()] if audit_log_path().exists() else []
        request = next((row['applied_detail']['release_request'] for row in reversed(rows)
                        if row.get('decision') == 'approve' and row['action'].get('action_id') == action_id
                        and 'release_request' in (row.get('applied_detail') or {})), None)
        if request is None:
            raise ValueError('unknown proposal: %s' % action_id)
        path = data_dir() / 'release_requests' / (request['request_digest'] + '.json')
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_json(path, request)
    return {'path': str(path), 'request': request}


def apply_request(bundle, request, scope):
    """Return a new bundle: the active one plus exactly the approved change."""
    if not isinstance(request, dict) or request.get('version') != 1:
        raise ValueError('approved release request required')
    if digest({k: v for k, v in request.items() if k != 'request_digest'}) != request.get('request_digest'):
        raise ValueError('release request changed after approval')
    if scope is not None and request.get('scope') != scope:
        raise PermissionError('release request belongs to another scope')
    if not request.get('approved_by'):
        raise ValueError('approver required')
    from .tools import actions, policy
    action = request['action']
    if action.get('proposal_digest') != actions._proposal_digest(action):
        raise ValueError('proposal digest mismatch')
    kind = action.get('kind', 'blacklist_add')
    bundle = copy.deepcopy(bundle)
    if kind == 'threshold_change':
        component = 'policy'
        effective = dict(policy.DEFAULTS, **bundle['policy'])
        unknown = set(action['values']) - set(policy.DEFAULTS)
        if unknown:
            raise ValueError('unknown thresholds: %s' % sorted(unknown))
        # Any changed threshold invalidates the shadow backtest, not just the proposed ones.
        evaluated = action.get('baseline_policy') or {}
        stale = [k for k in policy.DEFAULTS if evaluated.get(k) != effective[k]]
        if stale:
            raise ValueError('online thresholds differ from the evaluated baseline: %s' % sorted(stale))
        shadowed = set(action['values']) & set(bundle['strategy'].get('strategy_thresholds') or {})
        if shadowed:
            raise ValueError('active strategy overrides these thresholds: %s' % sorted(shadowed))
        violations = actions._limit_violations(action['values'], effective)
        if violations:
            raise ValueError('invalid proposal: %s' % violations)
        bundle['policy'].update(action['values'])
    elif kind in ('blacklist_add', 'blacklist_remove'):
        component = 'list'
        records = bundle['list']['records']
        def same(row):
            return all(row.get(k) == action[k] for k in ('dimension', 'value', 'list'))
        if kind == 'blacklist_remove':
            kept = [row for row in records if not same(row)]
            if len(kept) == len(records):
                raise ValueError('record is not in the online list')
            bundle['list']['records'] = kept
        else:
            if request['record'] in records:
                raise ValueError('record is already in the online list')
            records.append(request['record'])
    else:
        raise ValueError('unsupported release kind: %s' % kind)
    base = str(bundle['versions'].get(component, '0')).split('+')[0]
    bundle['versions'][component] = '%s+%s' % (base, request['request_digest'][:12])
    # A chain describes the change it shipped with, not this one.
    bundle.pop('investigation_provenance', None)
    bundle['source_proposal'] = {'request_digest': request['request_digest'], 'action': copy.deepcopy(action),
                                 'approved_by': request['approved_by'], 'approved_at': request['approved_at']}
    return bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--list', action='store_true')
    group.add_argument('--approve', type=int, metavar='ID')
    group.add_argument('--deny', type=int, metavar='ID')
    args = parser.parse_args()
    from .tenancy import authenticate, data_context
    context = authenticate('Bearer ' + os.environ.get('FK_APPROVER_TOKEN', ''))
    if args.list:
        context.require('proposals.approve')
        from .tools.actions import list_pending
        with data_context(context):
            print(json.dumps(list_pending(), ensure_ascii=False))
        return
    result = deny(context, args.deny) if args.deny is not None else approve(context, args.approve)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
