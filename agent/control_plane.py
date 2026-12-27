"""Standalone release controller; deliberately never registered as an Agent tool.

Run with ``python -m agent.control_plane --store PATH --credentials PATH``;
stdin accepts one JSON request including a token. Credentials map SHA256(token)
to an authenticated principal and roles. Keep that file and release store outside
Agent mounts in deployment. The separate agent.release_publisher consumes activation events and emits signed
immutable bundles with an atomic active pointer. Production key provisioning is external.
"""
import argparse
import copy
import fcntl
import hashlib
import json
import math
import os
import tempfile
import uuid
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                    allow_nan=False).encode()).hexdigest()


class ReleaseController:
    GATES = {'Validated': ('Proposal', 'validator'),
             'Shadow': ('Validated', 'shadow_runner'),
             'Approved': ('Shadow', 'reviewer'),
             'Canary': ('Approved', 'release_controller'),
             'Active': ('Canary', 'release_controller')}
    REQUIRED = {'rules', 'model', 'features', 'sdk_contract', 'challenge', 'fallback',
                'code_digest', 'data_digest', 'canary_max_false_positive_delta'}

    def __init__(self, path, credentials, strict=False, scope=None, compute_capacity=None):
        from .compute_admission import validate_capacity
        self.compute_capacity = validate_capacity(compute_capacity)
        self.strict = strict
        self.scope = scope
        self.path = Path(path)
        self.credentials = copy.deepcopy(credentials)

    def _principal(self, token, role):
        identity = self.credentials.get(hashlib.sha256(token.encode()).hexdigest())
        if not identity or not identity.get('principal') or role not in identity.get('roles', []):
            raise PermissionError('authenticated %s role required' % role)
        if self.strict:
            expires = identity.get('expires_at')
            if type(expires) not in (float, int) or not math.isfinite(expires) or expires <= time.time():
                raise PermissionError('unexpired credential required')
            if not self.scope or self.scope not in identity.get('scopes', []):
                raise PermissionError('release scope denied')
        return identity['principal']

    @contextmanager
    def _transaction(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.with_suffix(self.path.suffix + '.lock').open('a+') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            state = (json.loads(self.path.read_text()) if self.path.exists()
                     else {'bundles': {}, 'active': None, 'activations': []})
            try:
                yield state
                payload = json.dumps(state, sort_keys=True, allow_nan=False)
                fd, name = tempfile.mkstemp(dir=self.path.parent, prefix='.release-')
                try:
                    with os.fdopen(fd, 'w') as handle:
                        handle.write(payload)
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.replace(name, self.path)
                    directory = os.open(str(self.path.parent), os.O_RDONLY)
                    try:
                        os.fsync(directory)
                    finally:
                        os.close(directory)
                finally:
                    if os.path.exists(name):
                        os.unlink(name)
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def snapshot(self):
        if not self.path.exists():
            return {'bundles': {}, 'active': None, 'activations': []}
        lock_path = self.path.with_suffix(self.path.suffix + '.lock')
        if lock_path.exists():
            with lock_path.open('r') as lock:
                fcntl.flock(lock, fcntl.LOCK_SH)
                try:
                    state = (json.loads(self.path.read_text()) if self.path.exists()
                             else {'bundles': {}, 'active': None, 'activations': []})
                    return copy.deepcopy(state)
                finally:
                    fcntl.flock(lock, fcntl.LOCK_UN)
        return copy.deepcopy(json.loads(self.path.read_text()))

    def propose(self, token, bundle):
        return self._propose(self._principal(token, 'proposer'), bundle)

    def draft(self, token, request):
        """Turn an approved Agent proposal into a Proposal built on the active bundle.

        Nothing is activated: every later gate, including independent approval, still applies.
        """
        principal = self._principal(token, 'proposer')
        from .release_draft import apply_request
        state = self.snapshot()
        active = next((a for a in state['activations'] if a['id'] == state['active']), None)
        if active is None:
            raise ValueError('active bundle required; propose the first complete bundle directly')
        for record in state['bundles'].values():
            source = record['bundle'].get('source_proposal') or {}
            if (source.get('request_digest') == request.get('request_digest')
                    and record['baseline_activation'] == state['active']):
                return copy.deepcopy(record)
        base = state['bundles'][active['bundle_id']]
        if base['digest'] != digest(base['bundle']):
            raise ValueError('immutable bundle digest mismatch')
        return self._propose(principal, apply_request(base['bundle'], request, self.scope), state['active'])

    def _propose(self, principal, bundle, *expected_baseline):
        if not isinstance(bundle, dict) or not self.REQUIRED <= set(bundle):
            raise ValueError('complete immutable PolicyBundle required')
        if not isinstance(bundle['rules'], dict) or not bundle['rules']:
            raise ValueError('nonempty versioned rules mapping required')
        for component in ('model', 'features', 'sdk_contract', 'challenge', 'fallback',
                          'code_digest', 'data_digest'):
            if component == 'model' and isinstance(bundle[component], dict):
                continue
            if not isinstance(bundle[component], str) or not bundle[component].strip():
                raise ValueError('nonempty component identifier required: %s' % component)
        limit = bundle['canary_max_false_positive_delta']
        if type(limit) not in (int, float) or not math.isfinite(limit) or not 0 <= limit <= 1:
            raise ValueError('invalid canary error budget')
        if self.strict:
            for field in ('policy', 'strategy', 'model', 'feature', 'list', 'graph', 'versions'):
                if not isinstance(bundle.get(field), dict):
                    raise ValueError('runtime component mapping required: ' + field)
        if 'investigation_provenance' in bundle:
            from .strategy_artifacts import validate_chain
            validate_chain(bundle['investigation_provenance'], self.scope)
        bundle = copy.deepcopy(bundle)
        from .compute_admission import admit_bundle, validate_capacity
        admission = admit_bundle(bundle)
        capacity = validate_capacity(self.compute_capacity)
        with self._transaction() as state:
            if expected_baseline and expected_baseline[0] != state['active']:
                raise ValueError('baseline activation changed; draft again')
            record = {'id': uuid.uuid4().hex, 'digest': digest(bundle), 'bundle': bundle,
                      'state': 'Proposal', 'proposed_by': principal,
                      'compute_admission': admission, 'compute_capacity': capacity,
                      'baseline_activation': state['active'], 'history': [], 'scope': self.scope, 'strict': self.strict}
            state['bundles'][record['id']] = record
            return copy.deepcopy(record)

    def transition(self, token, bundle_id, target, proof):
        if target not in self.GATES:
            raise ValueError('unknown release stage')
        previous, role = self.GATES[target]
        principal = self._principal(token, role)
        with self._transaction() as state:
            record = state['bundles'][bundle_id]
            if self.strict and record.get('scope') != self.scope:
                raise PermissionError('bundle belongs to another scope')
            if record['state'] != previous:
                raise ValueError('release gate cannot be skipped')
            if record['digest'] != digest(record['bundle']):
                raise ValueError('immutable bundle digest mismatch')
            from .compute_admission import verify_record, verify_performance
            admission = verify_record(record, self.compute_capacity)
            if target in ('Validated', 'Shadow', 'Active'):
                verify_performance(proof, admission, record['compute_capacity'])
            if target == 'Approved' and principal == record['proposed_by']:
                raise PermissionError('proposer cannot approve own bundle')
            if proof.get('bundle_digest') != record['digest'] or proof.get('passed') is not True:
                raise ValueError('successful evidence bound to bundle digest required')
            if target in ('Approved', 'Canary', 'Active') and record['baseline_activation'] != state['active']:
                raise ValueError('baseline activation changed; propose and validate again')
            if self.strict:
                if proof.get('baseline_activation') != record['baseline_activation']:
                    raise ValueError('evidence baseline mismatch')
                evidence = proof.get('evidence')
                if not isinstance(evidence, dict) or not evidence or proof.get('evidence_digest') != digest(evidence):
                    raise ValueError('evidence digest binding required')
                expiry = evidence.get('expires_at')
                if evidence.get('scope') != self.scope or type(expiry) not in (float, int) or not math.isfinite(expiry) or expiry <= time.time():
                    raise ValueError('evidence scope or expiry invalid')
                if target in ('Shadow', 'Active') and (type(evidence.get('sample_count')) is not int or evidence['sample_count'] <= 0):
                    raise ValueError('nonempty observed sample required')
            if target == 'Active':
                delta = proof.get('false_positive_delta')
                if (type(delta) not in (int, float) or not math.isfinite(delta)
                        or not -1 <= delta <= 1
                        or delta > record['bundle']['canary_max_false_positive_delta']):
                    raise ValueError('canary false positive gate failed')
                self._activate(state, record, principal, 'activate', 'canary passed')
            record['state'] = target
            record['history'].append({'state': target, 'principal': principal,
                                      'proof': copy.deepcopy(proof), 'at': self._now()})
            if target == 'Active':
                state['activations'][-1]['history_digest'] = digest(record['history'])
            return copy.deepcopy(record)

    def rollback(self, token, bundle_id, reason):
        principal = self._principal(token, 'release_controller')
        if not reason or not reason.strip():
            raise ValueError('rollback reason required')
        with self._transaction() as state:
            record = state['bundles'][bundle_id]
            if self.strict and record.get('scope') != self.scope:
                raise PermissionError('bundle belongs to another scope')
            if record['state'] != 'Active' or record['digest'] != digest(record['bundle']):
                raise ValueError('rollback requires previously activated immutable bundle')
            from .compute_admission import verify_record
            verify_record(record, self.compute_capacity)
            return copy.deepcopy(self._activate(state, record, principal, 'rollback', reason))

    @staticmethod
    def _now():
        return datetime.now(timezone.utc).isoformat()

    def _activate(self, state, record, principal, kind, reason):
        event = {'id': uuid.uuid4().hex, 'bundle_id': record['id'],
                 'bundle_digest': record['digest'], 'previous': state['active'],
                 'principal': principal, 'kind': kind, 'reason': reason, 'at': self._now(),
                 'scope': record.get('scope'), 'history_digest': digest(record['history'])}
        state['activations'].append(event)
        state['active'] = event['id']
        return event


def main():
    import sys
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--store', required=True)
    parser.add_argument('--credentials', required=True)
    parser.add_argument('--scope', required=True)
    parser.add_argument('--compute-capacity', required=True, help='operator-owned capacity JSON; never supplied by Agent')
    args = parser.parse_args()
    controller = ReleaseController(args.store, json.loads(Path(args.credentials).read_text()), strict=True, scope=args.scope,
        compute_capacity=json.loads(Path(args.compute_capacity).read_text()))
    request = json.load(sys.stdin)
    operation = request.pop('operation')
    if operation not in ('propose', 'draft', 'transition', 'rollback'):
        raise ValueError('unknown operation')
    print(json.dumps(getattr(controller, operation)(**request), allow_nan=False))


if __name__ == '__main__':
    main()
