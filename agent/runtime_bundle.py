"""Request-scoped verified release snapshots; publisher is the sole activation authority."""
import contextvars
import copy
import hashlib
import json
import os
import threading
from contextlib import contextmanager
from pathlib import Path

_state = contextvars.ContextVar('runtime_bundle', default=None)
_cache_lock = threading.Lock()
# (namespace, pubkey_resolved) -> {active_bytes, pubkey_sig, bundle_path, bundle_sig, manifest}
_verified_cache = {}
_lkg_written = {}


def _file_sig(p: Path):
    st = p.stat()
    return (st.st_ino, st.st_mtime_ns, st.st_size)


def current_bundle():
    """The verified bundle, shared between requests: callers must not modify it.

    Lists and model scores make it large, and one decision reads it many times.
    """
    state = _state.get()
    return state[0]['bundle'] if state and state[0] else None

def _check_scope(manifest):
    from .tenancy import current_context
    context = current_context()
    expected = ("tenant:%s/app:%s" % (context.tenant, context.app)
                if context is not None else os.environ.get("FK_RUNTIME_SCOPE"))
    if expected is not None and manifest["activation"].get("scope") != expected:
        raise PermissionError("runtime bundle tenant/app scope mismatch")

def _load():
    from .tenancy import current_context
    context = current_context()
    attributes = context.attributes if context is not None else {}
    root = attributes.get('runtime_bundle_dir') or os.environ.get('FK_RUNTIME_BUNDLE_DIR')
    if not root:
        return None, None
    from .release_publisher import SignedBundleReader
    from .tools.datasource import data_dir, atomic_write_json
    root_path = Path(root)
    pubkey_path = Path(attributes.get('runtime_public_key') or os.environ['FK_RUNTIME_PUBLIC_KEY'])
    namespace = str(root_path.resolve()) + ((':tenant:' + context.tenant + '/app:' + context.app) if context else ':unscoped')
    cache_key = (namespace, str(pubkey_path.resolve()))
    active_path = root_path / 'active.json'

    # Fast path: skip repeated Ed25519 verification & fsync when pointer/bundle/key are unchanged.
    try:
        active_bytes = active_path.read_bytes()
        pubkey_sig = _file_sig(pubkey_path)
        with _cache_lock:
            entry = _verified_cache.get(cache_key)
        if entry is not None and entry['active_bytes'] == active_bytes and entry['pubkey_sig'] == pubkey_sig:
            if _file_sig(entry['bundle_path']) == entry['bundle_sig']:
                manifest = entry['manifest']
                _check_scope(manifest)
                return manifest, None
    except OSError:
        pass

    reader = SignedBundleReader(root, pubkey_path)
    cache_root = Path(os.environ['FK_RUNTIME_CACHE_DIR']) if os.environ.get('FK_RUNTIME_CACHE_DIR') else data_dir()
    cache = cache_root / ('runtime_lkg_' + hashlib.sha256(namespace.encode()).hexdigest() + '.json')
    try:
        active_bytes = active_path.read_bytes()
        pubkey_sig = _file_sig(pubkey_path)
        manifest = reader.read()
        _check_scope(manifest)
        act_id = manifest['activation']['id']
        bundle_path = root_path / 'bundles' / (act_id + '.json')
        bundle_sig = _file_sig(bundle_path)
        with _cache_lock:
            _verified_cache[cache_key] = {
                'active_bytes': active_bytes,
                'pubkey_sig': pubkey_sig,
                'bundle_path': bundle_path,
                'bundle_sig': bundle_sig,
                'manifest': manifest,
            }
            need_lkg = _lkg_written.get(str(cache)) != act_id or not cache.exists()
        if need_lkg:
            try:
                atomic_write_json(cache, {'activation_id': act_id})
                with _cache_lock:
                    _lkg_written[str(cache)] = act_id
            except OSError:
                pass
        return manifest, None
    except Exception as exc:
        error = {'status':'invalid', 'required':True, 'reason':'runtime_bundle_invalid',
                 'error_type':type(exc).__name__, 'using_last_known_good':False}
        try:
            manifest = reader.read_activation(json.loads(cache.read_text())['activation_id'])
            _check_scope(manifest)
            error['using_last_known_good'] = True
            return manifest, error
        except Exception:
            raise RuntimeError('runtime_bundle_invalid:no_verified_last_known_good') from exc

@contextmanager
def request_bundle():
    if _state.get() is not None:
        yield
        return
    token = _state.set(_load())
    try:
        yield
    finally:
        _state.reset(token)

def annotate_bundle(result):
    state = _state.get()
    if state and state[0]:
        manifest, error = state
        result['runtime_activation_id'] = manifest['activation']['id']
        result['runtime_bundle_versions'] = copy.deepcopy(manifest['bundle'].get('versions', {}))
        if error:
            result.setdefault('components', {})['runtime_bundle'] = copy.deepcopy(error)
            result['degraded'] = True
            result.setdefault('degraded_reason', 'runtime_bundle_invalid')
    return result
