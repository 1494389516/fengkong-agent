"""Audit only. Read the Collector's bound observation and primary graph snapshot."""
from .sdk_signal_evidence import DECODER_VERSION, MAX_SIGNALS


GRAPH_RULES = {
    "shared_device": "GRAPH_SHARED_DEVICE",
    "identity_churn": "GRAPH_IDENTITY_CHURN",
    "dense_subgraph": "GRAPH_DENSE_SUBGRAPH",
}


def _device(observation, hits):
    projection = observation.get("sdk_signal_evidence")
    if not isinstance(projection, dict) or projection.get("decoder_version") != DECODER_VERSION:
        return "legacy_unavailable"
    status = projection.get("status")
    if status not in ("available", "partial"):
        return status if status in ("missing", "empty", "invalid") else "invalid"
    signals = projection.get("signals")
    if not isinstance(signals, list) or projection.get("trust") != "client_reported":
        return "invalid"
    seen_negative = False
    for signal in signals[:MAX_SIGNALS]:
        if not isinstance(signal, dict) or signal.get("signal_id") != "emulator_behavior":
            continue
        state = signal.get("state")
        if not isinstance(state, dict) or state.get("type") != "hard":
            continue
        if state.get("detected") is True:
            hits.append("SDK_EMULATOR_BEHAVIOR")
            return status
        if state.get("detected") is False:
            seen_negative = True
    return status if seen_negative or status == "partial" else "no_hard_signal"


def _graph(graph, observation, received_at, hits):
    from .graph_risk import MAX_FEATURE_AGE_SECONDS

    if not isinstance(graph, dict):
        return "pending_or_stale"
    if graph.get("feature_refresh_status") == "refreshing":
        return "refreshing"
    if (graph.get("feature_refresh_status") != "current" or graph.get("truncated") is not False
            or graph.get("interpretation") != "association_features_only"
            or graph.get("device_id") != observation["device_id"]
            or graph.get("entity_generation") != observation["entity_generation"]
            or "shadow_of" in graph):
        return "invalid"
    stamp, anchor = graph.get("feature_computed_at"), graph.get("as_of")
    if (type(stamp) not in (int, float) or type(anchor) not in (int, float)
            or not received_at - MAX_FEATURE_AGE_SECONDS <= stamp <= received_at
            or not 0 < anchor <= stamp):
        return "pending_or_stale"
    if not graph.get("community_id"):
        return "no_node"
    tags = graph.get("risk_tags")
    if not isinstance(tags, list) or len(tags) > len(GRAPH_RULES):
        return "invalid"
    hits.extend(rule for tag, rule in GRAPH_RULES.items() if tag in tags)
    return "current"


def evaluate(observation, graph, received_at):
    try:
        return _evaluate(observation, graph, received_at)
    except Exception:
        # Never suppress binding/lookup errors: only shadow evaluation is optional.
        return {"version": 1, "hits": [], "device_status": "error", "graph_status": "error"}


def _evaluate(observation, graph, received_at):
    hits = []
    result = {"version": 1, "hits": hits}
    if observation is None:
        return dict(result, device_status="no_report", graph_status="no_report")
    if (observation.get("identity_trust") != "server_bound"
            or observation.get("verification") != "verified_mac"
            or not 0 < observation["recorded_at"] <= received_at):
        return dict(result, device_status="unavailable", graph_status="unavailable")
    result["evidence_id"] = observation["evidence_id"]
    result["device_status"] = _device(observation, hits)
    result["graph_status"] = _graph(graph, observation, received_at, hits)
    return result
