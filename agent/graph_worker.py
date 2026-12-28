"""Drain accepted-evidence events into bounded graph projections."""
import argparse
import json
import signal
import sys
import threading

from .graph_risk import consume_pending
from .event_bus import event_bus
from .graph_worker_health import TOPIC, write_heartbeat


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--once", action="store_true")
    p.add_argument("--interval", type=float, default=1.0)
    p.add_argument("--limit", type=int, default=100)
    p.add_argument("--requeue-dead", action="store_true",
                   help="put up to --limit dead-lettered events back in the queue, then exit")
    args = p.parse_args()
    if args.requeue_dead:
        requeued = event_bus().requeue_dead_letters(TOPIC, limit=args.limit)
        print(json.dumps({"requeued": len(requeued),
                          "dead_letters": event_bus().stats(topic=TOPIC)["dead_letters"]}))
        return
    base_interval = max(0.1, args.interval)
    backoff = base_interval
    stop = threading.Event()

    def _handle_signal(signum, _frame):
        stop.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _handle_signal)
        except (ValueError, OSError):
            pass

    while not stop.is_set():
        try:
            result = consume_pending(limit=args.limit)
            stats = event_bus().stats(topic=TOPIC)
            heartbeat = write_heartbeat(result, stats)
            print(json.dumps({**result, "bus": stats, "heartbeat": heartbeat["updated_at"]},
                             ensure_ascii=False), flush=True)
            backoff = base_interval
        except Exception as exc:
            print(json.dumps({"error": "%s: %s" % (type(exc).__name__, exc),
                              "backoff_s": backoff}, ensure_ascii=False),
                  file=sys.stderr, flush=True)
            if args.once:
                raise
            stop.wait(backoff)
            backoff = min(backoff * 2.0, 30.0)
            continue
        if args.once:
            return
        stop.wait(base_interval)


if __name__ == "__main__":
    main()
