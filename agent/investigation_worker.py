"""Explicit authenticated worker entrypoint: one named task, or the whole queue with --watch."""
import argparse
import json
import os
import time
from .tenancy import authenticate
from .investigations import claim_next, run_task
from .case_review import new_run


def check_model():
    """Fail before claiming: an outage after claiming would send every case to a human."""
    from openai import APIStatusError
    from .llm import load_config, make_client
    try:
        make_client(load_config()).with_options(timeout=10, max_retries=0).models.list()
    except APIStatusError as exc:
        # Some compatible gateways do not implement the model listing endpoint.
        if exc.status_code not in (404, 405):
            raise


def step(context):
    """Process at most one queued task. Returns an operational record without case content."""
    task_id = claim_next(context)
    if task_id is None:
        return {'event': 'idle'}
    try:
        check_model()
    except Exception as exc:
        return {'event': 'model_unavailable', 'error': type(exc).__name__}
    try:
        run_task(task_id, context)
    except Exception as exc:
        return {'event': 'attempt_failed', 'task_id': task_id, 'error': type(exc).__name__}
    return {'event': 'completed', 'task_id': task_id}


def watch(authenticate_worker, interval, *, once=False):
    delay = interval
    while True:
        started = time.monotonic()
        result = step(authenticate_worker())
        if result['event'] != 'idle':
            print(json.dumps(dict(result, elapsed_ms=1000*(time.monotonic()-started), updated_at=time.time())), flush=True)
        if once and result['event'] in ('idle', 'model_unavailable'):
            return
        if result['event'] == 'model_unavailable':
            delay = min(max(delay*2, 10), 300)
        else:
            delay = interval
        if result['event'] != 'completed':
            time.sleep(delay)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    group=p.add_mutually_exclusive_group(required=True)
    group.add_argument('--task-id')
    group.add_argument('--new-run-case')
    group.add_argument('--watch',action='store_true',help='keep processing the queue; retries are bounded, then a human takes over')
    p.add_argument('--revision',type=int)
    p.add_argument('--interval',type=float,default=5)
    p.add_argument('--once',action='store_true',help='with --watch: exit when nothing is runnable now')
    args=p.parse_args()
    if not 0.1 <= args.interval <= 300:
        p.error('interval must be 0.1..300 seconds')
    def worker():return authenticate('Bearer '+os.environ.get('FK_INVESTIGATOR_TOKEN',''))
    if args.watch:
        return watch(worker,args.interval,once=args.once)
    ctx=worker()
    if args.new_run_case:
        result=new_run(ctx,args.new_run_case,args.revision)
    else:result=run_task(args.task_id,ctx)
    print(json.dumps(result,ensure_ascii=False,allow_nan=False))
if __name__=='__main__':main()
