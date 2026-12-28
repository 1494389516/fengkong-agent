//! In-process coordination for the decision service. All waits release the GIL.
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use pyo3::exceptions::{PyTimeoutError, PyValueError};
use pyo3::prelude::*;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn deadline(timeout: f64) -> PyResult<Instant> {
    Duration::try_from_secs_f64(timeout)
        .ok()
        .and_then(|wait| Instant::now().checked_add(wait))
        .ok_or_else(|| PyValueError::new_err("invalid timeout"))
}

struct Waiter {
    id: u64,
    ready: Arc<Condvar>,
    since: Instant,
}

/// Queue of waiters; the front entry owns the turn.
#[derive(Default)]
struct Queue {
    next_id: u64,
    waiters: VecDeque<Waiter>,
    acquired: u64,
    timeouts: u64,
    wait_total: Duration,
    wait_max: Duration,
}

impl Queue {
    fn record_wait(&mut self, since: Instant) {
        let waited = since.elapsed();
        self.wait_total += waited;
        self.wait_max = self.wait_max.max(waited);
    }
}

type SharedQueue = Arc<Mutex<Queue>>;

fn acquire(queue: &SharedQueue, deadline: Instant, next: bool) -> Option<u64> {
    let ready = Arc::new(Condvar::new());
    let since = Instant::now();
    let mut state = lock(queue);
    let id = state.next_id;
    state.next_id += 1;
    let position = if next {
        state.waiters.len().min(1)
    } else {
        state.waiters.len()
    };
    let waiter = Waiter {
        id,
        ready: ready.clone(),
        since,
    };
    state.waiters.insert(position, waiter);
    while state.waiters.front().map(|w| w.id) != Some(id) {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            state.waiters.retain(|w| w.id != id);
            state.timeouts += 1;
            state.record_wait(since);
            return None;
        }
        state = ready
            .wait_timeout(state, left)
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .0;
    }
    state.acquired += 1;
    state.record_wait(since);
    Some(id)
}

fn release(queue: &SharedQueue) {
    let mut state = lock(queue);
    state.waiters.pop_front();
    if let Some(waiter) = state.waiters.front() {
        waiter.ready.notify_one();
    }
}

/// An owned turn. Dropping it hands the turn to the next waiter.
#[pyclass]
struct Turn {
    queue: Option<SharedQueue>,
}

#[pymethods]
impl Turn {
    fn release(&mut self) {
        if let Some(queue) = self.queue.take() {
            release(&queue);
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.release();
    }
}

/// First-come, first-served mutual exclusion per key.
#[pyclass(frozen)]
#[derive(Default)]
struct FairQueue {
    queues: Mutex<HashMap<String, SharedQueue>>,
}

#[pymethods]
impl FairQueue {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    /// `next` waits only for the current owner; callers must bound its use to avoid starvation.
    #[pyo3(signature = (key, timeout, next=false))]
    fn acquire(&self, py: Python<'_>, key: String, timeout: f64, next: bool) -> PyResult<Turn> {
        let deadline = deadline(timeout)?;
        let queue = lock(&self.queues).entry(key).or_default().clone();
        match py.detach(|| acquire(&queue, deadline, next)) {
            Some(_) => Ok(Turn { queue: Some(queue) }),
            None => Err(PyTimeoutError::new_err("write queue timeout")),
        }
    }

    /// Number of callers holding or waiting for the turn.
    fn depth(&self, key: &str) -> usize {
        let queue = lock(&self.queues).get(key).cloned();
        queue.map_or(0, |q| lock(&q).waiters.len())
    }

    /// Returns (waiting, oldest_wait, acquired, timeouts, wait_total, wait_max), times in seconds.
    /// Current values exclude the owner; totals cover every finished wait, including timeouts.
    fn stats(&self, key: &str) -> (usize, f64, u64, u64, f64, f64) {
        let Some(queue) = lock(&self.queues).get(key).cloned() else {
            return Default::default();
        };
        let state = lock(&queue);
        let waiting = state.waiters.iter().skip(1);
        let oldest = waiting.map(|w| w.since.elapsed()).max().unwrap_or_default();
        (
            state.waiters.len().saturating_sub(1),
            oldest.as_secs_f64(),
            state.acquired,
            state.timeouts,
            state.wait_total.as_secs_f64(),
            state.wait_max.as_secs_f64(),
        )
    }
}

#[derive(Default)]
struct Runs {
    running: bool,
    started: u64,
    succeeded: u64,
}

type SharedRuns = Arc<(Mutex<Runs>, Condvar)>;

/// Returns the run to execute, or None once another caller's run covers this one.
fn claim(runs: &SharedRuns, deadline: Instant) -> Result<Option<u64>, ()> {
    let (mutex, changed) = &**runs;
    let mut state = lock(mutex);
    // A run already in progress may have missed this caller's data.
    let needed = state.started + 1;
    loop {
        if state.succeeded >= needed {
            return Ok(None);
        }
        if !state.running {
            state.running = true;
            state.started += 1;
            return Ok(Some(state.started));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(());
        }
        state = changed
            .wait_timeout(state, left)
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .0;
    }
}

fn finish(runs: &SharedRuns, run: u64, ok: bool) {
    let (mutex, changed) = &**runs;
    let mut state = lock(mutex);
    state.running = false;
    if ok {
        state.succeeded = run;
    }
    changed.notify_all();
}

/// Merges concurrent calls per key into runs that start after each caller arrived.
#[pyclass(frozen)]
#[derive(Default)]
struct Coalescer {
    keys: Mutex<HashMap<String, SharedRuns>>,
}

#[pymethods]
impl Coalescer {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    /// Returns True if this caller ran `work`, False if another caller's successful run covers it.
    /// A failed run raises only in the caller that ran it; waiting callers then retry.
    fn run(
        &self,
        py: Python<'_>,
        key: String,
        work: Bound<'_, PyAny>,
        timeout: f64,
    ) -> PyResult<bool> {
        let deadline = deadline(timeout)?;
        let runs = lock(&self.keys).entry(key).or_default().clone();
        match py.detach(|| claim(&runs, deadline)) {
            Err(()) => Err(PyTimeoutError::new_err("shared run timeout")),
            Ok(None) => Ok(false),
            Ok(Some(run)) => {
                let result = work.call0();
                finish(&runs, run, result.is_ok());
                result.map(|_| true)
            }
        }
    }
}

#[pymodule]
fn fk_concurrency(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<FairQueue>()?;
    m.add_class::<Turn>()?;
    m.add_class::<Coalescer>()?;
    Ok(())
}
