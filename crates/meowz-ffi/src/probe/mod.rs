//! Bounded, cancellable measurements through a running engine's outbounds.

use std::ffi::c_char;
use std::sync::Arc;
use std::time::{Duration, Instant};

use meowz_api::probe::{run_probe, ProbeError, ProbeRequest};
use parking_lot::{Condvar, Mutex};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::{runtime::ready, Bytes, EngineHandle, Status};

pub struct Probe {
    cancel: CancellationToken,
    result: Mutex<Option<Value>>,
    changed: Condvar,
}

impl Probe {
    fn finish(&self, result: Result<Value, ProbeError>) {
        let mut answer = self.result.lock();
        if answer.is_none() {
            *answer = Some(result.unwrap_or_else(|error| error.to_json()));
            self.changed.notify_all();
        }
    }
}

struct Job(Arc<Probe>);

impl Drop for Job {
    fn drop(&mut self) {
        self.0
            .finish(Err(ProbeError::new("engine-stopped", "the engine stopped")));
    }
}

/// # Safety
/// The engine handle, request bytes and output slot are live through the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_probe_start(
    engine: *const EngineHandle,
    request_json: Bytes,
    out: *mut *mut Arc<Probe>,
) -> Status {
    let (Some(engine), Some(out)) = (unsafe { (engine.as_ref(), out.as_mut()) }) else {
        return Status::Invalid;
    };
    *out = std::ptr::null_mut();
    let Some(json) = (unsafe { request_json.to_string(8192) }) else {
        return Status::Invalid;
    };
    let Ok(request) = serde_json::from_str::<ProbeRequest>(&json) else {
        return Status::Invalid;
    };
    if request.validate().is_err() {
        return Status::Invalid;
    }
    let ready = match ready(engine) {
        Ok(ready) => ready,
        Err(status) => return status,
    };
    let Ok(permit) = Arc::clone(&engine.probe_slots).try_acquire_owned() else {
        return Status::Busy;
    };
    let cancel = engine.stop.child_token();
    let probe = Arc::new(Probe {
        cancel,
        result: Mutex::default(),
        changed: Condvar::new(),
    });
    let job = Job(Arc::clone(&probe));
    let epoch = ready.tunnel.resolver().reply_epoch();
    let runtime = ready.runtime.clone();
    runtime.spawn(async move {
        let _permit = permit;
        let result = tokio::select! {
            biased;
            () = job.0.cancel.cancelled() => {
                Err(ProbeError::new("cancelled", "the probe was cancelled"))
            }
            () = epoch.retired() => {
                Err(ProbeError::new("expired", "the network or resolver changed"))
            }
            result = run_probe(
                &ready.tunnel,
                &ready.proxies,
                &request,
                job.0.cancel.clone(),
            ) => result,
        };
        job.0.finish(result);
    });
    *out = Box::into_raw(Box::new(probe));
    Status::Ok
}

/// # Safety
/// The caller retains the probe handle and writable output slots for the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_probe_wait(
    probe: *const Arc<Probe>,
    timeout_ms: u32,
    buffer: *mut c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    let Some(probe) = (unsafe { probe.as_ref() }) else {
        return Status::Invalid;
    };
    let end = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
    let mut result = probe.result.lock();
    while result.is_none() {
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Status::Timeout;
        }
        probe.changed.wait_for(&mut result, remaining);
    }
    unsafe { crate::history::write_result(Ok(result.as_ref()), buffer, capacity, required) }
}

/// # Safety
/// The caller retains a live probe handle.
#[no_mangle]
pub unsafe extern "C" fn meowz_probe_cancel(probe: *const Arc<Probe>) -> Status {
    let Some(probe) = (unsafe { probe.as_ref() }) else {
        return Status::Invalid;
    };
    probe.cancel.cancel();
    Status::Ok
}

/// # Safety
/// The caller exclusively owns the live probe handle.
#[no_mangle]
pub unsafe extern "C" fn meowz_probe_release(probe: *mut Arc<Probe>) {
    if !probe.is_null() {
        let probe = unsafe { Box::from_raw(probe) };
        probe.cancel.cancel();
    }
}
