//! Persistent records can be read by the host after its engine has stopped.

use std::ffi::c_char;
use std::path::PathBuf;

use meowz_common::{logbook, traffic_ledger};
use serde::Deserialize;

use crate::{Bytes, EngineHandle, Status};

pub(crate) const AVAILABLE: bool = cfg!(all(
    feature = "full",
    not(any(target_os = "ios", target_os = "tvos"))
));

/// # Safety
/// The engine handle and input slices are valid throughout the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_record_network_change(
    engine: *const EngineHandle,
    generation: u64,
    warning: u32,
    message: Bytes,
    fields_json: Bytes,
) -> Status {
    let (Some(engine), Some(message), Some(fields)) = (unsafe {
        (
            engine.as_ref(),
            message.to_string(logbook::MAX_MESSAGE),
            fields_json.to_string(16 * 1024),
        )
    }) else {
        return Status::Invalid;
    };
    if !AVAILABLE {
        return Status::Unsupported;
    }
    let level = match warning {
        0 => logbook::Level::Info,
        1 => logbook::Level::Warning,
        _ => return Status::Invalid,
    };
    if message.trim().is_empty() || message.chars().any(char::is_control) {
        return Status::Invalid;
    }
    let fields = if fields.is_empty() {
        serde_json::Map::new()
    } else {
        let Ok(fields) =
            serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&fields)
        else {
            return Status::Invalid;
        };
        fields
    };

    // Keep the generation and active engine stable until the event enters
    // the logbook. Its writer drains queued events when the engine stops.
    let state = engine.state.lock();
    if engine.stop.is_cancelled() {
        return Status::Closed;
    }
    if state.ready.is_none() {
        return Status::Busy;
    }
    if state.network_generation != generation {
        return Status::Expired;
    }
    if !logbook::enabled() {
        return Status::Unsupported;
    }
    let mut event = logbook::event("network.change", level, message);
    for (key, value) in fields {
        event = event.field(&key, value);
    }
    event.record();
    Status::Ok
}

#[derive(Default)]
pub(crate) struct TrafficContext {
    label: String,
    zone: traffic_ledger::TimeZone,
}

impl TrafficContext {
    pub(crate) fn apply(&self) {
        traffic_ledger::set_time_zone(self.zone);
        traffic_ledger::set_interface(&self.label);
    }
}

/// # Safety
/// The live handle and the label's storage are valid through the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_set_traffic_context(
    engine: *const EngineHandle,
    generation: u64,
    network_label: Bytes,
    utc_offset: i32,
    next_change: i64,
    next_utc_offset: i32,
) -> Status {
    let (Some(engine), Some(label)) = (unsafe { (engine.as_ref(), network_label.to_string(128)) })
    else {
        return Status::Invalid;
    };
    if !AVAILABLE {
        return Status::Unsupported;
    }
    let within_day = |offset| (-86_399..=86_399).contains(&offset);
    if label.chars().any(char::is_control)
        || !within_day(utc_offset)
        || (next_change != 0 && !within_day(next_utc_offset))
    {
        return Status::Invalid;
    }
    engine.set_traffic_context(
        generation,
        TrafficContext {
            label,
            zone: traffic_ledger::TimeZone {
                offset: utc_offset,
                next: (next_change != 0).then_some((next_change, next_utc_offset)),
            },
        },
    )
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct LedgerQuery {
    from: Option<String>,
    to: Option<String>,
    by: traffic_ledger::GroupBy,
    host: Option<String>,
    app: Option<String>,
    policy: Option<String>,
    interface: Option<String>,
    #[serde(default)]
    sort: traffic_ledger::Sort,
    #[serde(default)]
    order: traffic_ledger::Order,
    limit: Option<u32>,
    #[serde(default)]
    offset: u32,
}

impl LedgerQuery {
    fn parse(self) -> Result<traffic_ledger::Query, Status> {
        let today = traffic_ledger::today();
        let day = |value: Option<String>| {
            value.map_or(Ok(today), |date| {
                traffic_ledger::day_of_date(&date).ok_or(Status::Invalid)
            })
        };
        let (from, to) = (day(self.from)?, day(self.to)?);
        if from > to {
            return Err(Status::Invalid);
        }
        Ok(traffic_ledger::Query {
            from,
            to,
            by: self.by,
            host: self.host,
            app: self.app,
            policy: self.policy,
            interface: self.interface,
            sort: self.sort,
            order: self.order,
            limit: self.limit,
            offset: self.offset,
        })
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct LogQuery {
    limit: Option<usize>,
    before: Option<u64>,
    since: Option<u64>,
    level: Option<String>,
    kind: Option<String>,
    subject: Option<String>,
}

impl LogQuery {
    fn parse(self) -> Result<logbook::Query, Status> {
        Ok(logbook::Query {
            limit: self.limit,
            before: self.before,
            since: self.since,
            level: self
                .level
                .as_deref()
                .map(str::parse)
                .transpose()
                .map_err(|_| Status::Invalid)?,
            kind: self.kind,
            subject: self.subject,
        })
    }
}

unsafe fn home(bytes: Bytes) -> Result<PathBuf, Status> {
    let path = unsafe { bytes.to_string(4096) }.ok_or(Status::Invalid)?;
    let path = PathBuf::from(path);
    if !path.is_absolute() {
        return Err(Status::Invalid);
    }
    Ok(path)
}

unsafe fn query<Q: for<'de> Deserialize<'de> + Default>(input: Bytes) -> Result<Q, Status> {
    let input = unsafe { input.to_string(16 * 1024) }.ok_or(Status::Invalid)?;
    if input.is_empty() {
        return Ok(Q::default());
    }
    serde_json::from_str(&input).map_err(|_| Status::Invalid)
}

/// # Safety
/// Inputs and writable output storage are valid through the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_history_read_traffic(
    data_dir: Bytes,
    query_json: Bytes,
    buffer: *mut c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    let result = (|| {
        let dir = unsafe { home(data_dir) }?.join(traffic_ledger::DIR_NAME);
        let query = unsafe { query::<LedgerQuery>(query_json) }?.parse()?;
        traffic_ledger::read(&dir, &query).map_err(|error| history_error(error.kind()))
    })();
    unsafe { write_result(result, buffer, capacity, required) }
}

/// # Safety
/// Inputs and writable output storage are valid through the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_history_read_events(
    data_dir: Bytes,
    query_json: Bytes,
    buffer: *mut c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    let result = (|| {
        let dir = unsafe { home(data_dir) }?.join(logbook::DIR_NAME);
        let query = unsafe { query::<LogQuery>(query_json) }?.parse()?;
        logbook::read(&dir, &query).map_err(|error| history_error(error.kind()))
    })();
    unsafe { write_result(result, buffer, capacity, required) }
}

/// # Safety
/// The data directory slice is readable through the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_history_clear_traffic(data_dir: Bytes) -> Status {
    let result = unsafe { home(data_dir) }.and_then(|dir| {
        traffic_ledger::clear_at(&dir.join(traffic_ledger::DIR_NAME))
            .map_err(|error| history_error(error.kind()))
    });
    result.err().unwrap_or(Status::Ok)
}

fn history_error(error: std::io::ErrorKind) -> Status {
    match error {
        std::io::ErrorKind::Unsupported => Status::Unsupported,
        _ => Status::Failed,
    }
}

pub(crate) unsafe fn write_result<T: serde::Serialize>(
    result: Result<T, Status>,
    buffer: *mut c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    let value = match result {
        Ok(value) => value,
        Err(status) => return status,
    };
    let Ok(json) = serde_json::to_string(&value) else {
        return Status::Failed;
    };
    unsafe { crate::diagnostics::copy_message(&json, buffer, capacity, required) };
    if buffer.is_null() || capacity <= json.len() {
        Status::BufferTooSmall
    } else {
        Status::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_query_defaults_and_explicit_order_are_abi_compatible() {
        let parse = |text| {
            serde_json::from_str::<LedgerQuery>(text)
                .unwrap()
                .parse()
                .ok()
                .unwrap()
        };
        let old = parse("{}");
        assert_eq!(old.sort, traffic_ledger::Sort::Bytes);
        assert_eq!(old.order, traffic_ledger::Order::Desc);
        assert_eq!((old.limit, old.offset), (None, 0));
        let ordered = parse(r#"{"by":"app","sort":"lastSeen","order":"asc","limit":2,"offset":1}"#);
        assert_eq!(ordered.sort, traffic_ledger::Sort::LastSeen);
        assert_eq!(ordered.order, traffic_ledger::Order::Asc);
        assert_eq!((ordered.limit, ordered.offset), (Some(2), 1));
        for bad in [
            r#"{"sort":"today"}"#,
            r#"{"order":"abc"}"#,
            r#"{"offset":-1}"#,
        ] {
            assert!(serde_json::from_str::<LedgerQuery>(bad).is_err());
        }
    }
}
