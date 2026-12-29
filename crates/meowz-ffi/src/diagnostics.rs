use std::ffi::c_char;
use std::path::Path;

use crate::{AttachmentHandle, Bytes, EngineHandle, Status};
use meowz_config::PreparedFallbackGeoIp;

#[derive(Clone, Copy, Default)]
pub(crate) struct DnsChecks {
    pub require_geoip: bool,
    pub proxy: meowz_config::DnsProxyChecks,
}

impl DnsChecks {
    pub fn from_flags(flags: u32) -> Option<Self> {
        Some(Self {
            require_geoip: flags & 1 != 0,
            proxy: Self::proxy_from_flags(flags & !1)?,
        })
    }

    pub fn proxy_from_flags(flags: u32) -> Option<meowz_config::DnsProxyChecks> {
        use meowz_config::DnsProxyChecks;
        match flags {
            0 => Some(DnsProxyChecks::None),
            2 => Some(DnsProxyChecks::All),
            8 => Some(DnsProxyChecks::Primary),
            _ => None,
        }
    }
}

pub(crate) fn config_status(error: &anyhow::Error) -> Status {
    use meowz_config::DnsAdmissionError;
    match error.downcast_ref::<DnsAdmissionError>() {
        Some(DnsAdmissionError::GeoIpUnavailable) => Status::DnsGeoIpUnavailable,
        Some(DnsAdmissionError::ProxyUnavailable { .. }) => Status::DnsProxyUnavailable,
        Some(DnsAdmissionError::ProxyUdpUnsupported { .. }) => Status::DnsProxyUdpUnsupported,
        None => Status::Invalid,
    }
}

/// Write a NUL-terminated string when space permits, returning the required size
/// including the terminator. A zero-capacity call can query the size.
pub(crate) unsafe fn copy_message(
    message: &str,
    buffer: *mut c_char,
    capacity: usize,
    required: *mut usize,
) {
    if let Some(required) = unsafe { required.as_mut() } {
        *required = message.len() + 1;
    }
    if !buffer.is_null() && capacity > message.len() {
        unsafe {
            std::ptr::copy_nonoverlapping(message.as_ptr(), buffer.cast(), message.len());
            buffer.add(message.len()).write(0);
        }
    } else if !buffer.is_null() && capacity != 0 {
        unsafe { buffer.write(0) };
    }
}

/// # Safety
/// The byte slices and optional output storage are valid for the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_config_validate(
    yaml: Bytes,
    resources: Bytes,
    error: *mut c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    unsafe {
        meowz_config_validate_ex(
            yaml,
            resources,
            0,
            std::ptr::null(),
            error,
            capacity,
            required,
        )
    }
}

/// # Safety
/// The byte slices and optional output storage are valid for the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_config_validate_ex(
    yaml: Bytes,
    resources: Bytes,
    flags: u32,
    snapshot: *const PreparedFallbackGeoIp,
    error: *mut c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    let structure_only = flags & 4 != 0;
    let Some(checks) = DnsChecks::from_flags(flags & !4).filter(|_| !structure_only || flags == 4)
    else {
        return Status::Invalid;
    };
    let snapshot = unsafe { snapshot.as_ref() };
    if snapshot.is_some() && !checks.require_geoip {
        return Status::Invalid;
    }
    let (Some(yaml), Some(resources)) =
        (unsafe { (yaml.to_string(8 * 1024 * 1024), resources.to_string(4096)) })
    else {
        unsafe {
            copy_message(
                "invalid YAML or resource-directory input",
                error,
                capacity,
                required,
            );
        };
        return Status::Invalid;
    };
    let result = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("meowz-validate".into())
            .spawn_scoped(scope, move || {
                if structure_only {
                    meowz_config::parse_raw_yaml(&yaml)?;
                    return Ok(());
                }
                let resources = Path::new(&resources).canonicalize()?;
                anyhow::ensure!(
                    resources.is_dir(),
                    "config resource path is not a directory"
                );
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(meowz_config::validate_config_in_dir_with_dns(
                        &yaml,
                        &resources,
                        checks.require_geoip,
                        checks.proxy,
                        snapshot,
                    ))
            })?
            .join()
            .map_err(|_| anyhow::anyhow!("configuration validation task failed"))?
    });
    match result {
        Ok(()) => {
            unsafe { copy_message("", error, capacity, required) };
            Status::Ok
        }
        Err(reason) => {
            unsafe { copy_message(&format!("{reason:#}"), error, capacity, required) };
            config_status(&reason)
        }
    }
}

/// # Safety
/// Input bytes, the output slot and optional diagnostic storage are valid.
#[no_mangle]
pub unsafe extern "C" fn meowz_fallback_geoip_create(
    encoded: Bytes,
    out: *mut *mut PreparedFallbackGeoIp,
    error: *mut c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    let Some(out) = (unsafe { out.as_mut() }) else {
        return Status::Invalid;
    };
    *out = std::ptr::null_mut();
    if encoded.data.is_null() || !(1..=PreparedFallbackGeoIp::MAX_BYTES).contains(&encoded.len) {
        unsafe { copy_message("invalid Country database size", error, capacity, required) };
        return Status::DnsGeoIpUnavailable;
    }
    let bytes = unsafe { std::slice::from_raw_parts(encoded.data, encoded.len) };
    match PreparedFallbackGeoIp::from_bytes(bytes.to_vec()) {
        Ok(snapshot) => {
            *out = Box::into_raw(Box::new(snapshot));
            unsafe { copy_message("", error, capacity, required) };
            Status::Ok
        }
        Err(reason) => {
            unsafe { copy_message(&format!("{reason:#}"), error, capacity, required) };
            Status::DnsGeoIpUnavailable
        }
    }
}

/// # Safety
/// The host owns the snapshot and no call is concurrently borrowing it.
#[no_mangle]
pub unsafe extern "C" fn meowz_fallback_geoip_release(snapshot: *mut PreparedFallbackGeoIp) {
    if !snapshot.is_null() {
        drop(unsafe { Box::from_raw(snapshot) });
    }
}

/// # Safety
/// The handle and optional output storage are valid for the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_error(
    engine: *const EngineHandle,
    buffer: *mut c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    let Some(engine) = (unsafe { engine.as_ref() }) else {
        return Status::Invalid;
    };
    let state = engine.state.lock();
    unsafe {
        copy_message(
            state.error.as_deref().unwrap_or(""),
            buffer,
            capacity,
            required,
        );
    };
    Status::Ok
}

/// # Safety
/// The handle and optional output storage are valid for the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_attachment_error(
    attachment: *const AttachmentHandle,
    buffer: *mut c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    let Some(attachment) = (unsafe { attachment.as_ref() }) else {
        return Status::Invalid;
    };
    let error = attachment.error.lock();
    unsafe { copy_message(error.as_deref().unwrap_or(""), buffer, capacity, required) };
    Status::Ok
}

/// Return current Mixed socket state as JSON. The state belongs to the
/// attachment and is independent of TUN readiness.
///
/// # Safety
/// The handle and optional output storage are valid for the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_attachment_mixed_status(
    attachment: *const AttachmentHandle,
    buffer: *mut c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    let Some(_attachment) = (unsafe { attachment.as_ref() }) else {
        return Status::Invalid;
    };
    #[cfg(any(target_os = "android", test))]
    {
        let text = _attachment.mixed.lock().to_json().to_string();
        unsafe { copy_message(&text, buffer, capacity, required) };
        Status::Ok
    }
    #[cfg(not(any(target_os = "android", test)))]
    {
        let _ = (buffer, capacity, required);
        Status::Unsupported
    }
}
