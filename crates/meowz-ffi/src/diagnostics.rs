use std::ffi::c_char;
use std::path::Path;

use crate::{AttachmentHandle, Bytes, EngineHandle, Status};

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
                let resources = Path::new(&resources).canonicalize()?;
                anyhow::ensure!(
                    resources.is_dir(),
                    "config resource path is not a directory"
                );
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(meowz_config::validate_config_in_dir(&yaml, &resources))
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
            Status::Invalid
        }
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
