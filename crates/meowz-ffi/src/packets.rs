use std::collections::VecDeque;
use std::ffi::c_void;
use std::io;
use std::sync::Arc;

use meowz_listener::tun::embedded::PacketDevice;
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::engine::AttachmentState;
use crate::{attachment, AttachmentConfig, AttachmentHandle, EngineHandle, Status};

const CAPACITY: usize = 64;
const MAX_PACKET: usize = 65535;
const READABLE: u32 = 1;
const WRITABLE: u32 = 2;

pub(crate) type ReadyCallback = unsafe extern "C" fn(*mut c_void, u32);

#[repr(C)]
pub struct View {
    data: *const u8,
    len: usize,
}

#[repr(C)]
pub struct Buffer {
    data: *mut u8,
    capacity: usize,
    len: usize,
}

#[derive(Default)]
struct State {
    input: VecDeque<Vec<u8>>,
    output: VecDeque<Vec<u8>>,
    armed: u32,
}

pub(crate) struct Queues {
    state: Mutex<State>,
    input_added: Notify,
    output_space: Notify,
    context: usize,
    notify: Option<ReadyCallback>,
}

impl State {
    fn ready(&self) -> u32 {
        (u32::from(!self.output.is_empty()) * READABLE)
            | (u32::from(self.input.len() < CAPACITY) * WRITABLE)
    }

    fn take_ready(&mut self) -> u32 {
        let ready = self.armed & self.ready();
        self.armed &= !ready;
        ready
    }

    fn arm(&mut self, interests: u32) -> u32 {
        let ready = self.ready() & interests;
        self.armed = (self.armed & !interests) | (interests & !ready);
        ready
    }
}

impl Queues {
    fn notify(&self, bits: u32) {
        if bits != 0 {
            if let Some(callback) = self.notify {
                // SAFETY: packet pumps have not acknowledged stopping; the context is live.
                unsafe { callback(std::ptr::with_exposed_provenance_mut(self.context), bits) };
            }
        }
    }
}

struct PacketQueues(Arc<Queues>);

impl PacketDevice for PacketQueues {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let packet = {
                let mut state = self.0.state.lock();
                state
                    .input
                    .pop_front()
                    .map(|packet| (packet, state.take_ready()))
            };
            if let Some((packet, ready)) = packet {
                self.0.notify(ready);
                buf[..packet.len()].copy_from_slice(&packet);
                return Ok(packet.len());
            }
            self.0.input_added.notified().await;
        }
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        loop {
            let ready = {
                let mut state = self.0.state.lock();
                if state.output.len() < CAPACITY {
                    state.output.push_back(packet.to_vec());
                    Some(state.take_ready())
                } else {
                    None
                }
            };
            if let Some(ready) = ready {
                self.0.notify(ready);
                return Ok(());
            }
            self.0.output_space.notified().await;
        }
    }
}

fn queues(attachment: Option<&AttachmentHandle>) -> Result<&Queues, Status> {
    let attachment = attachment.ok_or(Status::Invalid)?;
    if attachment.stop.is_cancelled()
        || matches!(*attachment.state.borrow(), AttachmentState::Stopped(_))
    {
        return Err(Status::Closed);
    }
    attachment.packets.as_deref().ok_or(Status::Unsupported)
}

/// # Safety
/// The caller provides a live engine, the config and a writable output handle.
#[no_mangle]
pub unsafe extern "C" fn meowz_attachment_from_packets(
    handle: *const EngineHandle,
    config: *const AttachmentConfig,
    out: *mut *mut AttachmentHandle,
) -> Status {
    let (Some(engine), Some(out)) = (unsafe { handle.as_ref() }, unsafe { out.as_mut() }) else {
        return Status::Invalid;
    };
    *out = std::ptr::null_mut();
    let (config_tun, overlay, exit) = match unsafe { attachment::settings(config) } {
        Ok(settings) => settings,
        Err(status) => return status,
    };
    if !overlay.is_empty() {
        return Status::Unsupported;
    }
    let config = unsafe { &*config };
    let queues = Arc::new(Queues {
        state: Mutex::default(),
        input_added: Notify::new(),
        output_space: Notify::new(),
        context: config.context.expose_provenance(),
        notify: config.on_packets_ready,
    });
    let device = PacketQueues(Arc::clone(&queues));
    attachment::launch(
        engine,
        out,
        exit,
        Some(queues),
        move |worker, owner, tunnel| async move {
            attachment::forward(&worker, &owner, tunnel, config_tun, device).await
        },
    )
}

/// # Safety
/// The caller provides a live attachment and a writable output mask.
#[no_mangle]
pub unsafe extern "C" fn meowz_packets_arm(
    handle: *const AttachmentHandle,
    interests: u32,
    ready: *mut u32,
) -> Status {
    let Some(ready) = (unsafe { ready.as_mut() }) else {
        return Status::Invalid;
    };
    *ready = 0;
    if interests & !(READABLE | WRITABLE) != 0 {
        return Status::Invalid;
    }
    let queues = match queues(unsafe { handle.as_ref() }) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let mut state = queues.state.lock();
    *ready = state.arm(interests);
    Status::Ok
}

/// # Safety
/// All descriptors and their packet slices must be readable for this call.
#[no_mangle]
pub unsafe extern "C" fn meowz_packets_submit(
    handle: *const AttachmentHandle,
    packets: *const View,
    count: usize,
    accepted: *mut usize,
) -> Status {
    let Some(accepted) = (unsafe { accepted.as_mut() }) else {
        return Status::Invalid;
    };
    *accepted = 0;
    if packets.is_null() || count > CAPACITY {
        return Status::Invalid;
    }
    let queues = match queues(unsafe { handle.as_ref() }) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let mut state = queues.state.lock();
    for packet in unsafe { std::slice::from_raw_parts(packets, count) } {
        if state.input.len() >= CAPACITY {
            return Status::WouldBlock;
        }
        if packet.data.is_null() || packet.len == 0 || packet.len > MAX_PACKET {
            return Status::Invalid;
        }
        state
            .input
            .push_back(unsafe { std::slice::from_raw_parts(packet.data, packet.len) }.to_vec());
        *accepted += 1;
        queues.input_added.notify_one();
    }
    Status::Ok
}

/// # Safety
/// The caller provides writable descriptors and non-overlapping output buffers.
#[no_mangle]
pub unsafe extern "C" fn meowz_packets_drain(
    handle: *const AttachmentHandle,
    packets: *mut Buffer,
    capacity: usize,
    written: *mut usize,
) -> Status {
    let Some(written) = (unsafe { written.as_mut() }) else {
        return Status::Invalid;
    };
    *written = 0;
    if packets.is_null() || capacity > CAPACITY {
        return Status::Invalid;
    }
    let queues = match queues(unsafe { handle.as_ref() }) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let mut state = queues.state.lock();
    for buffer in unsafe { std::slice::from_raw_parts_mut(packets, capacity) } {
        let Some(packet) = state.output.front() else {
            return Status::Ok;
        };
        buffer.len = packet.len();
        if buffer.capacity < packet.len() {
            return Status::BufferTooSmall;
        }
        if buffer.data.is_null() {
            return Status::Invalid;
        }
        unsafe { std::ptr::copy_nonoverlapping(packet.as_ptr(), buffer.data, packet.len()) };
        state.output.pop_front();
        *written += 1;
        queues.output_space.notify_one();
    }
    Status::Ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reading_and_arming_cannot_miss_an_intervening_packet() {
        let mut state = State::default();
        assert!(state.output.pop_front().is_none());
        state.output.push_back(vec![1]);
        assert_eq!(state.arm(READABLE), READABLE);
        assert_eq!(state.take_ready(), 0);
        assert_eq!(state.output.pop_front(), Some(vec![1]));
        assert_eq!(state.arm(READABLE), 0);
        state.output.push_back(vec![2]);
        assert_eq!(state.take_ready(), READABLE);
        assert_eq!(state.take_ready(), 0);
    }

    #[test]
    fn freeing_capacity_before_or_after_arming_is_observable() {
        let mut state = State::default();
        state.input.resize(CAPACITY, vec![1]);
        assert_eq!(state.arm(WRITABLE), 0);
        state.input.pop_front();
        assert_eq!(state.take_ready(), WRITABLE);
        assert_eq!(state.take_ready(), 0);
        state.input.resize(CAPACITY, vec![1]);
        state.input.pop_front();
        assert_eq!(state.arm(WRITABLE), WRITABLE);
        assert_eq!(state.take_ready(), 0);
    }
}
