use std::collections::VecDeque;
use std::ffi::c_void;
use std::io;
use std::sync::Arc;

use meowz_common::packet_epoch::PacketEpoch;
use meowz_listener::tun::embedded::PacketDevice;
use parking_lot::{Mutex, MutexGuard};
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
    output: VecDeque<OutputPacket>,
    armed: u32,
}

pub(crate) struct OutputPacket {
    pub(crate) data: Vec<u8>,
    pub(crate) epoch: Option<PacketEpoch>,
}

impl OutputPacket {
    fn current(&self) -> bool {
        self.epoch.as_ref().is_none_or(PacketEpoch::is_current)
    }
}

pub(crate) struct Queues {
    state: Mutex<State>,
    input_added: Notify,
    output_space: Notify,
    context: usize,
    notify: Option<ReadyCallback>,
    #[cfg(all(feature = "zerotier", any(target_os = "android", test)))]
    companion: Option<Companion>,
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

    fn discard_retired(&mut self) -> bool {
        let len = self.output.len();
        self.output.retain(OutputPacket::current);
        self.output.len() != len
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

pub(crate) struct PacketQueues(Arc<Queues>);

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
                #[cfg(all(feature = "zerotier", any(target_os = "android", test)))]
                if let Some(companion) = &self.0.companion {
                    companion.input_space.notify_one();
                }
                buf[..packet.len()].copy_from_slice(&packet);
                return Ok(packet.len());
            }
            self.0.input_added.notified().await;
        }
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.enqueue(packet, None).await;
        Ok(())
    }

    async fn send_dns(&self, packet: &[u8], epoch: PacketEpoch) -> io::Result<()> {
        tokio::select! {
            biased;
            () = epoch.retired() => {}
            () = self.enqueue(packet, Some(&epoch)) => {}
        }
        Ok(())
    }
}

impl PacketQueues {
    async fn enqueue(&self, packet: &[u8], epoch: Option<&PacketEpoch>) {
        loop {
            let ready = {
                let mut state = self.0.state.lock();
                let _delivery = match epoch {
                    Some(epoch) => match epoch.acquire() {
                        Some(delivery) => Some(delivery),
                        None => return,
                    },
                    None => None,
                };
                if epoch.is_some() || state.output.len() == CAPACITY {
                    state.discard_retired();
                }
                if state.output.len() < CAPACITY {
                    state.output.push_back(OutputPacket {
                        data: packet.to_vec(),
                        epoch: epoch.cloned(),
                    });
                    Some(state.take_ready())
                } else {
                    None
                }
            };
            if let Some(ready) = ready {
                self.0.notify(ready);
                #[cfg(all(feature = "zerotier", any(target_os = "android", test)))]
                if let Some(companion) = &self.0.companion {
                    companion.output_added.notify_one();
                }
                return;
            }
            self.0.output_space.notified().await;
        }
    }
}

#[cfg(all(feature = "zerotier", any(target_os = "android", test)))]
#[derive(Default)]
struct Companion {
    input_space: Notify,
    output_added: Notify,
}

#[cfg(all(feature = "zerotier", any(target_os = "android", test)))]
impl PacketQueues {
    pub(crate) fn pair() -> (Self, Self) {
        let queues = Arc::new(Queues {
            state: Mutex::default(),
            input_added: Notify::new(),
            output_space: Notify::new(),
            context: 0,
            notify: None,
            companion: Some(Companion::default()),
        });
        (Self(Arc::clone(&queues)), Self(queues))
    }

    pub(crate) async fn push<G>(&self, packet: &[u8], acquire: impl Fn() -> Option<G>) {
        loop {
            {
                let Some(_guard) = acquire() else {
                    return;
                };
                let mut state = self.0.state.lock();
                if state.input.len() < CAPACITY {
                    state.input.push_back(packet.to_vec());
                    self.0.input_added.notify_one();
                    return;
                }
            }
            self.0
                .companion
                .as_ref()
                .expect("paired queue")
                .input_space
                .notified()
                .await;
        }
    }

    pub(crate) async fn pop(&self) -> OutputPacket {
        loop {
            if let Some(packet) = self.0.state.lock().output.pop_front() {
                self.0.output_space.notify_one();
                if packet.current() {
                    return packet;
                }
                continue;
            }
            self.0
                .companion
                .as_ref()
                .expect("paired queue")
                .output_added
                .notified()
                .await;
        }
    }
}

fn queues(
    attachment: Option<&AttachmentHandle>,
) -> Result<(&Queues, MutexGuard<'_, State>), Status> {
    let attachment = attachment.ok_or(Status::Invalid)?;
    // Recheck lifecycle after any wait behind another batch. Finishing is
    // already terminal for I/O: the exit callback may still be running, but
    // no pump remains to consume a submission or satisfy a new readiness arm.
    let locked = attachment
        .packets
        .as_deref()
        .map(|queues| (queues, queues.state.lock()));
    if attachment.stop.is_cancelled()
        || matches!(
            *attachment.state.borrow(),
            AttachmentState::Finishing(_) | AttachmentState::Stopped(_)
        )
        || attachment
            .scope
            .as_ref()
            .is_some_and(|scope| !scope.is_current())
    {
        return Err(Status::Closed);
    }
    locked.ok_or(Status::Unsupported)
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
    let settings = match unsafe { attachment::settings(config) } {
        Ok(settings) => settings,
        Err(status) => return status,
    };
    let config = unsafe { &*config };
    let queues = Arc::new(Queues {
        state: Mutex::default(),
        input_added: Notify::new(),
        output_space: Notify::new(),
        context: config.context.expose_provenance(),
        notify: config.on_packets_ready,
        #[cfg(all(feature = "zerotier", any(target_os = "android", test)))]
        companion: None,
    });
    let device = PacketQueues(Arc::clone(&queues));
    let policy = attachment::ForwardingPolicy::new(&settings, true);
    attachment::launch(
        engine,
        out,
        settings.exit,
        policy,
        Some(queues),
        move |worker, owner, tunnel| async move {
            attachment::forward(
                &worker,
                &owner,
                tunnel,
                settings.tun,
                settings.stub,
                device,
                &worker.stop,
            )
            .await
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
    let (queues, mut state) = match queues(unsafe { handle.as_ref() }) {
        Ok(value) => value,
        Err(status) => return status,
    };
    if state.discard_retired() {
        queues.output_space.notify_one();
    }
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
    let attachment = unsafe { handle.as_ref() };
    let (queues, mut state) = match queues(attachment) {
        Ok(value) => value,
        Err(status) => return status,
    };
    // All packets in this queue inherit its attachment's immutable epoch.
    // Hold the admission guard through the accepted-prefix copy.
    let _scope_guard = match attachment.and_then(|attachment| attachment.scope.as_ref()) {
        Some(scope) => match scope.acquire() {
            Some(guard) => Some(guard),
            None => return Status::Closed,
        },
        None => None,
    };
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
    let (queues, mut state) = match queues(unsafe { handle.as_ref() }) {
        Ok(value) => value,
        Err(status) => return status,
    };
    for buffer in unsafe { std::slice::from_raw_parts_mut(packets, capacity) } {
        loop {
            let Some(packet) = state.output.front() else {
                return Status::Ok;
            };
            let copied = match &packet.epoch {
                Some(epoch) => epoch.acquire().map(|_delivery| copy_output(packet, buffer)),
                None => Some(copy_output(packet, buffer)),
            };
            if let Some(status) = copied {
                if status != Status::Ok {
                    return status;
                }
                *written += 1;
            }
            state.output.pop_front();
            queues.output_space.notify_one();
            if copied.is_some() {
                break;
            }
        }
    }
    Status::Ok
}

fn copy_output(packet: &OutputPacket, buffer: &mut Buffer) -> Status {
    buffer.len = packet.data.len();
    if buffer.capacity < packet.data.len() {
        return Status::BufferTooSmall;
    }
    if buffer.data.is_null() {
        return Status::Invalid;
    }
    unsafe { std::ptr::copy_nonoverlapping(packet.data.as_ptr(), buffer.data, packet.data.len()) };
    Status::Ok
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(scope: Option<PacketEpoch>) -> (EngineHandle, AttachmentHandle, PacketQueues) {
        let (engine, mut attachment, _) = attachment::tests::fixture(scope);
        let queues = Arc::new(Queues {
            state: Mutex::default(),
            input_added: Notify::new(),
            output_space: Notify::new(),
            context: 0,
            notify: None,
            #[cfg(feature = "zerotier")]
            companion: None,
        });
        Arc::get_mut(&mut attachment).unwrap().packets = Some(Arc::clone(&queues));
        attachment.state.send_replace(AttachmentState::Ready);
        (engine, attachment, PacketQueues(queues))
    }

    #[tokio::test]
    async fn finished_pump_closes_packets_before_exit_callback_returns() {
        let (_engine, handle, device) = fixture(None);
        device.send(&[1]).await.unwrap();
        let packet = [2];
        let view = View {
            data: packet.as_ptr(),
            len: packet.len(),
        };
        let mut bytes = [0];
        let mut buf = Buffer {
            data: bytes.as_mut_ptr(),
            capacity: bytes.len(),
            len: 0,
        };
        for state in [
            AttachmentState::Finishing(Status::Failed),
            AttachmentState::Finishing(Status::Ok),
            AttachmentState::Stopped(Status::Ok),
        ] {
            handle.state.send_replace(state);
            let mut accepted = 99;
            let mut ready = 99;
            let mut written = 99;
            // SAFETY: descriptors and the attachment are live throughout each call.
            let results = unsafe {
                (
                    meowz_packets_submit(&handle, &view, 1, &mut accepted),
                    meowz_packets_arm(&handle, READABLE | WRITABLE, &mut ready),
                    meowz_packets_drain(&handle, &mut buf, 1, &mut written),
                )
            };
            assert_eq!(results, (Status::Closed, Status::Closed, Status::Closed));
            assert_eq!((accepted, ready, written), (0, 0, 0));
            assert_eq!(bytes, [0]);
        }
    }

    #[tokio::test]
    async fn packet_batches_report_backpressure_and_skip_retired_replies() {
        let (_engine, handle, device) = fixture(None);
        let ids = [1u8, 2];
        let view = |data| View { data, len: 1 };
        let batch = [view(&ids[0]), view(&ids[1])];
        device.0.state.lock().input.resize(CAPACITY - 1, vec![0]);
        let mut accepted = 0;
        let mut ready = 0;
        // SAFETY: the batch references ids for the entire call.
        let result = unsafe { meowz_packets_submit(&handle, batch.as_ptr(), 2, &mut accepted) };
        assert_eq!((result, accepted), (Status::WouldBlock, 1));
        assert_eq!(device.0.state.lock().input.back().unwrap(), &[1]);
        let arm = |ready: &mut u32| {
            // SAFETY: the queue and mask are valid throughout the call.
            unsafe { meowz_packets_arm(&handle, WRITABLE | READABLE, ready) }
        };
        assert_eq!(arm(&mut ready), Status::Ok);
        assert_eq!(ready, 0);
        device.recv(&mut [0]).await.unwrap();
        assert_eq!(arm(&mut ready), Status::Ok);
        assert_eq!(ready, WRITABLE);

        let old = PacketEpoch::default();
        device.send_dns(&[1], old.clone()).await.unwrap();
        device.send(&[2, 3]).await.unwrap();
        device.send_dns(&[4], PacketEpoch::default()).await.unwrap();
        assert_eq!(arm(&mut ready), Status::Ok);
        assert_eq!(ready, READABLE | WRITABLE);
        old.retire();
        let mut bytes = [0; 2];
        let mut buf = Buffer {
            data: bytes.as_mut_ptr(),
            capacity: 1,
            len: 0,
        };
        let drain = |buf: &mut Buffer| {
            let mut written = 0;
            // SAFETY: the buffer points to two live bytes for the whole test.
            let result = unsafe { meowz_packets_drain(&handle, buf, 1, &mut written) };
            (result, written)
        };
        assert_eq!(drain(&mut buf), (Status::BufferTooSmall, 0));
        assert_eq!(buf.len, 2);
        assert_eq!(bytes, [0, 0]);
        buf.capacity = bytes.len();
        assert_eq!(drain(&mut buf), (Status::Ok, 1));
        assert_eq!(bytes, [2, 3]);
        assert_eq!(drain(&mut buf), (Status::Ok, 1));
        assert_eq!(&bytes[..buf.len], &[4]);
        assert_eq!(drain(&mut buf), (Status::Ok, 0));
    }

    #[cfg(feature = "zerotier")]
    #[tokio::test]
    async fn companion_applies_backpressure_and_resumes_in_both_directions() {
        use tokio::time::{timeout, Duration};

        let (core, host) = PacketQueues::pair();
        for n in 0..CAPACITY as u8 {
            host.push(&[n], || Some(())).await;
        }
        assert!(
            timeout(Duration::from_millis(10), host.push(&[255], || Some(())))
                .await
                .is_err()
        );
        let mut packet = [255];
        assert_eq!(core.recv(&mut packet).await.unwrap(), 1);
        assert_eq!(packet, [0]);
        host.push(&[64], || Some(())).await;
        for n in 1..=64 {
            core.recv(&mut packet).await.unwrap();
            assert_eq!(packet, [n]);
        }

        for n in 0..CAPACITY as u8 {
            core.send(&[n]).await.unwrap();
        }
        assert!(timeout(Duration::from_millis(10), core.send(&[255]))
            .await
            .is_err());
        assert_eq!(host.pop().await.data, vec![0]);
        core.send(&[64]).await.unwrap();
        for n in 1..=64 {
            assert_eq!(host.pop().await.data, vec![n]);
        }
    }

    #[test]
    fn reading_and_arming_cannot_miss_an_intervening_packet() {
        let mut state = State::default();
        assert!(state.output.pop_front().is_none());
        state.output.push_back(OutputPacket {
            data: vec![1],
            epoch: None,
        });
        assert_eq!(state.arm(READABLE), READABLE);
        assert_eq!(state.take_ready(), 0);
        assert_eq!(state.output.pop_front().unwrap().data, vec![1]);
        assert_eq!(state.arm(READABLE), 0);
        state.output.push_back(OutputPacket {
            data: vec![2],
            epoch: None,
        });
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
