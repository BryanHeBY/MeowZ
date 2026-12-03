use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use meowz_listener::tun::embedded::PacketDevice;
#[cfg(all(feature = "zerotier", target_os = "android"))]
use meowz_listener::TunListenerConfig;
use tokio::io::unix::AsyncFd;

use crate::{attachment, engine::Engine};
use crate::{AttachmentConfig, AttachmentHandle, Status};

struct TunFd(AsyncFd<OwnedFd>);

impl TunFd {
    fn new(fd: OwnedFd) -> io::Result<Self> {
        let raw = fd.as_raw_fd();
        // SAFETY: the owned descriptor stays live for the two fcntl calls.
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: AsyncFd owns this stable descriptor until deregistration.
        unsafe { AsyncFd::register(fd) }
            .map(Self)
            .map_err(io::Error::from)
    }
}

fn result(size: libc::ssize_t) -> io::Result<usize> {
    usize::try_from(size).map_err(|_| io::Error::last_os_error())
}

impl PacketDevice for TunFd {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.0
            .async_io(tokio::io::Interest::READABLE, |fd| {
                // SAFETY: the live fd and caller's exclusive buffer outlive read.
                result(unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) })
            })
            .await
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        let size = self
            .0
            .async_io(tokio::io::Interest::WRITABLE, |fd| {
                // SAFETY: the live fd and immutable packet outlive write.
                result(unsafe { libc::write(fd.as_raw_fd(), packet.as_ptr().cast(), packet.len()) })
            })
            .await?;
        if size == packet.len() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short TUN packet write",
            ))
        }
    }
}

pub(crate) unsafe fn attach(
    engine: &Arc<Engine>,
    fd: i32,
    config: *const AttachmentConfig,
    out: &mut *mut AttachmentHandle,
) -> Status {
    if fd < 0 {
        return Status::Invalid;
    }
    let (tun_config, overlay_json, exit) = match unsafe { attachment::settings(config) } {
        Ok(settings) => settings,
        Err(status) => return status,
    };
    #[cfg(not(all(feature = "zerotier", target_os = "android")))]
    if !overlay_json.is_empty() {
        return Status::Unsupported;
    }
    #[cfg(all(feature = "zerotier", target_os = "android"))]
    let (overlay, forward_proxy, overlay_dns) = if overlay_json.is_empty() {
        (None, true, true)
    } else {
        let Ok(options) = crate::overlay::parse(&overlay_json) else {
            return Status::Invalid;
        };
        options
    };

    #[cfg(all(feature = "zerotier", target_os = "android"))]
    if overlay.is_some()
        && (tun_config.inet4_address.addr() != std::net::Ipv4Addr::new(172, 19, 0, 1)
            || tun_config.inet4_address.prefix_len() != 30)
    {
        return Status::Invalid;
    }
    #[cfg(all(feature = "zerotier", target_os = "android"))]
    let tun_config = TunListenerConfig {
        dns_hijack: tun_config.dns_hijack && overlay_dns,
        ..tun_config
    };
    // SAFETY: the host keeps the original descriptor open through this call.
    let Ok(fd) = (unsafe { BorrowedFd::borrow_raw(fd) }).try_clone_to_owned() else {
        return Status::Invalid;
    };
    attachment::launch(
        engine,
        out,
        exit,
        None,
        move |worker, owner, tunnel| async move {
            match TunFd::new(fd) {
                Ok(device) => {
                    #[cfg(all(feature = "zerotier", target_os = "android"))]
                    let result = async {
                        if let Some(overlay) = overlay {
                            let root = meowz_common::resolved_home_dir().join("zerotier");
                            let open = crate::overlay::OverlayDevice::open(
                                device,
                                overlay,
                                root,
                                Arc::clone(&owner.host),
                                forward_proxy,
                            );
                            let device = tokio::select! {
                                () = worker.stop.cancelled() => return Ok(()),
                                result = open => result?,
                            };
                            return attachment::forward(
                                &worker, &owner, tunnel, tun_config, device,
                            )
                            .await;
                        }
                        if !forward_proxy {
                            return Err(io::Error::other("no forwarding selected"));
                        }
                        attachment::forward(&worker, &owner, tunnel, tun_config, device).await
                    }
                    .await;
                    #[cfg(not(all(feature = "zerotier", target_os = "android")))]
                    let result =
                        attachment::forward(&worker, &owner, tunnel, tun_config, device).await;
                    result
                }
                Err(error) => Err(error),
            }
        },
    )
}
