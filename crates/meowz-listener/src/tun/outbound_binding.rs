//! Outbound-interface binding for global route scope (#375, issue #695).
//!
//! Global route scope (`auto-route: true`, or `global`) steers all traffic
//! into the TUN, so every socket
//! meowz opens must be bound to the physical interface (via
//! `meowz_common::install_outbound_interface`: `SO_BINDTODEVICE` on Linux,
//! `IP_BOUND_IF` on macOS, `IP_UNICAST_IF` on Windows) or it loops back
//! into the device.
//! The binding is per-socket and applied at creation: a socket created
//! before it is installed stays unbound for its whole life, and once the
//! routes into the device go in its traffic re-enters the TUN — a QUIC or mux
//! session opened by an early startup dial (geodata download, provider
//! fetch, health probe) then loops until it times out.
//!
//! [`OutboundBinding`] owns one installation of that process-global
//! binding. The binary installs it *before* the config build performs its
//! first dial, and a config reload installs the new configuration's
//! binding before the reload's first dial (both via
//! `meowz_api::preinstall_global_route_binding`); either hands it to
//! [`TunListener::with_outbound_binding`]. A listener started without one
//! (the pre-install failed) installs its own before touching routes.
//! Either way the listener's device owns it, so it is given up exactly
//! when the routes it protects go away — listener teardown, reload, or a
//! startup failure.
//!
//! Owners may overlap — a reload's binding is installed while the old
//! listener still runs. The registry is owner-aware
//! (`meowz_common::OutboundIfaceGuard`): the newest live owner is in
//! effect, dropping it restores the newest owner still alive, and dropping
//! a superseded owner is a no-op. So a rejected reload restores the
//! running listener's binding, and an old listener torn down after its
//! successor installed never clears the successor's binding.
//!
//! [`TunListener::with_outbound_binding`]: super::TunListener::with_outbound_binding

use std::io;

use tracing::info;

/// Linux's startup wait expired after observing no automatic IPv4 or IPv6 default.
/// Explicit-interface errors and route-table read errors are never this marker.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct StartupRoutePending {
    _private: (),
}

#[cfg(target_os = "linux")]
impl std::fmt::Display for StartupRoutePending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no physical default route appeared within 10s")
    }
}

#[cfg(target_os = "linux")]
impl std::error::Error for StartupRoutePending {}

/// Startup wait for an automatically selected Linux uplink.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Default)]
pub enum StartupRouteWait {
    /// Keep the legacy ten-second startup budget.
    #[default]
    Limited,
    /// Keep startup pending until an eligible default is available or the process stops.
    UntilAvailable,
}

/// One owner of the process-global outbound-interface binding; dropping it
/// gives the binding up (the newest owner still alive takes over, or it is
/// cleared when none is left).
#[must_use = "dropping the binding gives it up immediately"]
#[derive(Debug)]
pub struct OutboundBinding(meowz_common::OutboundIfaceGuard);

impl OutboundBinding {
    /// Install the binding for global route scope. `outbound_interface` is
    /// `tun.outbound-interface`; `None` auto-detects the default route in
    /// IPv4, or IPv6 if no eligible IPv4 route exists. A TUN's split
    /// default routes are not eligible.
    ///
    /// Fails closed: an error means nothing is installed, and callers must
    /// not install global routes. Targets other than Linux, macOS and
    /// Windows always fail — they have no per-socket binding (#375).
    pub fn install(outbound_interface: Option<&str>) -> io::Result<Self> {
        if !cfg!(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "windows"
        )) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "tun auto-route: global scope is only implemented on Linux, macOS and \
                 Windows (#375); use auto-route: fake-ip on this platform",
            ));
        }
        if let Some(name) = outbound_interface {
            return Self::install_interface(name);
        }

        #[cfg(target_os = "windows")]
        {
            let (name, index) = super::route::windows_default_route()
                .map_err(|error| Self::auto_route_error(&error))?;
            Self::finish_install(
                &name,
                meowz_common::outbound_iface::install_outbound_interface_matching_index(
                    &name, index,
                ),
            )
        }
        #[cfg(target_os = "linux")]
        {
            let route = super::route::linux_default_route()
                .and_then(|route| {
                    route.ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            "no eligible IPv4 or IPv6 default route found",
                        )
                    })
                })
                .map_err(|error| Self::auto_route_error(&error))?;
            Self::install_linux_route(&route)
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let name = super::route::default_interface()
                .map_err(|error| Self::auto_route_error(&error))?;
            Self::install_interface(&name)
        }
    }

    fn auto_route_error(error: &io::Error) -> io::Error {
        io::Error::other(format!(
            "tun auto-route (global scope): could not auto-detect the physical \
             interface ({error}); set tun.outbound-interface explicitly"
        ))
    }

    /// Wait for Linux's automatically detected default route, retrying
    /// inconsistent snapshots. Permanent read, interface, and bind errors
    /// fail immediately. Dropping the future cancels the wait.
    #[cfg(target_os = "linux")]
    pub async fn install_for_startup(outbound_interface: Option<&str>) -> io::Result<Self> {
        Self::install_for_startup_with_wait(outbound_interface, StartupRouteWait::Limited).await
    }

    /// Linux startup only: select how long a missing automatic default may remain pending.
    /// Explicit interface, permanent route read, and bind errors fail immediately.
    #[cfg(target_os = "linux")]
    pub async fn install_for_startup_with_wait(
        outbound_interface: Option<&str>,
        wait: StartupRouteWait,
    ) -> io::Result<Self> {
        if let Some(name) = outbound_interface {
            return Self::install_interface(name);
        }
        let iface = wait_for_linux_default(super::route::linux_default_route, wait).await?;
        Self::install_linux_route(&iface)
    }

    /// Wait for an automatically selected Linux uplink. The caller must
    /// already have selected the top-level global TUN with no explicit egress.
    /// `None` means an explicit cancellation was accepted before installation.
    #[cfg(target_os = "linux")]
    pub async fn install_for_cancellable_startup(
        offer: impl FnOnce() -> io::Result<()>,
        cancel: impl std::future::Future<Output = ()>,
    ) -> io::Result<Option<Self>> {
        wait_for_linux_default_controlled(
            super::route::linux_default_route,
            StartupRouteWait::UntilAvailable,
            offer,
            cancel,
        )
        .await?
        .as_ref()
        .map(Self::install_linux_route)
        .transpose()
    }

    #[cfg(target_os = "linux")]
    fn install_linux_route(route: &super::route::LinuxDefaultRoute) -> io::Result<Self> {
        Self::finish_install(
            &route.name,
            meowz_common::outbound_iface::install_outbound_interface_matching_index(
                &route.name,
                Some(route.ifindex),
            ),
        )
    }

    fn install_interface(iface: &str) -> io::Result<Self> {
        Self::finish_install(iface, meowz_common::install_outbound_interface(iface))
    }

    fn finish_install(
        iface: &str,
        installed: io::Result<meowz_common::OutboundIfaceGuard>,
    ) -> io::Result<Self> {
        let guard = installed.map_err(|e| {
            io::Error::other(format!(
                "tun auto-route (global scope): outbound interface binding failed ({e}); \
                 refusing to install default routes without loop avoidance"
            ))
        })?;
        info!("tun: global route scope — outbound sockets bound to '{iface}' (#375)");
        Ok(Self(guard))
    }

    /// The interface this binding installed.
    pub fn interface(&self) -> &str {
        self.0.interface()
    }

    /// Reject an explicit or auto-detected binding to this very device even
    /// if its name was spelled differently or changed after preinstallation.
    #[cfg(target_os = "windows")]
    pub(super) fn require_distinct_device(&self, device_index: u32) -> io::Result<()> {
        require_distinct_indices(self.0.interface_index(), device_index)
    }

    #[cfg(target_os = "windows")]
    pub(super) fn selected_interface_index(&self) -> u32 {
        self.0.interface_index()
    }

    /// Mark the binding's listener as up: from here the logbook records
    /// it (`meowz_common::OutboundIfaceGuard::commit`). A reload candidate
    /// rejected before its listener starts never gets here.
    pub fn commit(&self) {
        self.0.commit();
    }
}

// Startup can race network-manager/DHCP after boot or reconnect. Keep
// this wait scoped to startup, never an API config transaction.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug)]
struct InvalidOutboundDeviceIndex {
    outbound: u32,
    device: u32,
}

#[cfg(any(target_os = "windows", test))]
impl std::fmt::Display for InvalidOutboundDeviceIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.outbound == 0 || self.device == 0 {
            f.write_str("cannot verify the TUN outbound interface is a different device")
        } else {
            write!(
                f,
                "TUN device cannot use itself as its outbound interface (index {})",
                self.device
            )
        }
    }
}

#[cfg(any(target_os = "windows", test))]
impl std::error::Error for InvalidOutboundDeviceIndex {}

#[cfg(any(target_os = "windows", test))]
pub(super) fn require_distinct_indices(outbound_index: u32, device_index: u32) -> io::Result<()> {
    if outbound_index == 0 || device_index == 0 || outbound_index == device_index {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            InvalidOutboundDeviceIndex {
                outbound: outbound_index,
                device: device_index,
            },
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "windows", test))]
pub(super) fn is_invalid_outbound_device_error(error: &io::Error) -> bool {
    type Cause = dyn std::error::Error + Send + Sync;
    error
        .get_ref()
        .is_some_and(Cause::is::<InvalidOutboundDeviceIndex>)
}

#[cfg(test)]
#[test]
fn same_device_is_not_a_valid_outbound_binding() {
    for (outbound, device) in [(19, 19), (19, 0), (0, 20)] {
        let error = require_distinct_indices(outbound, device).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(is_invalid_outbound_device_error(&error));
    }
    assert!(!is_invalid_outbound_device_error(&io::Error::new(
        io::ErrorKind::InvalidInput,
        "unrelated address error"
    )));
    assert!(require_distinct_indices(19, 20).is_ok());
}

#[cfg(target_os = "linux")]
async fn wait_for_linux_default<T: PartialEq>(
    read: impl FnMut() -> io::Result<Option<T>>,
    wait: StartupRouteWait,
) -> io::Result<T> {
    wait_for_linux_default_controlled(read, wait, || Ok(()), std::future::pending())
        .await
        .map(|route| route.expect("traditional wait has no cancellation source"))
}

#[cfg(target_os = "linux")]
async fn wait_for_linux_default_controlled<T: PartialEq>(
    mut read: impl FnMut() -> io::Result<Option<T>>,
    wait: StartupRouteWait,
    offer: impl FnOnce() -> io::Result<()>,
    cancel: impl std::future::Future<Output = ()>,
) -> io::Result<Option<T>> {
    use std::time::Duration;
    use tokio::time::{sleep_until, Instant};

    const LIMIT: Duration = Duration::from_secs(10);
    const TICK: Duration = Duration::from_millis(250);
    const MAX_TICK: Duration = Duration::from_secs(2);
    let deadline = matches!(wait, StartupRouteWait::Limited).then(|| Instant::now() + LIMIT);
    let mut tick = TICK;
    let mut candidate = None;
    let mut offer = Some(offer);
    let mut cancel_requested = false;
    tokio::pin!(cancel);

    loop {
        let now = Instant::now();
        if deadline.is_some_and(|deadline| now >= deadline) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                StartupRoutePending { _private: () },
            ));
        }
        let observed = match read() {
            Ok(observed) => observed,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                // An inconsistent dump is neither an absent route nor a
                // confirmation of the previous candidate.
                candidate = None;
                let next = Instant::now() + TICK;
                sleep_until(deadline.map_or(next, |deadline| next.min(deadline))).await;
                continue;
            }
            Err(error) => return Err(error),
        };
        // A received one-shot command survives a route that only looked usable
        // during the resample. Only a confirmed route can take precedence.
        if cancel_requested && observed.is_none() {
            return Ok(None);
        }
        if let Some(iface) = observed.as_ref() {
            if deadline.is_some() || candidate.as_ref() == Some(iface) {
                return Ok(observed);
            }
        }
        // The service wait must not commit to an interface observed only
        // once during a route flap. Confirm promptly, even after backoff.
        candidate = observed;
        let next = now + if candidate.is_some() { TICK } else { tick };
        let wait = sleep_until(deadline.map_or(next, |deadline| next.min(deadline)));
        if candidate.is_none() && !cancel_requested {
            if let Some(offer) = offer.take() {
                offer()?;
            }
            // At a sample boundary, observe the current route before honoring
            // a queued cancellation. Do not poll commands during confirmation.
            tokio::select! {
                biased;
                () = wait => {}
                () = &mut cancel => {
                    // Routes can change between polling intervals. If one has
                    // already returned, do not let a buffered command stop it.
                    cancel_requested = true;
                    continue;
                }
            }
        } else {
            wait.await;
        }
        if deadline.is_none() {
            tick = (tick * 2).min(MAX_TICK);
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::OutboundBinding;
    use crate::tun::{TunListener, TunListenerConfig, TunRouteScope, TunStack};

    /// Loopback exists on every host.
    const LO: &str = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };

    /// One test drives every case because the registry is process-global;
    /// separate `#[test]` fns would race each other.
    #[test]
    fn binding_installs_fails_closed_and_composes_across_owners() {
        assert!(meowz_common::outbound_interface().is_none());

        // A missing interface fails closed and installs nothing.
        assert!(OutboundBinding::install(Some("no-such-iface-zz9")).is_err());
        assert!(meowz_common::outbound_interface().is_none());

        let binding = OutboundBinding::install(Some(LO)).expect("loopback must exist");
        assert_eq!(binding.interface(), LO);
        assert_eq!(meowz_common::outbound_interface().as_deref(), Some(LO));
        drop(binding);
        assert!(meowz_common::outbound_interface().is_none());

        // A binding handed to a listener is owned by it: dropping a
        // listener that never ran (startup aborted before the TUN came up)
        // clears the binding instead of leaking it into a TUN-less process.
        let listener = global_listener(OutboundBinding::install(Some(LO)).unwrap());
        assert_eq!(meowz_common::outbound_interface().as_deref(), Some(LO));
        drop(listener);
        assert!(meowz_common::outbound_interface().is_none());

        // Reload restart (issue #695): the new config's binding is
        // installed while the old listener still owns its own; tearing the
        // old listener down afterwards must leave the new binding in
        // place (a single-slot registry cleared it here).
        let old = global_listener(OutboundBinding::install(Some(LO)).unwrap());
        let reload = OutboundBinding::install(Some(LO)).expect("loopback must exist");
        drop(old);
        assert_eq!(meowz_common::outbound_interface().as_deref(), Some(LO));
        let new = global_listener(reload);
        assert_eq!(meowz_common::outbound_interface().as_deref(), Some(LO));
        drop(new);
        assert!(meowz_common::outbound_interface().is_none());

        // Rejected reload: its binding goes away first, and the running
        // listener's binding is back in effect rather than cleared.
        let running = global_listener(OutboundBinding::install(Some(LO)).unwrap());
        let rejected = OutboundBinding::install(Some(LO)).expect("loopback must exist");
        drop(rejected);
        assert_eq!(meowz_common::outbound_interface().as_deref(), Some(LO));
        drop(running);
        assert!(meowz_common::outbound_interface().is_none());
    }

    fn global_listener(binding: OutboundBinding) -> TunListener {
        TunListener::new(
            crate::test_rule_tunnel(),
            TunListenerConfig {
                device: None,
                mtu: 1500,
                inet4_address: "172.19.0.1/30".parse().unwrap(),
                inet6_address: None,
                auto_route: true,
                route_exclude_address: vec![],
                route_scope: TunRouteScope::Global,
                outbound_interface: Some(LO.into()),
                dns_hijack: false,
                udp_timeout: std::time::Duration::from_secs(60),
                max_connections: 0,
                stack: TunStack::Lwip,
            },
            "meowz-tun-test".into(),
        )
        .with_outbound_binding(binding)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod startup_tests {
    use super::{wait_for_linux_default, OutboundBinding, StartupRoutePending, StartupRouteWait};
    use std::{cell::Cell, io, time::Duration};
    use tokio::time::{advance, sleep, Instant};

    #[tokio::test(start_paused = true)]
    async fn startup_waits_for_dhcp_without_opening_an_unbound_path() {
        let start = Instant::now();
        let bound = wait_for_linux_default::<String>(
            || Ok((start.elapsed() >= Duration::from_secs(4)).then(|| "eth-test".into())),
            StartupRouteWait::Limited,
        )
        .await
        .unwrap();
        assert_eq!(bound, "eth-test");
        assert_eq!(start.elapsed(), Duration::from_secs(4));
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_and_permanent_errors_are_distinct() {
        let start = Instant::now();
        let err = wait_for_linux_default::<String>(|| Ok(None), StartupRouteWait::Limited)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.get_ref().unwrap().is::<StartupRoutePending>());
        assert_eq!(start.elapsed(), Duration::from_secs(10));

        let start = Instant::now();
        let err = wait_for_linux_default::<String>(
            || Err(io::ErrorKind::Interrupted.into()),
            StartupRouteWait::Limited,
        )
        .await
        .unwrap_err();
        assert!(err.get_ref().unwrap().is::<StartupRoutePending>());
        assert_eq!(start.elapsed(), Duration::from_secs(10));

        // Even the same io::ErrorKind from the reader is not the startup marker.
        let start = Instant::now();
        for wait in [StartupRouteWait::Limited, StartupRouteWait::UntilAvailable] {
            for kind in [io::ErrorKind::NotFound, io::ErrorKind::TimedOut] {
                let err = wait_for_linux_default::<String>(|| Err(kind.into()), wait)
                    .await
                    .unwrap_err();
                assert_eq!(err.kind(), kind);
                assert!(err.get_ref().is_none());
            }
        }
        assert_eq!(start.elapsed(), Duration::ZERO);

        assert!(OutboundBinding::install_for_startup_with_wait(
            Some("no-such-iface-test"),
            StartupRouteWait::UntilAvailable
        )
        .await
        .is_err());
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn opted_in_start_waits_past_legacy_deadline_with_bounded_polling() {
        let start = Instant::now();
        let mut samples = Vec::new();
        let iface = wait_for_linux_default::<String>(
            || {
                samples.push(start.elapsed());
                Ok((start.elapsed() >= Duration::from_secs(24)).then(|| "eth-test".into()))
            },
            StartupRouteWait::UntilAvailable,
        )
        .await
        .unwrap();
        assert_eq!(iface, "eth-test");
        assert!(start.elapsed() >= Duration::from_secs(24));
        assert!(start.elapsed() <= Duration::from_secs(26));
        assert_eq!(samples[..4], [0, 250, 750, 1750].map(Duration::from_millis));
        let (confirmation, samples) = samples.split_last().unwrap();
        assert!(samples[3..]
            .windows(2)
            .all(|pair| pair[1] - pair[0] == Duration::from_secs(2)));
        assert_eq!(
            *confirmation - *samples.last().unwrap(),
            Duration::from_millis(250)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn opted_in_start_rejects_a_single_transient_route() {
        let reads = Cell::new(0);
        let result = wait_for_linux_default::<String>(
            || {
                let n = reads.replace(reads.get() + 1);
                Ok(match n {
                    0 => Some("brief-link".into()),
                    1 => None,
                    _ => Some("settled-link".into()),
                })
            },
            StartupRouteWait::UntilAvailable,
        )
        .await
        .unwrap();
        assert_eq!(result, "settled-link");
        assert_eq!(reads.get(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn linux_route_confirmation_checks_ifindex() {
        use crate::tun::route::LinuxDefaultRoute;

        let mut samples = [7, 12, 12].into_iter();
        let selected = wait_for_linux_default(
            || {
                Ok(Some(LinuxDefaultRoute {
                    name: "uplink".into(),
                    ifindex: samples.next().expect("route confirmation must finish"),
                }))
            },
            StartupRouteWait::UntilAvailable,
        )
        .await
        .unwrap();

        assert_eq!(selected.ifindex, 12);
        assert_eq!(samples.next(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn scoped_cancel_only_wins_while_still_missing_a_route() {
        use super::wait_for_linux_default_controlled;
        for (route_on_read, expected, was_offered) in [
            (usize::MAX, None, true),
            (0, Some("uplink"), false),
            (1, Some("uplink"), true),
        ] {
            let reads = Cell::new(0);
            let offered = Cell::new(false);
            let result = wait_for_linux_default_controlled::<String>(
                || {
                    let sample = reads.replace(reads.get() + 1);
                    Ok((sample >= route_on_read).then(|| "uplink".into()))
                },
                StartupRouteWait::UntilAvailable,
                || {
                    offered.set(true);
                    Ok(())
                },
                std::future::ready(()),
            )
            .await
            .unwrap();
            assert_eq!(result.as_deref(), expected);
            assert_eq!(offered.get(), was_offered);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn scoped_cancel_survives_route_flaps_until_a_route_is_confirmed() {
        use super::wait_for_linux_default_controlled;
        use tokio::time::timeout;

        for (samples, expected) in [
            (&[None, Some("wifi"), None][..], None),
            (&[None, Some("wifi"), Some("ethernet"), None][..], None),
            (
                &[None, Some("wifi"), Some("ethernet"), Some("ethernet")][..],
                Some("ethernet"),
            ),
            (&[None, Some("wifi"), Some("wifi")][..], Some("wifi")),
        ] {
            let reads = Cell::new(0);
            let offers = Cell::new(0);
            let result = timeout(
                Duration::from_secs(2),
                wait_for_linux_default_controlled::<String>(
                    || {
                        let n = reads.replace(reads.get() + 1);
                        Ok(samples.get(n).copied().flatten().map(str::to_owned))
                    },
                    StartupRouteWait::UntilAvailable,
                    || {
                        offers.set(offers.get() + 1);
                        Ok(())
                    },
                    std::future::ready(()),
                ),
            )
            .await
            .unwrap_or_else(|_| panic!("lost cancellation with route samples {samples:?}"))
            .unwrap();

            assert_eq!(result.as_deref(), expected, "{samples:?}");
            assert_eq!(reads.get(), samples.len(), "{samples:?}");
            assert_eq!(offers.get(), 1, "{samples:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn interrupted_dump_preserves_cancel_and_breaks_route_confirmation() {
        use super::wait_for_linux_default_controlled;

        let interrupted = || Err(io::ErrorKind::Interrupted.into());
        for (samples, expected) in [
            (vec![Ok(None), interrupted(), Ok(None)], None),
            (
                vec![Ok(None), Ok(Some("uplink")), interrupted(), Ok(None)],
                None,
            ),
            (
                vec![
                    Ok(None),
                    Ok(Some("uplink")),
                    interrupted(),
                    Ok(Some("uplink")),
                    Ok(Some("uplink")),
                ],
                Some("uplink"),
            ),
        ] {
            let mut samples = samples.into_iter();
            let result = wait_for_linux_default_controlled(
                || samples.next().expect("route wait exhausted its samples"),
                StartupRouteWait::UntilAvailable,
                || Ok(()),
                std::future::ready(()),
            )
            .await
            .unwrap();
            assert_eq!(result, expected);
            assert!(samples.next().is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_startup_cannot_observe_the_returning_route() {
        let reads = Cell::new(0);
        let ready = Cell::new(false);
        let mut old = Box::pin(wait_for_linux_default::<String>(
            || {
                reads.set(reads.get() + 1);
                Ok(ready.get().then(|| "eth-test".into()))
            },
            StartupRouteWait::UntilAvailable,
        ));
        tokio::select! {
            result = &mut old => panic!("old launch completed unexpectedly: {result:?}"),
            () = sleep(Duration::from_secs(12)) => {}
        }
        drop(old);
        let reads_on_stop = reads.get();
        assert!(reads_on_stop > 1);
        ready.set(true);
        advance(Duration::from_secs(4)).await;
        assert_eq!(reads.get(), reads_on_stop);
        assert_eq!(
            wait_for_linux_default::<String>(
                || Ok(ready.get().then(|| "eth-test".into())),
                StartupRouteWait::UntilAvailable
            )
            .await
            .unwrap(),
            "eth-test",
        );
    }
}
