use super::*;
use netlink_packet_core::DefaultNla;
use netlink_packet_route::route::{RouteAddress, RouteCacheInfo, RoutePreference};
use netlink_packet_route::RouteNetlinkMessage::{
    DelRoute, DelRule, GetRoute, GetRule, NewRoute, NewRule,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    DumpRoutes,
    DumpRules,
    AddRoute,
    AddRule,
    DeleteRoute,
    DeleteRule,
}

/// Keep the original create messages for checking delete selectors. Dumps
/// include the extra attributes and reordered fields returned by the kernel.
#[derive(Default)]
struct Fake {
    routes: Vec<RouteMessage>,
    rules: Vec<RuleMessage>,
    writes: Vec<(Op, AddressFamily)>,
    fail_once: Option<(Op, AddressFamily, i32)>,
    no_rule_protocol: bool,
    replace_after_rule_delete: bool,
    change_metric: bool,
    lose_ack: Option<Op>,
    competing_route: Option<RouteMessage>,
}

fn dump_table(id: u32) -> u8 {
    u8::try_from(id).unwrap_or(252) // RT_TABLE_COMPAT
}

impl Transport for Fake {
    fn request(
        &mut self,
        payload: RouteNetlinkMessage,
        flags: u16,
    ) -> io::Result<Vec<RouteNetlinkMessage>> {
        let (op, af) = match &payload {
            GetRoute(r) => (Op::DumpRoutes, r.header.address_family),
            GetRule(r) => (Op::DumpRules, r.header.family),
            NewRoute(r) => (Op::AddRoute, r.header.address_family),
            NewRule(r) => (Op::AddRule, r.header.family),
            DelRoute(r) => (Op::DeleteRoute, r.header.address_family),
            DelRule(r) => (Op::DeleteRule, r.header.family),
            _ => panic!("unexpected request {payload:?}"),
        };
        assert!(matches!(af, AddressFamily::Inet | AddressFamily::Inet6));
        match op {
            Op::DumpRoutes | Op::DumpRules => assert_eq!(flags, NLM_F_DUMP),
            _ => {
                self.writes.push((op, af));
                let create = matches!(op, Op::AddRoute | Op::AddRule);
                let extra = if create { NLM_F_CREATE | NLM_F_EXCL } else { 0 };
                assert_eq!(flags, NLM_F_ACK | extra);
            }
        }
        if let Some((_, _, errno)) = self.fail_once.filter(|&(o, f, _)| (o, f) == (op, af)) {
            self.fail_once = None;
            if errno == libc::EEXIST {
                // Another writer wins after our dump, before our create.
                match payload {
                    NewRoute(r) => self.routes.push(r),
                    NewRule(r) => self.rules.push(r),
                    _ => panic!("EEXIST requires a create"),
                }
            }
            return Err(io::Error::from_raw_os_error(errno));
        }
        let mut rows = Vec::new();
        match payload {
            GetRoute(_) => {
                for mut r in self
                    .routes
                    .iter()
                    .filter(|r| r.header.address_family == af)
                    .cloned()
                {
                    for attr in &r.attributes {
                        if let RouteAttribute::Table(id) = attr {
                            r.header.table = dump_table(*id);
                        }
                    }
                    if af == AddressFamily::Inet6 {
                        r.attributes.push(RouteAttribute::CacheInfo(
                            RouteCacheInfo::parse(&[0; 32]).unwrap(),
                        ));
                        r.attributes
                            .push(RouteAttribute::Preference(RoutePreference::Medium));
                    }
                    r.attributes.reverse();
                    rows.push(NewRoute(r));
                }
            }
            GetRule(_) => {
                let mut local = RuleMessage::default();
                local.header.family = af;
                local.header.action = RuleAction::ToTable;
                local.header.table = 255;
                local.attributes.push(RuleAttribute::Table(255));
                if !self.no_rule_protocol {
                    local
                        .attributes
                        .push(RuleAttribute::Protocol(RouteProtocol::Kernel));
                }
                rows.push(NewRule(local));
                for mut r in self.rules.iter().filter(|r| r.header.family == af).cloned() {
                    for attr in &r.attributes {
                        if let RuleAttribute::Table(id) = attr {
                            r.header.table = dump_table(*id);
                        }
                    }
                    r.attributes
                        .push(RuleAttribute::SuppressPrefixLen(u32::MAX));
                    r.attributes.reverse();
                    rows.push(NewRule(r));
                }
            }
            NewRoute(r) => {
                self.routes.extend(self.competing_route.take());
                self.routes.push(r);
            }
            NewRule(r) => self.rules.push(r),
            DelRoute(r) => {
                let i = self
                    .routes
                    .iter()
                    .position(|row| row == &r)
                    .expect("unowned route delete");
                self.routes.remove(i);
            }
            DelRule(r) => {
                let i = self
                    .rules
                    .iter()
                    .position(|row| row == &r)
                    .expect("unowned rule delete");
                self.rules.remove(i);
                if self.change_metric {
                    for attr in &mut self.routes[0].attributes {
                        if let RouteAttribute::Priority(metric) = attr {
                            *metric += 1;
                        }
                    }
                }
                if self.replace_after_rule_delete {
                    self.routes[0].header.protocol = RouteProtocol::Static;
                }
            }
            _ => unreachable!(),
        }
        if self.lose_ack == Some(op) {
            self.lose_ack = None;
            return Err(super::super::unconfirmed(io::Error::from_raw_os_error(
                libc::ENOBUFS,
            )));
        }
        Ok(rows)
    }
}

fn guard(nonce: u32) -> RoutePolicyGuard {
    RoutePolicyGuard {
        table: 70_000,
        priority: 1_000,
        mark: (0x2000_0000, 0x3000_0000),
        lo: 1,
        nonce,
        owned: [0; 2],
    }
}

fn installed() -> (RoutePolicyGuard, Fake) {
    let mut g = guard(12345);
    let mut nl = Fake::default();
    g.install_on(&mut nl, [true, false], |_| Ok(())).unwrap();
    nl.writes.clear();
    (g, nl)
}

#[test]
fn dual_stack_stop_restart_preserves_mark_and_handles_kernel_dump_fields() {
    let mut nl = Fake::default();
    for (nonce, table) in [(12345, 70_000), (65432, 70_000), (45678, 100)] {
        let mut g = guard(nonce);
        g.table = table;
        g.install_on(&mut nl, [true, true], |_| Ok(())).unwrap();
        assert_eq!(g.owned, [3, 3]);
        g.verify_on(&mut nl).unwrap();
        assert_eq!((nl.routes.len(), nl.rules.len()), (2, 2));
        for r in &nl.rules {
            assert!(r.attributes.contains(&RuleAttribute::FwMark(g.mark.0)));
            assert!(r.attributes.contains(&RuleAttribute::FwMask(g.mark.1)));
            assert!(r.attributes.contains(&RuleAttribute::Priority(g.priority)));
            assert!(r.attributes.contains(&RuleAttribute::Table(table)));
            assert!(r
                .attributes
                .iter()
                .any(|a| matches!(a, RuleAttribute::Protocol(RouteProtocol::Other(1..)))));
        }
        for r in &nl.routes {
            assert_eq!(r.header.kind, RouteType::Local);
            assert!(matches!(r.header.protocol, RouteProtocol::Other(1..)));
            assert!(r.attributes.contains(&RouteAttribute::Oif(g.lo)));
            assert!(r.attributes.contains(&RouteAttribute::Table(table)));
            assert!(r
                .attributes
                .iter()
                .any(|a| matches!(a, RouteAttribute::Priority(1..))));
        }
        g.release_on(&mut nl).unwrap();
        assert_eq!(g.owned, [0, 0]);
        assert!(nl.rules.is_empty() && nl.routes.is_empty());
        nl.writes.clear();
        g.release_on(&mut nl).unwrap();
        assert!(nl.writes.is_empty());
    }
}

#[test]
fn old_kernel_without_rule_protocol_fails_before_writes() {
    let mut nl = Fake {
        no_rule_protocol: true,
        ..Fake::default()
    };
    let mut g = guard(12345);
    assert!(g.install_on(&mut nl, [true, false], |_| Ok(())).is_err());
    assert!(nl.writes.is_empty());
}

#[test]
fn identical_preexisting_route_or_rule_is_never_adopted() {
    for keep_rule in [false, true] {
        let (old, mut nl) = installed();
        if keep_rule {
            nl.routes.clear();
        } else {
            nl.rules.clear();
        }
        let before = (nl.routes.clone(), nl.rules.clone());
        let mut g = guard(old.nonce);
        assert!(g.install_on(&mut nl, [true, false], |_| Ok(())).is_err());
        g.release_on(&mut nl).unwrap();
        assert_eq!((nl.routes, nl.rules), before);
        assert!(nl.writes.is_empty());
    }
}

#[test]
fn unrelated_prefix_in_same_table_survives_apply_and_release() {
    let (old, mut nl) = installed();
    nl.rules.clear();
    let foreign = &mut nl.routes[0];
    foreign.header.kind = RouteType::Unicast;
    foreign.header.protocol = RouteProtocol::Static;
    foreign.header.destination_prefix_length = 24;
    foreign
        .attributes
        .push(RouteAttribute::Destination(RouteAddress::Inet(
            [192, 0, 2, 0].into(),
        )));
    let before = nl.routes.clone();
    let mut g = guard(old.nonce);
    assert!(g.install_on(&mut nl, [true, false], |_| Ok(())).is_err());
    g.release_on(&mut nl).unwrap();
    assert!(nl.writes.is_empty());
    assert_eq!(nl.routes, before);
    assert!(nl.rules.is_empty());
}

#[test]
fn ipv6_rule_conflict_blocks_ipv4_writes_before_installation() {
    for conflicting_field in [RuleAttribute::Priority(1000), RuleAttribute::Table(70_000)] {
        let mut nl = Fake::default();
        let mut foreign = RuleMessage::default();
        foreign.header.family = AddressFamily::Inet6;
        foreign.header.action = RuleAction::ToTable;
        foreign.header.table = 254;
        foreign.attributes.push(conflicting_field);
        nl.rules.push(foreign);
        let mut g = guard(12345);
        assert!(g.install_on(&mut nl, [true, true], |_| Ok(())).is_err());
        assert!(nl.writes.is_empty());
    }
}

#[test]
fn concurrent_route_with_another_metric_survives_rollback() {
    let foreign = guard(23456).route(false);
    let mut nl = Fake {
        competing_route: Some(foreign.clone()),
        ..Fake::default()
    };
    let mut g = guard(12345);
    assert!(g.install_on(&mut nl, [true, false], |_| Ok(())).is_err());
    assert_eq!(g.owned, [ROUTE, 0]);
    g.release_on(&mut nl).unwrap();
    assert_eq!(nl.routes, [foreign]);
    assert!(nl.rules.is_empty());
}

#[test]
fn failed_create_rolls_back_only_successful_writes_across_families() {
    for af in [AddressFamily::Inet, AddressFamily::Inet6] {
        for op in [Op::AddRoute, Op::AddRule] {
            for errno in [libc::EPERM, libc::EEXIST] {
                let mut nl = Fake {
                    fail_once: Some((op, af, errno)),
                    ..Fake::default()
                };
                let mut g = guard(12345);
                assert!(g.install_on(&mut nl, [true, true], |_| Ok(())).is_err());
                assert!(nl.fail_once.is_none());
                g.release_on(&mut nl).unwrap();
                assert_eq!(g.owned, [0, 0]);
                let lost_race = errno == libc::EEXIST;
                assert_eq!(nl.rules.len(), usize::from(lost_race && op == Op::AddRule));
                assert_eq!(
                    nl.routes.len(),
                    usize::from(lost_race && op == Op::AddRoute)
                );
                if lost_race {
                    let delete = if op == Op::AddRule {
                        Op::DeleteRule
                    } else {
                        Op::DeleteRoute
                    };
                    assert!(!nl.writes.contains(&(delete, af)));
                }
            }
        }
    }
}

#[test]
fn journal_failure_after_each_create_can_be_rolled_back() {
    for stop in 1..=4 {
        let mut nl = Fake::default();
        let mut g = guard(12345);
        let result = g.install_on(&mut nl, [true, true], |state| {
            let Some(state) = state else {
                return Ok(());
            };
            let count = state
                .owned
                .iter()
                .map(|bits| bits.count_ones())
                .sum::<u32>();
            if count == stop {
                return Err(io::Error::other("injected journal failure"));
            }
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(nl.writes.len(), stop as usize);
        g.release_on(&mut nl).unwrap();
        assert!(nl.rules.is_empty() && nl.routes.is_empty());
    }
}

#[test]
fn cleanup_retries_after_dump_or_delete_failure() {
    for op in [
        Op::DumpRules,
        Op::DumpRoutes,
        Op::DeleteRule,
        Op::DeleteRoute,
    ] {
        let (mut g, mut nl) = installed();
        nl.fail_once = Some((op, AddressFamily::Inet, libc::EIO));
        assert!(g.release_on(&mut nl).is_err());
        assert!(nl.fail_once.is_none());
        assert_ne!(g.owned, [0, 0]);
        if matches!(op, Op::DumpRules | Op::DeleteRule) {
            assert_eq!(nl.rules.len(), 1);
        } else {
            assert_eq!(nl.routes.len(), 1);
        }
        g.release_on(&mut nl).unwrap();
        assert_eq!(g.owned, [0, 0]);
        assert!(nl.rules.is_empty() && nl.routes.is_empty());
    }
}

#[test]
fn externally_replaced_route_and_rule_are_never_deleted() {
    let (mut g, mut nl) = installed();
    nl.routes[0].header.kind = RouteType::Unicast;
    nl.rules[0]
        .attributes
        .push(RuleAttribute::Iifname("eth0".into()));
    let before = (nl.routes.clone(), nl.rules.clone());
    assert!(g.verify_on(&mut nl).is_err());
    assert!(g.release_on(&mut nl).is_err());
    assert_eq!((nl.routes, nl.rules), before);
    assert!(nl.writes.is_empty());
}

#[test]
fn unknown_attributes_or_ambiguous_selectors_prevent_rule_deletion() {
    for duplicate in [false, true] {
        let (mut g, mut nl) = installed();
        if duplicate {
            nl.rules.push(nl.rules[0].clone());
        } else {
            nl.rules[0]
                .attributes
                .push(RuleAttribute::Other(DefaultNla::new(200, vec![1])));
        }
        let before = nl.rules.clone();
        assert!(g.verify_on(&mut nl).is_err());
        assert!(g.release_on(&mut nl).is_err());
        assert_eq!(nl.rules, before);
        assert!(!nl.writes.contains(&(Op::DeleteRule, AddressFamily::Inet)));
    }
}

#[test]
fn replacement_between_rule_and_route_delete_is_preserved() {
    let (mut g, mut nl) = installed();
    nl.replace_after_rule_delete = true;
    assert!(g.release_on(&mut nl).is_err());
    assert_eq!(nl.writes, [(Op::DeleteRule, AddressFamily::Inet)]);
    assert_eq!(nl.routes[0].header.protocol, RouteProtocol::Static);
    assert_eq!(g.owned, [ROUTE, 0]);
}

#[test]
fn missing_objects_do_not_require_delete_requests() {
    let (mut g, mut nl) = installed();
    nl.routes.clear();
    nl.rules.clear();
    g.release_on(&mut nl).unwrap();
    assert!(g.is_torn_down());
    assert!(nl.writes.is_empty());
}

#[test]
fn second_instance_and_late_cleanup_cannot_take_each_others_objects() {
    let (mut first, mut nl) = installed();
    // Force the same protocol tag. Only the route metric distinguishes them.
    let mut next = guard(first.nonce + 60);
    assert_eq!(first.rule(false), next.rule(false));
    assert!(next.install_on(&mut nl, [true, false], |_| Ok(())).is_err());
    next.release_on(&mut nl).unwrap();
    first.verify_on(&mut nl).unwrap();

    // External removal permits a new installation while the old guard lives.
    nl.rules.clear();
    nl.routes.clear();
    next.install_on(&mut nl, [true, false], |_| Ok(())).unwrap();
    nl.writes.clear();
    assert!(first.release_on(&mut nl).is_err());
    assert!(nl.writes.is_empty());
    next.verify_on(&mut nl).unwrap();
    next.release_on(&mut nl).unwrap();
    assert!(nl.rules.is_empty() && nl.routes.is_empty());
}

#[test]
fn recovery_requires_a_locked_receipt_and_rechecks_kernel_state() {
    use super::super::{journal::Journal, TproxyFirewall};
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = dir.path().join("lease");
    let mut nl = Fake::default();
    let mut g = guard(12345);
    assert!(TproxyFirewall::cleanup_stale_with_journal(&path).is_err());
    assert_eq!(
        TproxyFirewall::cleanup_stale(g.table, g.priority, g.mark)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
    {
        let mut j = Journal::acquire(&path).unwrap();
        g.install_on(&mut nl, [true, true], |phase| match phase {
            Some(p) => j.record(p, None, None),
            None => j.begin(),
        })
        .unwrap();
        assert!(Journal::acquire(&path).is_err());
        assert!(Journal::recover(&path).is_err());
        // Drop just the descriptor to model owner death without cleanup.
    }
    assert!(Journal::acquire(&path).is_err());
    let mut pending = Journal::recover(&path).unwrap().unwrap();
    assert_eq!(pending.policy, g);
    nl.routes[0].header.protocol = RouteProtocol::Static;
    assert!(pending.policy.release_on(&mut nl).is_err());
    assert_eq!(pending.policy.owned, [3, 0]);
    pending.checkpoint().unwrap();
    drop(pending);
    let mut retry = Journal::recover(&path).unwrap().unwrap();
    assert_eq!(retry.policy.owned, [3, 0]);
    assert_eq!(nl.routes[0].header.protocol, RouteProtocol::Static);
    nl.rules.clear();
    nl.routes.clear();
    retry.policy.release_on(&mut nl).unwrap();
    retry.checkpoint().unwrap();
    drop(retry);
    TproxyFirewall::cleanup_stale_with_journal(&path).unwrap();
    assert!(Journal::acquire(&path).is_ok());
}

#[test]
fn no_authority_from_a_lost_ack_and_no_early_withdrawal() {
    for op in [Op::AddRoute, Op::AddRule] {
        let mut nl = Fake {
            lose_ack: Some(op),
            ..Default::default()
        };
        let mut g = guard(9090);
        assert!(g.install_on(&mut nl, [true, false], |_| Ok(())).is_err());
        nl.writes.clear();
        assert!(g.release_on(&mut nl).is_err());
        assert!(nl.writes.is_empty());
        assert_eq!(nl.routes.len(), 1);
        assert!(!g.is_torn_down());
        match op {
            Op::AddRule => nl.rules.clear(),
            Op::AddRoute => nl.routes.clear(),
            _ => unreachable!(),
        }
        g.release_on(&mut nl).unwrap();
        assert!(g.is_torn_down());
        assert!(nl.routes.is_empty());
    }
}

#[test]
fn new_metric_during_rule_ack_is_not_reported_as_cleanup() {
    let (mut g, mut nl) = installed();
    nl.change_metric = true;
    assert!(g.release_on(&mut nl).is_err());
    assert_eq!(g.owned, [ROUTE, 0]);
    assert_eq!(nl.writes, [(Op::DeleteRule, AddressFamily::Inet)]);
}
