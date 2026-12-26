//! CI helper for tests/tproxy-docker. Run only in a disposable, empty
//! network namespace nested inside the existing isolated test container.
#[cfg(all(target_os = "linux", feature = "listener-tproxy"))]
#[path = "tproxy-ownership/udp_prepare.rs"]
mod udp_prepare;

#[cfg(all(target_os = "linux", feature = "listener-tproxy"))]
fn main() -> std::io::Result<()> {
    use meowz_listener::tproxy::{
        FirewallBackendPreference as Pref, TproxyFirewall as Firewall, TproxyFirewallPlan,
        UidFilter,
    };
    use std::{fs, process::Command};
    assert_ne!(
        fs::read_link("/proc/self/ns/net")?,
        fs::read_link("/proc/1/ns/net")?
    );
    let devices = fs::read_to_string("/proc/self/net/dev")?;
    let names: Vec<_> = devices
        .lines()
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
        .collect();
    assert_eq!(names, ["lo"]);
    let ip = |args: &[&str]| {
        let out = Command::new("ip").args(args).output().unwrap();
        assert!(
            out.status.success(),
            "ip {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };
    let args: Vec<_> = std::env::args().collect();
    let pref = match args.get(1).map(String::as_str) {
        Some("udp-prepare") => {
            ip(&["link", "set", "lo", "up"]);
            return tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(udp_prepare::check());
        }
        Some("nft") => Pref::NftablesOnly,
        Some("iptables") => Pref::IptablesOnly,
        _ => panic!("expected nft, iptables or udp-prepare"),
    };
    let mut plan = TproxyFirewallPlan {
        v4_listen: Some("127.0.0.1:12345".parse().unwrap()),
        v6_listen: Some("[::1]:12345".parse().unwrap()),
        bypass_mark: (0x40000000, 0x40000000),
        intercept_mark: (0x20000000, 0x30000000),
        route_table: 70001,
        route_rule_priority: 10001,
        dns_hijack: false,
        special_uid_ranges: None,
        block_ports: vec![],
        fake_ip_v4: None,
        fake_ip_v6: None,
        bypass_ifaces: vec![],
        bypass_cidrs_v4: vec![],
        bypass_cidrs_v6: vec![],
        uid_filter: UidFilter::All,
        include_root: false,
        lan_ifaces: vec![],
    };
    if let Some(path) = args.get(2) {
        let _guard = Firewall::apply_with_journal(plan, pref, path)?;
        std::process::exit(0); // Simulate a dead owner: no Rust destructors.
    }
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let journal = dir.path().join("ownership");
    ip(&["link", "set", "lo", "up"]);
    // Existing same-table route must survive an install attempt byte for byte.
    ip(&[
        "-4",
        "route",
        "add",
        "blackhole",
        "192.0.2.0/24",
        "table",
        "70001",
    ]);
    let dump = || ip(&["-4", "route", "show", "table", "70001"]);
    let before = dump();
    assert!(!before.is_empty());
    assert!(Firewall::apply(plan.clone(), pref).is_err());
    assert_eq!(dump(), before);
    ip(&[
        "-4",
        "route",
        "del",
        "blackhole",
        "192.0.2.0/24",
        "table",
        "70001",
    ]);

    let snapshot = || ["-4", "-6"].map(|af| ip(&[af, "rule", "show"]));
    let firewall_state = || {
        let list = |cmd: &str, args: &[&str]| {
            let result = Command::new(cmd).args(args).output().unwrap();
            assert!(
                result.status.success(),
                "{cmd} {args:?}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            result.stdout
        };
        match pref {
            Pref::NftablesOnly => vec![list("nft", &["list", "tables"])],
            Pref::IptablesOnly => ["iptables", "ip6tables"]
                .iter()
                .map(|cmd| list(cmd, &["-t", "mangle", "-S"]))
                .collect(),
            _ => unreachable!(),
        }
    };
    let original = snapshot();
    let baseline = firewall_state();
    let mut owner = Firewall::apply_with_journal(plan.clone(), pref, &journal)?;
    let installed = snapshot();
    assert_ne!(baseline, firewall_state());
    assert_ne!(original[0], installed[0]);
    assert_ne!(original[1], installed[1]);
    assert!(Firewall::apply(plan.clone(), pref).is_err());
    assert!(Firewall::cleanup_stale_with_journal(&journal).is_err());
    assert_eq!(installed, snapshot());
    plan.dns_hijack = true;
    owner.update(plan)?;
    owner.teardown()?;
    owner.teardown()?;
    assert_eq!(original, snapshot());
    assert_eq!(baseline, firewall_state());

    assert!(Command::new(std::env::current_exe()?)
        .arg(&args[1])
        .arg(&journal)
        .status()?
        .success());
    drop(owner); // late cleanup from a stopped instance
    assert_ne!(original, snapshot());
    Firewall::cleanup_stale_with_journal(&journal)?;
    Firewall::cleanup_stale_with_journal(&journal)?;
    assert_eq!(original, snapshot());
    assert_eq!(baseline, firewall_state());
    for af in ["-4", "-6"] {
        assert!(
            !String::from_utf8_lossy(&ip(&[af, "route", "show", "table", "all"]))
                .contains("table 70001 ")
        );
    }
    Ok(())
}

#[cfg(not(all(target_os = "linux", feature = "listener-tproxy")))]
fn main() {
    panic!("requires Linux and listener-tproxy");
}
