//! Three-way reconciliation for callers that explicitly opt in after a
//! revision conflict. This module performs no writes. The controller keeps
//! rejecting stale saves: reread the file, review the merge, validate it, and
//! save against the *reread* revision, never against an unguarded path.

use crate::raw::{RawConfig, RawDns, RawHosts};
use indexmap::IndexMap;

fn index_map_order_eq<K: PartialEq, V: PartialEq>(a: &IndexMap<K, V>, b: &IndexMap<K, V>) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|((ka, va), (kb, vb))| ka == kb && va == vb)
}

fn opt_index_map_order_eq<K: PartialEq, V: PartialEq>(
    a: &Option<IndexMap<K, V>>,
    b: &Option<IndexMap<K, V>>,
) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(ma), Some(mb)) => index_map_order_eq(ma, mb),
        _ => false,
    }
}

fn raw_hosts_exact_eq(a: &Option<RawHosts>, b: &Option<RawHosts>) -> bool {
    opt_index_map_order_eq(a, b)
}

fn raw_dns_exact_eq(a: &Option<RawDns>, b: &Option<RawDns>) -> bool {
    a == b
        && match (a, b) {
            (Some(da), Some(db)) => {
                opt_index_map_order_eq(&da.nameserver_policy, &db.nameserver_policy)
                    && opt_index_map_order_eq(
                        &da.proxy_server_nameserver_policy,
                        &db.proxy_server_nameserver_policy,
                    )
            }
            _ => true,
        }
}

pub fn raw_config_exact_eq(a: &RawConfig, b: &RawConfig) -> bool {
    a == b && raw_hosts_exact_eq(&a.hosts, &b.hosts) && raw_dns_exact_eq(&a.dns, &b.dns)
}

/// Apply changes from `base` to `live` over `disk`. A changed live field
/// wins conflicts on that field. Extra keys are merged individually.
pub fn merge_raw_config(base: &RawConfig, mut disk: RawConfig, live: &RawConfig) -> RawConfig {
    let RawConfig {
        port,
        socks_port,
        mixed_port,
        allow_lan,
        allow_inbound_loopback,
        disallow_inbound_private,
        bind_address,
        mode,
        log_level,
        ipv6,
        external_controller,
        external_controller_tls,
        external_controller_unix,
        external_controller_pipe,
        external_controller_cors,
        tls,
        external_ui,
        external_ui_name,
        external_ui_url,
        secret,
        dns,
        proxies,
        proxy_groups,
        proxy_providers,
        rules,
        module,
        meowz_modules,
        script,
        mitm,
        rule_providers,
        sub_rules,
        subscriptions,
        strict,
        tproxy_port,
        redir_port,
        tproxy_sni,
        routing_mark,
        interface_name,
        unified_delay,
        health_check_lazy,
        global_client_fingerprint,
        global_ua,
        tcp_connect_timeout,
        tcp_concurrent,
        find_process_mode,
        connection_notes,
        logbook,
        traffic_ledger,
        hosts,
        sniffer,
        listeners,
        authentication,
        skip_auth_prefixes,
        lan_allowed_ips,
        lan_disallowed_ips,
        geodata,
        geox_url,
        geo_auto_update,
        geo_update_interval,
        geodata_mode,
        geodata_loader,
        geosite_matcher,
        tun,
        max_connections,
        tcp_keepalive,
        tcp_keepalive_idle,
        tcp_keepalive_interval,
        tcp_keepalive_probes,
        tcp_idle_timeout,
        firewall,
        udp,
        udp_timeout,
        keep_alive_idle,
        keep_alive_interval,
        disable_keep_alive,
        profile,
        ntp,
        extra,
    } = base;

    macro_rules! apply_diff {
        ($($field:ident),+ $(,)?) => {
            $(
                if &live.$field != $field {
                    disk.$field.clone_from(&live.$field);
                }
            )+
        };
    }

    apply_diff!(
        port,
        socks_port,
        mixed_port,
        allow_lan,
        allow_inbound_loopback,
        disallow_inbound_private,
        bind_address,
        mode,
        log_level,
        ipv6,
        external_controller,
        external_controller_tls,
        external_controller_unix,
        external_controller_pipe,
        external_controller_cors,
        tls,
        external_ui,
        external_ui_name,
        external_ui_url,
        secret,
        proxies,
        proxy_groups,
        proxy_providers,
        rules,
        module,
        meowz_modules,
        script,
        mitm,
        rule_providers,
        sub_rules,
        subscriptions,
        strict,
        tproxy_port,
        redir_port,
        tproxy_sni,
        routing_mark,
        interface_name,
        unified_delay,
        health_check_lazy,
        global_client_fingerprint,
        global_ua,
        tcp_connect_timeout,
        tcp_concurrent,
        find_process_mode,
        connection_notes,
        logbook,
        traffic_ledger,
        sniffer,
        listeners,
        authentication,
        skip_auth_prefixes,
        lan_allowed_ips,
        lan_disallowed_ips,
        geodata,
        geox_url,
        geo_auto_update,
        geo_update_interval,
        geodata_mode,
        geodata_loader,
        geosite_matcher,
        tun,
        max_connections,
        tcp_keepalive,
        tcp_keepalive_idle,
        tcp_keepalive_interval,
        tcp_keepalive_probes,
        tcp_idle_timeout,
        firewall,
        udp,
        udp_timeout,
        keep_alive_idle,
        keep_alive_interval,
        disable_keep_alive,
        profile,
        ntp,
    );

    if !raw_dns_exact_eq(&live.dns, dns) {
        disk.dns.clone_from(&live.dns);
    }
    if !raw_hosts_exact_eq(&live.hosts, hosts) {
        disk.hosts.clone_from(&live.hosts);
    }

    for (k, base_val) in extra {
        match live.extra.get(k) {
            Some(live_val) if live_val == base_val => {}
            Some(live_val) => {
                disk.extra.insert(k.clone(), live_val.clone());
            }
            None => {
                disk.extra.remove(k);
            }
        }
    }
    for (k, live_val) in &live.extra {
        if !extra.contains_key(k) {
            disk.extra.insert(k.clone(), live_val.clone());
        }
    }

    disk
}

pub(crate) fn decode_config_utf8<'a>(
    path: &str,
    bytes: &'a [u8],
) -> Result<&'a str, anyhow::Error> {
    // Strip an optional UTF-8 BOM, which YAML 1.2 permits but some
    // editors (especially on Windows) leave behind.
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    std::str::from_utf8(bytes).map_err(|e| {
        anyhow::anyhow!(
            "config file {path} is not valid UTF-8 at byte {}: {e}. Re-save the file with UTF-8 encoding.",
            e.valid_up_to()
        )
    })
}
