//! The Android VpnService and the embedded data plane share this address contract.
use std::net::Ipv4Addr;

use ipnet::{Ipv4Net, Ipv6Net};
use serde::Deserialize;

pub const VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TunAddressPlan {
    pub(crate) ipv4: Ipv4Net,
    pub(crate) ipv4_dns: Ipv4Addr,
    pub(crate) ipv6: Option<Ipv6Net>,
}

impl TunAddressPlan {
    pub(crate) fn legacy() -> Self {
        Self {
            ipv4: Ipv4Net::new(Ipv4Addr::new(172, 19, 0, 1), 30).expect("valid default address"),
            ipv4_dns: Ipv4Addr::new(172, 19, 0, 2),
            // The legacy attachment did not state whether IPv6 was enabled.
            ipv6: None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawTunAddressPlan {
    version: u32,
    ipv4_address: Ipv4Addr,
    ipv4_prefix: u8,
    ipv4_dns: Ipv4Addr,
    ipv6_address: Option<std::net::Ipv6Addr>,
    ipv6_prefix: Option<u8>,
}

impl TryFrom<RawTunAddressPlan> for TunAddressPlan {
    type Error = &'static str;

    fn try_from(raw: RawTunAddressPlan) -> Result<Self, Self::Error> {
        if raw.version != VERSION {
            return Err("unsupported TUN address plan version");
        }
        let ipv4 = Ipv4Net::new(raw.ipv4_address, raw.ipv4_prefix)
            .map_err(|_| "invalid TUN IPv4 prefix")?;
        let v4_network = u32::from(ipv4.network());
        let v4_broadcast = u32::from(ipv4.broadcast());
        let private_parent = [
            (0x0a00_0000, 0x0aff_ffff),
            (0xac10_0000, 0xac1f_ffff),
            (0xc0a8_0000, 0xc0a8_ffff),
        ];
        if !(8..=30).contains(&raw.ipv4_prefix)
            || !private_parent
                .into_iter()
                .any(|(first, last)| v4_network >= first && v4_broadcast <= last)
            || v4_network.checked_add(1) != Some(u32::from(raw.ipv4_address))
            || v4_network.checked_add(2) != Some(u32::from(raw.ipv4_dns))
        {
            return Err("TUN IPv4 must use a private subnet with host +1 and DNS +2");
        }
        let ipv6 = match (raw.ipv6_address, raw.ipv6_prefix) {
            (None, None) => None,
            (Some(addr), Some(prefix)) => {
                let net = Ipv6Net::new(addr, prefix).map_err(|_| "invalid TUN IPv6 prefix")?;
                if !(7..=126).contains(&prefix)
                    || !addr.is_unique_local()
                    || u128::from(net.network()).checked_add(1) != Some(u128::from(addr))
                {
                    return Err("TUN IPv6 must use a ULA subnet with host +1");
                }
                Some(net)
            }
            _ => return Err("TUN IPv6 address and prefix must be set together"),
        };
        Ok(Self {
            ipv4,
            ipv4_dns: raw.ipv4_dns,
            ipv6,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn valid() -> Value {
        json!({
            "version": 1,
            "ipv4_address": "10.60.1.1",
            "ipv4_prefix": 24,
            "ipv4_dns": "10.60.1.2",
            "ipv6_address": "fd26:211::1",
            "ipv6_prefix": 64
        })
    }

    fn parse(value: Value) -> Result<TunAddressPlan, &'static str> {
        let raw: RawTunAddressPlan = serde_json::from_value(value).map_err(|_| "malformed JSON")?;
        TunAddressPlan::try_from(raw)
    }

    #[test]
    fn addresses_and_prefixes_preserve_host_bits() {
        let plan = parse(valid()).unwrap();
        assert_eq!(plan.ipv4.to_string(), "10.60.1.1/24");
        assert_eq!(plan.ipv4_dns.to_string(), "10.60.1.2");
        assert_eq!(plan.ipv6.unwrap().to_string(), "fd26:211::1/64");
    }

    #[test]
    fn invalid_or_ambiguous_settings_never_match_silently() {
        for (key, replacement) in [
            ("version", json!(2)),
            ("ipv4_address", json!("10.60.1.3")),
            ("ipv4_prefix", json!(7)),
            ("ipv4_prefix", json!(31)),
            ("ipv4_dns", json!("10.60.1.1")),
            ("ipv4_dns", json!("10.60.0.2")),
            ("ipv6_address", json!("2400::1")),
            ("ipv6_address", json!("fd26:211::2")),
            ("ipv6_prefix", json!(127)),
            ("ipv6_prefix", Value::Null),
            ("unsupported", json!(true)),
        ] {
            let mut value = valid();
            value[key] = replacement;
            assert!(parse(value).is_err(), "{key}");
        }
    }

    #[test]
    fn ipv6_can_be_absent_but_not_half_configured() {
        let mut value = valid();
        let object = value.as_object_mut().unwrap();
        object.remove("ipv6_address");
        assert!(parse(value.clone()).is_err());
        value.as_object_mut().unwrap().remove("ipv6_prefix");
        assert_eq!(parse(value).unwrap().ipv6, None);
    }
}
