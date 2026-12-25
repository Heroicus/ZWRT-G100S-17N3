// SPDX-License-Identifier: GPL-2.0-only
//! Logical WAN interfaces, multi-dial, dial logs, ubus parsing, IPv6, IPTV, SFP combo, and tunnels.

mod dial;
mod interfaces_get;
mod interfaces_set;
mod iptv;
#[cfg(test)]
mod tests;
mod ubus;

pub use dial::handle_wan_dial_log;
pub use interfaces_get::{handle_wan_interfaces_get, handle_wan_ipv6, handle_wan_tunnels};
pub use interfaces_set::{handle_wan_interfaces_set, handle_wan_interfaces_set_with_sysroot};
pub use iptv::{handle_wan_iptv_get, handle_wan_iptv_set};

pub(crate) use dial::execute_wan_redial;
pub(crate) use ubus::{fetch_live_ubus_interfaces, parse_firewall_zone_map};
