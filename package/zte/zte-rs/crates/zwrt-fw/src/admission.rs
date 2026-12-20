// SPDX-License-Identifier: GPL-2.0-only
//! Unified Flowtable Admission Policy & Frozen fw4 Forward Chain Ordering (P0-06).
//!
//! Resolves GPT Review §2.2.3, §2.2.5, §2.2.6, and §2.3:
//! - Standard OpenWrt fw4 `ruleset.uc:134-141` places `flow offload @ft` BEFORE
//!   `chain-prepend` and forward drop/VPN rules, allowing blocked, quarantined,
//!   software-rate-limited, or `xfrm0` (+ IPv6 NAT66) flows to bypass filter hooks.
//! - Patch 984 (`984-netfilter-flowtable-allow-bcm-fullcone-offload.patch`) ONLY
//!   whitelists confirmed IPv4 UDP flows whose sole helper is `"BCM-NAT"` with a
//!   live permanent wildcard expectation; real ALG helpers (FTP/SIP/PPTP/H323/TFTP)
//!   MUST stay excluded.
//! - IPsec `xfrm0` uses BTTL SEC crypto + Linux routing; LAN -> `xfrm0` (and
//!   specifically IPv6 NAT66 + `xfrm0`) MUST NOT enter ordinary `@ft` hardware offload.
//! - Hardware 32-slot MAC meters (`zte-npu-ctl`) enforce inside NPU and may coexist
//!   with `@ft` offload, whereas software-inspected/rate-limited flows MUST bypass `@ft`.

use zte_sys::json::JsonWriter;

use crate::config::FullconeMode;
use crate::metadata::{
    PolicyMetadataContract, META_FT_DENY_OFFLOAD, META_MASK_FLOWTABLE_GATE,
    META_MASK_PROXY_BYPASS, META_MASK_VPN_EXEMPT, META_VPN_IPSEC_XFRM,
    META_VPN_IPV6_NAT66_XFRM, META_VPN_WIREGUARD, SQM_CT_L7_APP_DROP,
};

/// Frozen forward-chain evaluation stages (strict ascending priority).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdmissionStage {
    /// 1. Explicit block / quarantine / MAC time-block / SQM L7 app drop (`0x5351fffe`).
    ExplicitBlockAndQuarantine = 10,
    /// 2. Explicit VPN (`xfrm0`, IPv6 NAT66+XFRM, WireGuard) and TUN-XDP proxy exclusions.
    VpnAndTunnelExclusion = 20,
    /// 3. Software rate-limit / inspection gate (`META_FT_DENY_OFFLOAD`).
    RateLimitAndInspectionGate = 30,
    /// 4. Protocol, conntrack confirmation, multicast, and helper/FullCone-984 eligibility.
    ProtocolAndHelperCheck = 40,
    /// 5. Flowtable `@ft` hardware/software admission.
    FlowtableAdmission = 50,
}

impl AdmissionStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExplicitBlockAndQuarantine => "explicit_block_and_quarantine",
            Self::VpnAndTunnelExclusion => "vpn_and_tunnel_exclusion",
            Self::RateLimitAndInspectionGate => "rate_limit_and_inspection_gate",
            Self::ProtocolAndHelperCheck => "protocol_and_helper_check",
            Self::FlowtableAdmission => "flowtable_admission",
        }
    }
}

/// Resulting forwarding/offload verdict from [`FlowtableAdmissionPolicy::evaluate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionAction {
    /// Immediately drop packet (never enters conntrack fast-path or `@ft`).
    Drop,
    /// Keep flow in Linux kernel slow/routed path (bypass `@ft` hardware/software offload).
    BypassToKernelSlowPath,
    /// Admit flow to `@ft` with ZX279133 NPU hardware offload (`flags offload`).
    AdmitFlowtableHw,
    /// Admit flow to software netfilter flowtable only (no NPU hardware offload).
    AdmitFlowtableSw,
}

impl AdmissionAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Drop => "drop",
            Self::BypassToKernelSlowPath => "bypass_to_kernel_slow_path",
            Self::AdmitFlowtableHw => "admit_flowtable_hw",
            Self::AdmitFlowtableSw => "admit_flowtable_sw",
        }
    }
}

/// Machine-readable reason code for an admission verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmissionReason {
    QuarantineBlocked,
    MacTimeBlocked,
    SqmL7AppDrop,
    IpsecXfrmBypass,
    Ipv6Nat66XfrmBypass,
    WireGuardCpuPath,
    TunProxyBypass,
    SoftwareRateLimitBypass,
    ExplicitFlowtableDenyMark,
    FlowtableDisabled,
    MulticastExcluded,
    ProtocolNotOffloadable,
    ConntrackNotReady,
    RealAlgHelperExcluded(String),
    Fullcone984ExpectationNotLive,
    Fullcone984UdpAdmitted,
    HwRateLimitedFlowAdmitted,
    StandardFlowAdmitted,
}

impl AdmissionReason {
    pub fn as_str(&self) -> &str {
        match self {
            Self::QuarantineBlocked => "quarantine_blocked",
            Self::MacTimeBlocked => "mac_time_blocked",
            Self::SqmL7AppDrop => "sqm_l7_app_drop",
            Self::IpsecXfrmBypass => "ipsec_xfrm_bypass",
            Self::Ipv6Nat66XfrmBypass => "ipv6_nat66_xfrm_bypass",
            Self::WireGuardCpuPath => "wireguard_cpu_path",
            Self::TunProxyBypass => "tun_proxy_bypass",
            Self::SoftwareRateLimitBypass => "software_rate_limit_bypass",
            Self::ExplicitFlowtableDenyMark => "explicit_flowtable_deny_mark",
            Self::FlowtableDisabled => "flowtable_disabled",
            Self::MulticastExcluded => "multicast_excluded",
            Self::ProtocolNotOffloadable => "protocol_not_offloadable",
            Self::ConntrackNotReady => "conntrack_not_ready",
            Self::RealAlgHelperExcluded(_) => "real_alg_helper_excluded",
            Self::Fullcone984ExpectationNotLive => "fullcone_984_expectation_not_live",
            Self::Fullcone984UdpAdmitted => "fullcone_984_udp_admitted",
            Self::HwRateLimitedFlowAdmitted => "hw_rate_limited_flow_admitted",
            Self::StandardFlowAdmitted => "standard_flow_admitted",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowFamily {
    Ipv4,
    Ipv6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowProto {
    Tcp,
    Udp,
    Icmp,
    Esp,
    Other(u8),
}

/// Conntrack helper attached to a flow (modeling Patch 984 `nft_flow_offload_helper_allowed`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CtHelperKind {
    None,
    /// Broadcom FullCone one-shot `"BCM-NAT"` helper (`fullcone=2`).
    BcmNatFullcone {
        /// True only when a permanent wildcard expectation is live (Patch 984 lines 139-178).
        permanent_wildcard_expect_live: bool,
    },
    /// Any real ALG helper (`ftp`, `sip`, `pptp`, `h323`, `tftp`, ...) — ALWAYS excluded.
    RealAlg(String),
}

/// VPN / tunnel datapath classification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VpnDataPath {
    None,
    /// Route-based IPsec XFRM interface (e.g. `xfrm0`). Crypto on BTTL SEC, routing on CPU.
    IpsecXfrm { iface: String },
    /// WireGuard interface (e.g. `wg0`). Pure CPU crypto + routing.
    WireGuard { iface: String },
    /// TUN-XDP proxy interface (e.g. `tun0`, `Meta`, `sing-box`).
    TunProxy { iface: String },
}

/// Per-client rate-limit enforcement mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowRateLimitMode {
    None,
    /// Enforced in ZX279133 NPU 32-slot MAC meter hardware; flow remains offload-eligible.
    HardwareMacMeter { slot: u8, programmed: bool },
    /// Enforced in kernel software (`nft` meter / `tc`); MUST bypass `@ft`!
    SoftwareInspect,
}

/// Input flow descriptor evaluated against [`FlowtableAdmissionPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowCandidate {
    pub family: FlowFamily,
    pub proto: FlowProto,
    pub iif: String,
    pub oif: String,
    pub is_multicast: bool,
    pub ct_established: bool,
    pub ct_confirmed: bool,
    pub ct_seen_reply: bool,
    pub ct_mark: u32,
    pub meta_mark: u32,
    pub quarantined: bool,
    pub mac_blocked: bool,
    pub rate_limit_mode: FlowRateLimitMode,
    pub nat_mode: FullconeMode,
    pub ct_helper: CtHelperKind,
    pub uses_nat66: bool,
    pub vpn_path: VpnDataPath,
}

impl Default for FlowCandidate {
    fn default() -> Self {
        Self {
            family: FlowFamily::Ipv4,
            proto: FlowProto::Tcp,
            iif: "lan1".to_string(),
            oif: "pon".to_string(),
            is_multicast: false,
            ct_established: true,
            ct_confirmed: true,
            ct_seen_reply: true,
            ct_mark: 0,
            meta_mark: 0,
            quarantined: false,
            mac_blocked: false,
            rate_limit_mode: FlowRateLimitMode::None,
            nat_mode: FullconeMode::Off,
            ct_helper: CtHelperKind::None,
            uses_nat66: false,
            vpn_path: VpnDataPath::None,
        }
    }
}

/// Result of evaluating a single flow against [`FlowtableAdmissionPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionDecision {
    pub action: AdmissionAction,
    pub stage: AdmissionStage,
    pub reason: AdmissionReason,
    pub hw_offload_eligible: bool,
}

impl AdmissionDecision {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_str("action", self.action.as_str());
        w.kv_str("stage", self.stage.as_str());
        w.kv_u64("stage_order", self.stage as u64);
        w.kv_str("reason", self.reason.as_str());
        w.kv_bool("hw_offload_eligible", self.hw_offload_eligible);
        w.end_obj();
        w.into_string()
    }
}

/// Single ordered rule entry emitted for the unified `forward` chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderedForwardRule {
    pub stage: AdmissionStage,
    pub nft_expr: String,
    pub comment: String,
}

/// Unified single-authority Flowtable Admission Policy (P0-06).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowtableAdmissionPolicy {
    pub flowtable_enabled: bool,
    pub hw_offload_enabled: bool,
    pub fullcone_984_enabled: bool,
    /// Always exclude `xfrm*` interfaces (including IPv6 NAT66+XFRM) from `@ft`.
    pub exclude_ipsec_xfrm: bool,
    /// Always exclude WireGuard `wg*` interfaces from `@ft`.
    pub exclude_wireguard: bool,
    /// Exclude proxy-marked / TUN-XDP interfaces from `@ft`.
    pub exclude_tun_proxy: bool,
    pub proxy_mark: u32,
    pub proxy_mark_mask: u32,
    pub tun_interfaces: Vec<String>,
    pub xfrm_interfaces: Vec<String>,
    pub wg_interfaces: Vec<String>,
}

impl Default for FlowtableAdmissionPolicy {
    fn default() -> Self {
        Self {
            flowtable_enabled: true,
            hw_offload_enabled: true,
            fullcone_984_enabled: true,
            exclude_ipsec_xfrm: true,
            exclude_wireguard: true,
            exclude_tun_proxy: true,
            proxy_mark: 0x0000_0100,
            proxy_mark_mask: META_MASK_PROXY_BYPASS,
            tun_interfaces: vec!["tun0".to_string()],
            xfrm_interfaces: vec!["xfrm*".to_string()],
            wg_interfaces: vec!["wg*".to_string()],
        }
    }
}

impl FlowtableAdmissionPolicy {
    /// Evaluate a flow candidate in strict frozen priority order:
    /// 1. Explicit Block / Quarantine / MAC-block / L7 App Drop (`0x5351fffe`)
    /// 2. VPN / IPsec `xfrm0` / IPv6 NAT66+XFRM / WireGuard / TUN-XDP exclusions
    /// 3. Software rate-limit / explicit `META_FT_DENY_OFFLOAD` gate
    /// 4. Multicast / protocol / conntrack / ALG / FullCone-984 conditional check
    /// 5. Hardware or Software flowtable admission (including 32-slot HW MAC metered flows)
    pub fn evaluate(&self, flow: &FlowCandidate) -> AdmissionDecision {
        // Stage 1: Explicit block / quarantine / L7 drop MUST win before any offload check!
        if flow.quarantined {
            return AdmissionDecision {
                action: AdmissionAction::Drop,
                stage: AdmissionStage::ExplicitBlockAndQuarantine,
                reason: AdmissionReason::QuarantineBlocked,
                hw_offload_eligible: false,
            };
        }
        if flow.mac_blocked {
            return AdmissionDecision {
                action: AdmissionAction::Drop,
                stage: AdmissionStage::ExplicitBlockAndQuarantine,
                reason: AdmissionReason::MacTimeBlocked,
                hw_offload_eligible: false,
            };
        }
        if flow.ct_mark == SQM_CT_L7_APP_DROP {
            return AdmissionDecision {
                action: AdmissionAction::Drop,
                stage: AdmissionStage::ExplicitBlockAndQuarantine,
                reason: AdmissionReason::SqmL7AppDrop,
                hw_offload_eligible: false,
            };
        }

        // Stage 2: VPN / IPsec xfrm0 / IPv6 NAT66+XFRM / WireGuard / TUN-XDP exclusions
        let is_xfrm_iface = flow.iif.starts_with("xfrm") || flow.oif.starts_with("xfrm");
        let is_xfrm_mark = (flow.meta_mark & (META_VPN_IPSEC_XFRM | META_VPN_IPV6_NAT66_XFRM)) != 0;
        if self.exclude_ipsec_xfrm
            && (matches!(flow.vpn_path, VpnDataPath::IpsecXfrm { .. })
                || is_xfrm_iface
                || is_xfrm_mark)
        {
            let reason = if flow.uses_nat66
                || (flow.meta_mark & META_VPN_IPV6_NAT66_XFRM) != 0
                || (flow.family == FlowFamily::Ipv6 && is_xfrm_iface)
            {
                AdmissionReason::Ipv6Nat66XfrmBypass
            } else {
                AdmissionReason::IpsecXfrmBypass
            };
            return AdmissionDecision {
                action: AdmissionAction::BypassToKernelSlowPath,
                stage: AdmissionStage::VpnAndTunnelExclusion,
                reason,
                hw_offload_eligible: false,
            };
        }

        let is_wg_iface = flow.iif.starts_with("wg") || flow.oif.starts_with("wg");
        if self.exclude_wireguard
            && (matches!(flow.vpn_path, VpnDataPath::WireGuard { .. })
                || is_wg_iface
                || (flow.meta_mark & META_VPN_WIREGUARD) != 0)
        {
            return AdmissionDecision {
                action: AdmissionAction::BypassToKernelSlowPath,
                stage: AdmissionStage::VpnAndTunnelExclusion,
                reason: AdmissionReason::WireGuardCpuPath,
                hw_offload_eligible: false,
            };
        }

        let is_tun_iface = self
            .tun_interfaces
            .iter()
            .any(|t| t == &flow.iif || t == &flow.oif)
            || flow.iif.starts_with("tun")
            || flow.oif.starts_with("tun");
        let is_proxy_marked = self.proxy_mark_mask != 0
            && (flow.meta_mark & self.proxy_mark_mask) == self.proxy_mark;
        if self.exclude_tun_proxy
            && (matches!(flow.vpn_path, VpnDataPath::TunProxy { .. })
                || is_tun_iface
                || is_proxy_marked)
        {
            return AdmissionDecision {
                action: AdmissionAction::BypassToKernelSlowPath,
                stage: AdmissionStage::VpnAndTunnelExclusion,
                reason: AdmissionReason::TunProxyBypass,
                hw_offload_eligible: false,
            };
        }

        // Stage 3: Rate-limit & explicit flowtable deny gate
        if (flow.meta_mark & META_FT_DENY_OFFLOAD) != 0 {
            return AdmissionDecision {
                action: AdmissionAction::BypassToKernelSlowPath,
                stage: AdmissionStage::RateLimitAndInspectionGate,
                reason: AdmissionReason::ExplicitFlowtableDenyMark,
                hw_offload_eligible: false,
            };
        }
        if matches!(flow.rate_limit_mode, FlowRateLimitMode::SoftwareInspect) {
            return AdmissionDecision {
                action: AdmissionAction::BypassToKernelSlowPath,
                stage: AdmissionStage::RateLimitAndInspectionGate,
                reason: AdmissionReason::SoftwareRateLimitBypass,
                hw_offload_eligible: false,
            };
        }

        // Stage 4: Protocol, multicast, conntrack confirmation, and Patch 984 FullCone helper check
        if !self.flowtable_enabled {
            return AdmissionDecision {
                action: AdmissionAction::BypassToKernelSlowPath,
                stage: AdmissionStage::ProtocolAndHelperCheck,
                reason: AdmissionReason::FlowtableDisabled,
                hw_offload_eligible: false,
            };
        }
        if flow.is_multicast {
            return AdmissionDecision {
                action: AdmissionAction::BypassToKernelSlowPath,
                stage: AdmissionStage::ProtocolAndHelperCheck,
                reason: AdmissionReason::MulticastExcluded,
                hw_offload_eligible: false,
            };
        }
        if !matches!(flow.proto, FlowProto::Tcp | FlowProto::Udp) {
            return AdmissionDecision {
                action: AdmissionAction::BypassToKernelSlowPath,
                stage: AdmissionStage::ProtocolAndHelperCheck,
                reason: AdmissionReason::ProtocolNotOffloadable,
                hw_offload_eligible: false,
            };
        }
        if !flow.ct_established
            || !flow.ct_confirmed
            || (flow.proto == FlowProto::Udp && !flow.ct_seen_reply)
        {
            return AdmissionDecision {
                action: AdmissionAction::BypassToKernelSlowPath,
                stage: AdmissionStage::ProtocolAndHelperCheck,
                reason: AdmissionReason::ConntrackNotReady,
                hw_offload_eligible: false,
            };
        }

        let mut admitted_via_fullcone_984 = false;
        match &flow.ct_helper {
            CtHelperKind::None => {}
            CtHelperKind::RealAlg(alg_name) => {
                return AdmissionDecision {
                    action: AdmissionAction::BypassToKernelSlowPath,
                    stage: AdmissionStage::ProtocolAndHelperCheck,
                    reason: AdmissionReason::RealAlgHelperExcluded(alg_name.clone()),
                    hw_offload_eligible: false,
                };
            }
            CtHelperKind::BcmNatFullcone {
                permanent_wildcard_expect_live,
            } => {
                // Patch 984 exact condition: ONLY IPv4 UDP + FullCone 984 enabled +
                // live permanent wildcard expectation!
                let eligible = self.fullcone_984_enabled
                    && flow.nat_mode == FullconeMode::BcmFullcone
                    && flow.family == FlowFamily::Ipv4
                    && flow.proto == FlowProto::Udp
                    && *permanent_wildcard_expect_live;
                if !eligible {
                    return AdmissionDecision {
                        action: AdmissionAction::BypassToKernelSlowPath,
                        stage: AdmissionStage::ProtocolAndHelperCheck,
                        reason: AdmissionReason::Fullcone984ExpectationNotLive,
                        hw_offload_eligible: false,
                    };
                }
                admitted_via_fullcone_984 = true;
            }
        }

        // Stage 5: Admit to flowtable (NPU HW offload if enabled, otherwise SW flowtable)
        let action = if self.hw_offload_enabled {
            AdmissionAction::AdmitFlowtableHw
        } else {
            AdmissionAction::AdmitFlowtableSw
        };
        let reason = if admitted_via_fullcone_984 {
            AdmissionReason::Fullcone984UdpAdmitted
        } else if matches!(
            flow.rate_limit_mode,
            FlowRateLimitMode::HardwareMacMeter { .. }
        ) {
            AdmissionReason::HwRateLimitedFlowAdmitted
        } else {
            AdmissionReason::StandardFlowAdmitted
        };
        AdmissionDecision {
            action,
            stage: AdmissionStage::FlowtableAdmission,
            reason,
            hw_offload_eligible: self.hw_offload_enabled,
        }
    }

    /// Build the ordered nftables `forward` chain rules enforcing frozen P0-06 action order:
    /// 1. Block/quarantine/L7-drop BEFORE flowtable admission
    /// 2. Explicit VPN (`xfrm*` / `wg*` / VPN exemption mask) & software-limit/deny gate BEFORE `flow add @ft`
    /// 3. Conditional IPv4/IPv6 `flow add @ft` (excluding multicast, VPN marks, proxy marks, deny marks)
    pub fn build_ordered_forward_rules(
        &self,
        contract: &PolicyMetadataContract,
    ) -> Result<Vec<OrderedForwardRule>, Vec<String>> {
        if let Err(errs) = contract.validate() {
            return Err(errs.into_iter().map(|e| e.to_string()).collect());
        }

        let mut rules = Vec::new();

        // Stage 1: Explicit block / quarantine / L7 app drop (strictly BEFORE flow add @ft!)
        rules.push(OrderedForwardRule {
            stage: AdmissionStage::ExplicitBlockAndQuarantine,
            nft_expr: format!(
                "ct mark 0x{SQM_CT_L7_APP_DROP:08x} meta l4proto tcp counter reject with tcp reset"
            ),
            comment: "zwrt:p006-l7-drop-tcp".to_string(),
        });
        rules.push(OrderedForwardRule {
            stage: AdmissionStage::ExplicitBlockAndQuarantine,
            nft_expr: format!("ct mark 0x{SQM_CT_L7_APP_DROP:08x} counter drop"),
            comment: "zwrt:p006-l7-drop".to_string(),
        });
        rules.push(OrderedForwardRule {
            stage: AdmissionStage::ExplicitBlockAndQuarantine,
            nft_expr: "ip saddr @quarantine_v4 counter drop".to_string(),
            comment: "zwrt:quarantine-fwd-src-v4".to_string(),
        });
        rules.push(OrderedForwardRule {
            stage: AdmissionStage::ExplicitBlockAndQuarantine,
            nft_expr: "ip daddr @quarantine_v4 counter drop".to_string(),
            comment: "zwrt:quarantine-fwd-dst-v4".to_string(),
        });
        rules.push(OrderedForwardRule {
            stage: AdmissionStage::ExplicitBlockAndQuarantine,
            nft_expr: "ip6 saddr @quarantine_v6 counter drop".to_string(),
            comment: "zwrt:quarantine-fwd-src-v6".to_string(),
        });
        rules.push(OrderedForwardRule {
            stage: AdmissionStage::ExplicitBlockAndQuarantine,
            nft_expr: "ip6 daddr @quarantine_v6 counter drop".to_string(),
            comment: "zwrt:quarantine-fwd-dst-v6".to_string(),
        });

        // Stage 2 + Stage 3 + Stage 5: Conditional flowtable admission with explicit VPN/proxy/gate guards
        if self.flowtable_enabled {
            let mut guards = String::new();
            if self.exclude_ipsec_xfrm {
                guards.push_str(&format!("meta mark & 0x{META_MASK_VPN_EXEMPT:08x} == 0 "));
                for pat in &self.xfrm_interfaces {
                    guards.push_str(&format!("iifname != \"{pat}\" oifname != \"{pat}\" "));
                }
            }
            if self.exclude_wireguard {
                for pat in &self.wg_interfaces {
                    guards.push_str(&format!("iifname != \"{pat}\" oifname != \"{pat}\" "));
                }
            }
            // Explicit flowtable deny bit (software rate limit / inspection bypass)
            guards.push_str(&format!(
                "meta mark & 0x{META_FT_DENY_OFFLOAD:08x} == 0 "
            ));
            if self.exclude_tun_proxy {
                guards.push_str(&format!(
                    "meta mark & 0x{:08x} != 0x{:08x} ",
                    self.proxy_mark_mask, self.proxy_mark
                ));
                if !self.tun_interfaces.is_empty() {
                    let tun_expr = if self.tun_interfaces.len() == 1 {
                        format!("\"{}\"", self.tun_interfaces[0])
                    } else {
                        let q: Vec<String> = self
                            .tun_interfaces
                            .iter()
                            .map(|t| format!("\"{t}\""))
                            .collect();
                        format!("{{ {} }}", q.join(", "))
                    };
                    guards.push_str(&format!("iifname != {tun_expr} oifname != {tun_expr} "));
                }
            }

            let v4_comment = if self.fullcone_984_enabled {
                "zwrt:hw-offload-v4-fullcone-984"
            } else {
                "zwrt:hw-offload-v4"
            };
            rules.push(OrderedForwardRule {
                stage: AdmissionStage::FlowtableAdmission,
                nft_expr: format!(
                    "ct state established {guards}meta nfproto ipv4 meta l4proto {{ tcp, udp }} ip daddr != 224.0.0.0/4 flow add @ft counter"
                ),
                comment: v4_comment.to_string(),
            });
            rules.push(OrderedForwardRule {
                stage: AdmissionStage::FlowtableAdmission,
                nft_expr: format!(
                    "ct state established {guards}meta nfproto ipv6 meta l4proto {{ tcp, udp }} ip6 daddr != ff00::/8 flow add @ft counter"
                ),
                comment: "zwrt:hw-offload-v6".to_string(),
            });
        }

        Ok(rules)
    }

    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_bool("flowtable_enabled", self.flowtable_enabled);
        w.kv_bool("hw_offload_enabled", self.hw_offload_enabled);
        w.kv_bool("fullcone_984_enabled", self.fullcone_984_enabled);
        w.kv_bool("exclude_ipsec_xfrm", self.exclude_ipsec_xfrm);
        w.kv_bool("exclude_wireguard", self.exclude_wireguard);
        w.kv_bool("exclude_tun_proxy", self.exclude_tun_proxy);
        w.kv_str("vpn_exempt_mask", &format!("0x{META_MASK_VPN_EXEMPT:08x}"));
        w.kv_str(
            "flowtable_gate_mask",
            &format!("0x{META_MASK_FLOWTABLE_GATE:08x}"),
        );
        w.kv_str(
            "flowtable_deny_bit",
            &format!("0x{META_FT_DENY_OFFLOAD:08x}"),
        );
        w.end_obj();
        w.into_string()
    }
}

/// Audit result produced by [`verify_forward_chain_order`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardOrderAudit {
    pub quarantine_rules_before_flowtable: usize,
    pub l7_drop_rules_before_flowtable: usize,
    pub flowtable_admit_rules: usize,
    pub xfrm_guarded_flowtable_rules: usize,
    pub deny_gate_guarded_flowtable_rules: usize,
}

/// Statically verify a compiled nftables ruleset's `chain forward` honors P0-06 ordering:
/// - Every quarantine / L7 drop rule appears BEFORE the first `flow add @ft` rule.
/// - Every `flow add @ft` rule excludes `xfrm*` / VPN exemption bits, `META_FT_DENY_OFFLOAD`,
///   and multicast (`224.0.0.0/4` or `ff00::/8`).
pub fn verify_forward_chain_order(ruleset: &str) -> Result<ForwardOrderAudit, Vec<String>> {
    let mut errs = Vec::new();
    let mut in_forward = false;
    let mut seen_flowtable_admit = false;
    let mut quarantine_before = 0usize;
    let mut l7_drop_before = 0usize;
    let mut ft_rules = 0usize;
    let mut xfrm_guarded = 0usize;
    let mut deny_gate_guarded = 0usize;

    let vpn_mask_pat = format!("meta mark & 0x{META_MASK_VPN_EXEMPT:08x} == 0");
    let deny_bit_pat = format!("meta mark & 0x{META_FT_DENY_OFFLOAD:08x} == 0");
    let l7_drop_pat = format!("0x{SQM_CT_L7_APP_DROP:08x}");

    for (idx, raw_line) in ruleset.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line == "chain forward {" {
            in_forward = true;
            continue;
        }
        if in_forward && line == "}" {
            in_forward = false;
            continue;
        }
        if !in_forward {
            continue;
        }

        if line.contains("@quarantine_v4") || line.contains("@quarantine_v6") {
            if seen_flowtable_admit {
                errs.push(format!(
                    "line {line_no}: quarantine drop appears AFTER flow add @ft"
                ));
            } else {
                quarantine_before += 1;
            }
        }
        if line.contains(&l7_drop_pat) {
            if seen_flowtable_admit {
                errs.push(format!(
                    "line {line_no}: L7 app drop (0x5351fffe) appears AFTER flow add @ft"
                ));
            } else {
                l7_drop_before += 1;
            }
        }
        if line.contains("flow add @ft") {
            seen_flowtable_admit = true;
            ft_rules += 1;
            let has_mcast =
                line.contains("ip daddr != 224.0.0.0/4") || line.contains("ip6 daddr != ff00::/8");
            if !has_mcast {
                errs.push(format!(
                    "line {line_no}: flow add @ft missing multicast exclusion"
                ));
            }
            if line.contains(&vpn_mask_pat) && line.contains("xfrm*") {
                xfrm_guarded += 1;
            } else {
                errs.push(format!(
                    "line {line_no}: flow add @ft missing IPsec xfrm0/VPN exemption guard"
                ));
            }
            if line.contains(&deny_bit_pat) {
                deny_gate_guarded += 1;
            } else {
                errs.push(format!(
                    "line {line_no}: flow add @ft missing FlowtableGate deny guard (0x{META_FT_DENY_OFFLOAD:08x})"
                ));
            }
        }
    }

    if ft_rules > 0 && quarantine_before == 0 {
        errs.push("chain forward has flow add @ft without preceding quarantine drops".to_string());
    }

    if errs.is_empty() {
        Ok(ForwardOrderAudit {
            quarantine_rules_before_flowtable: quarantine_before,
            l7_drop_rules_before_flowtable: l7_drop_before,
            flowtable_admit_rules: ft_rules,
            xfrm_guarded_flowtable_rules: xfrm_guarded,
            deny_gate_guarded_flowtable_rules: deny_gate_guarded,
        })
    } else {
        Err(errs)
    }
}
