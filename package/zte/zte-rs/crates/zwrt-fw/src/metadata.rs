// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 4.0 Policy Metadata Ownership Contract (P0-04).
//!
//! Formally decouples packet-level `meta mark` (policy routing / multi-WAN egress /
//! proxy bypass / VPN exemption / flowtable admission gate / policy generation) from
//! flow-level `ct mark` (exclusively owned by ZX279133 Patch 317 SQM `0x5300_xxxx`).
//!
//! Kernel Patch 317 (`317-netfilter-flowtable-sqm-learn.patch:1319-1347`) occupies
//! all 32 bits of `ct->mark`:
//! - `[31:16]` (`0xFFFF_0000`): SQM signature prefix `0x5300_0000` (keeping bits `[23:16]`
//!   `0x00FF_0000` strictly zero to avoid Tailscale `mangle PREROUTING` collisions;
//!   legacy pin `0x5300_4d00..0x5300_4d07`, L7 drop `0x5300_fffe`)
//! - `[15:8]`  (`0x0000_FF00`): observation packet counter / FIN_* / classification origin tag
//! - `[7:3]`   (`0x0000_00F8`): EXEMPT | PINNED | BT | FAST | FINAL flags
//! - `[2:0]`   (`0x0000_0007`): hardware queue Q0..Q7
//!
//! Because Patch 317 treats any non-zero, non-`0x5300` `ct->mark` as external interference
//! (`K/317:4607-4633`), no other subsystem (Multi-WAN, PBR, VPN) may claim or write any bit
//! of `ct mark`. All routing, VPN, proxy, and generation state MUST live in disjoint bitfields
//! of packet-level `meta mark` and be updated exclusively with masked read-modify-write rules.

use std::fmt;
use zte_sys::json::JsonWriter;

// ---------------------------------------------------------------------------
// Canonical 32-bit `ct mark` constants (Patch 317 — exclusively owned by SQM)
// ---------------------------------------------------------------------------

pub const CT_MARK_FULL_MASK: u32 = 0xFFFF_FFFF;
pub const SQM_CT_PREFIX_MASK: u32 = 0xFFFF_0000;
pub const SQM_CT_PREFIX: u32 = 0x5300_0000;
pub const SQM_CT_LEGACY_MASK: u32 = 0xFFFF_FFF8;
pub const SQM_CT_LEGACY_PREFIX: u32 = 0x5300_4D00;
pub const SQM_CT_L7_APP_DROP: u32 = 0x5300_FFFE;
pub const SQM_CT_META_MASK: u32 = 0x0000_FF00;
pub const SQM_CT_FLAGS_MASK: u32 = 0x0000_00F8;
pub const SQM_CT_QUEUE_MASK: u32 = 0x0000_0007;

pub const SQM_CT_F_EXEMPT: u32 = 1 << 3;
pub const SQM_CT_F_PINNED: u32 = 1 << 4;
pub const SQM_CT_F_BT: u32 = 1 << 5;
pub const SQM_CT_F_FAST: u32 = 1 << 6;
pub const SQM_CT_F_FINAL: u32 = 1 << 7;

// ---------------------------------------------------------------------------
// Canonical 32-bit `meta mark` partition (FerroOS 4.0 — strictly disjoint)
// ---------------------------------------------------------------------------

/// Bits `[7:0]`: Multi-WAN egress line selector (`0x00` = default, `0x01..=0xFE` = line ID).
pub const META_MASK_MULTIWAN: u32 = 0x0000_00FF;
/// Bits `[15:8]`: TUN-XDP proxy bypass plane (preserves legacy `0x0100` proxy / `0x0200` direct).
pub const META_MASK_PROXY_BYPASS: u32 = 0x0000_FF00;
/// Bits `[19:16]`: VPN / IPsec `xfrm0` / WireGuard exemption & control-plane bits.
pub const META_MASK_VPN_EXEMPT: u32 = 0x000F_0000;
/// Bits `[23:20]`: Flowtable admission gate & sticky routing control bits.
pub const META_MASK_FLOWTABLE_GATE: u32 = 0x00F0_0000;
/// Bits `[31:24]`: Rolling 8-bit policy generation epoch (`1..=255`, `0` = untagged).
pub const META_MASK_POLICY_GEN: u32 = 0xFF00_0000;

/// VPN exemption bit flags inside `META_MASK_VPN_EXEMPT` (`[19:16]`).
pub const META_VPN_IPSEC_XFRM: u32 = 0x0001_0000;
pub const META_VPN_CONTROL_PLANE: u32 = 0x0002_0000;
pub const META_VPN_WIREGUARD: u32 = 0x0004_0000;
pub const META_VPN_IPV6_NAT66_XFRM: u32 = 0x0008_0000;

/// Flowtable gate bit flags inside `META_MASK_FLOWTABLE_GATE` (`[23:20]`).
pub const META_FT_DENY_OFFLOAD: u32 = 0x0010_0000;
pub const META_FT_FULLCONE_984_CANDIDATE: u32 = 0x0020_0000;
pub const META_FT_STICKY_PINNED: u32 = 0x0040_0000;

// Compile-time proof that canonical `meta mark` masks are pairwise disjoint and cover 32 bits.
const _: () = {
    assert!((META_MASK_MULTIWAN & META_MASK_PROXY_BYPASS) == 0);
    assert!((META_MASK_MULTIWAN & META_MASK_VPN_EXEMPT) == 0);
    assert!((META_MASK_MULTIWAN & META_MASK_FLOWTABLE_GATE) == 0);
    assert!((META_MASK_MULTIWAN & META_MASK_POLICY_GEN) == 0);
    assert!((META_MASK_PROXY_BYPASS & META_MASK_VPN_EXEMPT) == 0);
    assert!((META_MASK_PROXY_BYPASS & META_MASK_FLOWTABLE_GATE) == 0);
    assert!((META_MASK_PROXY_BYPASS & META_MASK_POLICY_GEN) == 0);
    assert!((META_MASK_VPN_EXEMPT & META_MASK_FLOWTABLE_GATE) == 0);
    assert!((META_MASK_VPN_EXEMPT & META_MASK_POLICY_GEN) == 0);
    assert!((META_MASK_FLOWTABLE_GATE & META_MASK_POLICY_GEN) == 0);
    assert!(
        (META_MASK_MULTIWAN
            | META_MASK_PROXY_BYPASS
            | META_MASK_VPN_EXEMPT
            | META_MASK_FLOWTABLE_GATE
            | META_MASK_POLICY_GEN)
            == 0xFFFF_FFFF
    );
    assert!(
        (SQM_CT_PREFIX_MASK | SQM_CT_META_MASK | SQM_CT_FLAGS_MASK | SQM_CT_QUEUE_MASK)
            == CT_MARK_FULL_MASK
    );
};

/// Netfilter mark plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MarkPlane {
    /// Packet-level `meta mark` / `skb->mark` (used by `ip rule fwmark`, PBR, VPN, flowtable gate).
    MetaMark,
    /// Flow-level `ct mark` / `nf_conn->mark` (exclusively owned by Patch 317 SQM).
    CtMark,
}

impl MarkPlane {
    pub fn as_str(self) -> &'static str {
        match self {
            MarkPlane::MetaMark => "meta_mark",
            MarkPlane::CtMark => "ct_mark",
        }
    }
}

/// Logical owner of a bitfield slice in `meta mark` or `ct mark`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum MetadataOwner {
    /// Kernel Patch 317 + `zte-sqm-ctl` SQM/ZOAF 8-queue classifier.
    SqmClassifier,
    /// Multi-WAN policy routing / line selector (`ip rule fwmark` -> per-WAN routing table).
    MultiWanRouting,
    /// TUN-XDP proxy bypass & direct LAN/CN preservation.
    ProxyBypass,
    /// IPsec `xfrm0`, IKE/ESP control-plane, WireGuard, and IPv6 NAT66+XFRM exemption.
    VpnExemption,
    /// Unified flowtable admission gate (deny offload / FullCone 984 / sticky session).
    FlowtableGate,
    /// Monotonic configuration generation tagger (`policy_generation`).
    PolicyGeneration,
    /// Extension/test custom owner (rejected on `CtMark`, checked for overlap on `MetaMark`).
    Custom(String),
}

impl MetadataOwner {
    pub fn as_str(&self) -> &str {
        match self {
            MetadataOwner::SqmClassifier => "sqm_classifier",
            MetadataOwner::MultiWanRouting => "multiwan_routing",
            MetadataOwner::ProxyBypass => "proxy_bypass",
            MetadataOwner::VpnExemption => "vpn_exemption",
            MetadataOwner::FlowtableGate => "flowtable_gate",
            MetadataOwner::PolicyGeneration => "policy_generation",
            MetadataOwner::Custom(name) => name.as_str(),
        }
    }
}

/// Single declared ownership slice of a 32-bit mark plane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitfieldAllocation {
    pub owner: MetadataOwner,
    pub plane: MarkPlane,
    pub mask: u32,
    pub description: String,
}

/// Decoded Patch 317 SQM `ct mark` structure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqmCtMarkDecoded {
    pub raw: u32,
    pub queue: u8,
    pub flags: u8,
    pub meta_byte: u8,
    pub is_legacy_pin: bool,
    pub is_l7_app_drop: bool,
    pub is_final: bool,
}

/// Static contract violation errors that MUST reject firewall/policy compilation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetadataConflictError {
    ZeroPolicyGeneration,
    EmptyMask {
        owner: MetadataOwner,
        plane: MarkPlane,
    },
    PlaneMismatch {
        owner: MetadataOwner,
        expected: MarkPlane,
        actual: MarkPlane,
    },
    DuplicateOwner {
        owner: MetadataOwner,
        plane: MarkPlane,
    },
    BitmaskOverlap {
        plane: MarkPlane,
        owner_a: MetadataOwner,
        mask_a: u32,
        owner_b: MetadataOwner,
        mask_b: u32,
        overlap_bits: u32,
    },
    /// Non-SQM subsystem attempted to claim or write `ct mark` (Patch 317 owns all 32 bits).
    CtMarkOwnerViolation {
        offending_owner: MetadataOwner,
        requested_mask: u32,
    },
    /// Multi-WAN routing rule explicitly attempted to target `ct mark`.
    MultiWanCtMarkForbidden {
        rule_name: String,
    },
    /// Value does not fit inside the owner's allocated bitmask.
    ValueOutOfOwnedMask {
        owner: MetadataOwner,
        plane: MarkPlane,
        value: u32,
        allowed_mask: u32,
    },
    /// Owner is not registered in the active contract for this plane.
    UnregisteredOwner {
        owner: MetadataOwner,
        plane: MarkPlane,
    },
    /// SQM `ct mark` is missing the mandatory `0x5300` upper-16 prefix.
    InvalidSqmCtMark {
        value: u32,
        reason: String,
    },
    /// Multi-WAN line selector `0` or `0xFF` is reserved and invalid as a route target.
    InvalidMultiWanSelector {
        selector: u8,
    },
}

impl fmt::Display for MetadataConflictError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroPolicyGeneration => write!(f, "policy_generation must be >= 1"),
            Self::EmptyMask { owner, plane } => write!(
                f,
                "empty bitmask (0x00000000) for owner '{}' on {}",
                owner.as_str(),
                plane.as_str()
            ),
            Self::PlaneMismatch {
                owner,
                expected,
                actual,
            } => write!(
                f,
                "allocation for owner '{}' placed on {} but declared {}",
                owner.as_str(),
                expected.as_str(),
                actual.as_str()
            ),
            Self::DuplicateOwner { owner, plane } => write!(
                f,
                "duplicate allocation for owner '{}' on {}",
                owner.as_str(),
                plane.as_str()
            ),
            Self::BitmaskOverlap {
                plane,
                owner_a,
                mask_a,
                owner_b,
                mask_b,
                overlap_bits,
            } => write!(
                f,
                "bitmask overlap on {}: '{}' (0x{:08x}) overlaps '{}' (0x{:08x}) at bits 0x{:08x}",
                plane.as_str(),
                owner_a.as_str(),
                mask_a,
                owner_b.as_str(),
                mask_b,
                overlap_bits
            ),
            Self::CtMarkOwnerViolation {
                offending_owner,
                requested_mask,
            } => write!(
                f,
                "ct mark ownership violation: '{}' requested 0x{:08x}, but Patch 317 SQM exclusively owns 0xffffffff",
                offending_owner.as_str(),
                requested_mask
            ),
            Self::MultiWanCtMarkForbidden { rule_name } => write!(
                f,
                "multi-WAN rule '{}' is forbidden from writing ct mark; use packet-level meta mark (0x{:08x})",
                rule_name, META_MASK_MULTIWAN
            ),
            Self::ValueOutOfOwnedMask {
                owner,
                plane,
                value,
                allowed_mask,
            } => write!(
                f,
                "value 0x{:08x} for '{}' on {} escapes owned mask 0x{:08x}",
                value,
                owner.as_str(),
                plane.as_str(),
                allowed_mask
            ),
            Self::UnregisteredOwner { owner, plane } => write!(
                f,
                "owner '{}' is not registered on {}",
                owner.as_str(),
                plane.as_str()
            ),
            Self::InvalidSqmCtMark { value, reason } => {
                write!(f, "invalid SQM ct mark 0x{:08x}: {}", value, reason)
            }
            Self::InvalidMultiWanSelector { selector } => write!(
                f,
                "invalid multi-WAN line selector {} (allowed 1..=254)",
                selector
            ),
        }
    }
}

impl std::error::Error for MetadataConflictError {}

/// Multi-WAN policy routing rule compiled strictly onto packet-level `meta mark`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiWanPolicyRule {
    pub name: String,
    pub enabled: bool,
    /// Optional source IPv4/CIDR or IPv6/CIDR selector.
    pub src_cidr: Option<String>,
    /// Optional destination IPv4/CIDR, IPv6/CIDR, or `@nftset` reference.
    pub dst_match: Option<String>,
    /// Logical WAN selector `1..=254` encoded into `META_MASK_MULTIWAN` (`[7:0]`).
    pub line_selector: u8,
    /// Target Linux routing table ID (e.g. 100, 101) matched by `ip rule fwmark`.
    pub routing_table: u32,
    /// Optional explicit forbidden attempt flag (used by contract validator/tests to reject ct mark writes).
    pub target_plane: MarkPlane,
}

/// Explicit VPN / IPsec `xfrm0` / WireGuard policy rule compiled onto `META_MASK_VPN_EXEMPT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VpnExemptionRule {
    pub name: String,
    pub enabled: bool,
    /// Tunnel interface name or prefix pattern (e.g. `"xfrm0"`, `"wg0"`).
    pub tunnel_ifname: String,
    /// Whether this tunnel carries IPsec XFRM traffic (bypasses NPU flowtable).
    pub is_ipsec_xfrm: bool,
    /// Whether IPv6 NAT66 is combined with this XFRM tunnel (forces strict flowtable bypass).
    pub ipv6_nat66: bool,
    /// Whether to pin IKE/NAT-T/ESP outer control traffic (UDP 500/4500, ESP proto 50).
    pub pin_control_plane: bool,
}

/// Formal Policy Metadata Contract arbitrating all `meta mark` and `ct mark` writers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyMetadataContract {
    pub contract_version: u32,
    pub policy_generation: u64,
    pub meta_allocations: Vec<BitfieldAllocation>,
    pub ct_allocations: Vec<BitfieldAllocation>,
}

impl PolicyMetadataContract {
    /// Canonical FerroOS 4.0 contract with non-overlapping 32-bit `meta mark`
    /// and Patch 317 SQM-exclusive 32-bit `ct mark`.
    pub fn ferro_v4(policy_generation: u64) -> Self {
        Self {
            contract_version: 1,
            policy_generation,
            meta_allocations: vec![
                BitfieldAllocation {
                    owner: MetadataOwner::MultiWanRouting,
                    plane: MarkPlane::MetaMark,
                    mask: META_MASK_MULTIWAN,
                    description: "Multi-WAN line selector [7:0] for ip rule fwmark lookup"
                        .to_string(),
                },
                BitfieldAllocation {
                    owner: MetadataOwner::ProxyBypass,
                    plane: MarkPlane::MetaMark,
                    mask: META_MASK_PROXY_BYPASS,
                    description: "TUN-XDP proxy (0x0100) / direct bypass (0x0200) [15:8]"
                        .to_string(),
                },
                BitfieldAllocation {
                    owner: MetadataOwner::VpnExemption,
                    plane: MarkPlane::MetaMark,
                    mask: META_MASK_VPN_EXEMPT,
                    description: "IPsec xfrm0 / IKE-ESP control / WireGuard / NAT66+XFRM [19:16]"
                        .to_string(),
                },
                BitfieldAllocation {
                    owner: MetadataOwner::FlowtableGate,
                    plane: MarkPlane::MetaMark,
                    mask: META_MASK_FLOWTABLE_GATE,
                    description: "Flowtable deny / FullCone 984 / sticky routing gate [23:20]"
                        .to_string(),
                },
                BitfieldAllocation {
                    owner: MetadataOwner::PolicyGeneration,
                    plane: MarkPlane::MetaMark,
                    mask: META_MASK_POLICY_GEN,
                    description: "Rolling 8-bit policy_generation epoch [31:24]".to_string(),
                },
            ],
            ct_allocations: vec![BitfieldAllocation {
                owner: MetadataOwner::SqmClassifier,
                plane: MarkPlane::CtMark,
                mask: CT_MARK_FULL_MASK,
                description:
                    "Patch 317 SQM exclusive 32-bit encoding ([31:16]=0x5300, [15:8]=meta, [7:3]=flags, [2:0]=Q0..Q7)"
                        .to_string(),
            }],
        }
    }

    /// Monotonically advance `policy_generation` and return the new generation number.
    pub fn advance_generation(&mut self) -> u64 {
        self.policy_generation = self.policy_generation.saturating_add(1).max(1);
        self.policy_generation
    }

    /// Encode the active `policy_generation` into a non-zero 8-bit epoch (`1..=255`) shifted to `[31:24]`.
    pub fn generation_epoch_u8(&self) -> u8 {
        if self.policy_generation == 0 {
            0
        } else {
            (((self.policy_generation - 1) % 255) + 1) as u8
        }
    }

    /// Encoded `meta mark` value for the current `policy_generation` inside `META_MASK_POLICY_GEN`.
    pub fn encode_generation_meta_mark(&self) -> u32 {
        (self.generation_epoch_u8() as u32) << 24
    }

    /// Look up the allocated bitmask for an owner on a given plane.
    pub fn mask_for(&self, owner: &MetadataOwner, plane: MarkPlane) -> Option<u32> {
        let list = match plane {
            MarkPlane::MetaMark => &self.meta_allocations,
            MarkPlane::CtMark => &self.ct_allocations,
        };
        list.iter().find(|a| &a.owner == owner).map(|a| a.mask)
    }

    /// Statically verify the contract:
    /// 1. `policy_generation >= 1`
    /// 2. Zero empty masks, zero duplicate owners, zero plane mismatches
    /// 3. Zero non-SQM owners on `ct mark` (Patch 317 exclusivity)
    /// 4. Zero pairwise bitmask overlaps on BOTH `meta mark` and `ct mark`
    pub fn validate(&self) -> Result<(), Vec<MetadataConflictError>> {
        let mut errs = Vec::new();
        if self.policy_generation == 0 {
            errs.push(MetadataConflictError::ZeroPolicyGeneration);
        }

        validate_plane(&self.meta_allocations, MarkPlane::MetaMark, &mut errs);
        validate_plane(&self.ct_allocations, MarkPlane::CtMark, &mut errs);

        for alloc in &self.ct_allocations {
            if alloc.owner != MetadataOwner::SqmClassifier {
                errs.push(MetadataConflictError::CtMarkOwnerViolation {
                    offending_owner: alloc.owner.clone(),
                    requested_mask: alloc.mask,
                });
            }
        }

        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }

    /// Validate a single value against an owner's allocated mask on `MarkPlane::MetaMark`.
    pub fn validate_meta_value(
        &self,
        owner: &MetadataOwner,
        value: u32,
    ) -> Result<u32, MetadataConflictError> {
        let mask = self
            .mask_for(owner, MarkPlane::MetaMark)
            .ok_or_else(|| MetadataConflictError::UnregisteredOwner {
                owner: owner.clone(),
                plane: MarkPlane::MetaMark,
            })?;
        if (value & !mask) != 0 {
            return Err(MetadataConflictError::ValueOutOfOwnedMask {
                owner: owner.clone(),
                plane: MarkPlane::MetaMark,
                value,
                allowed_mask: mask,
            });
        }
        Ok(mask)
    }

    /// Validate that a `ProxyBypassConfig` mark/mask fits cleanly inside `ProxyBypass`'s owned bits.
    pub fn validate_proxy_bypass_marks(
        &self,
        proxy_mark: u32,
        proxy_mark_mask: u32,
        direct_bypass_mark: u32,
    ) -> Result<(), Vec<MetadataConflictError>> {
        let mut errs = Vec::new();
        let Some(owned) = self.mask_for(&MetadataOwner::ProxyBypass, MarkPlane::MetaMark) else {
            errs.push(MetadataConflictError::UnregisteredOwner {
                owner: MetadataOwner::ProxyBypass,
                plane: MarkPlane::MetaMark,
            });
            return Err(errs);
        };
        if proxy_mark_mask == 0 {
            errs.push(MetadataConflictError::EmptyMask {
                owner: MetadataOwner::ProxyBypass,
                plane: MarkPlane::MetaMark,
            });
        } else if (proxy_mark_mask & !owned) != 0 {
            // Identify which owner(s) overlap the out-of-bounds bits.
            let escaped = proxy_mark_mask & !owned;
            let mut reported_overlap = false;
            for other in &self.meta_allocations {
                if other.owner != MetadataOwner::ProxyBypass && (other.mask & escaped) != 0 {
                    errs.push(MetadataConflictError::BitmaskOverlap {
                        plane: MarkPlane::MetaMark,
                        owner_a: MetadataOwner::ProxyBypass,
                        mask_a: proxy_mark_mask,
                        owner_b: other.owner.clone(),
                        mask_b: other.mask,
                        overlap_bits: other.mask & escaped,
                    });
                    reported_overlap = true;
                }
            }
            if !reported_overlap {
                errs.push(MetadataConflictError::ValueOutOfOwnedMask {
                    owner: MetadataOwner::ProxyBypass,
                    plane: MarkPlane::MetaMark,
                    value: proxy_mark_mask,
                    allowed_mask: owned,
                });
            }
        }
        if (proxy_mark & !owned) != 0 {
            errs.push(MetadataConflictError::ValueOutOfOwnedMask {
                owner: MetadataOwner::ProxyBypass,
                plane: MarkPlane::MetaMark,
                value: proxy_mark,
                allowed_mask: owned,
            });
        }
        if (direct_bypass_mark & !owned) != 0 {
            errs.push(MetadataConflictError::ValueOutOfOwnedMask {
                owner: MetadataOwner::ProxyBypass,
                plane: MarkPlane::MetaMark,
                value: direct_bypass_mark,
                allowed_mask: owned,
            });
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }

    /// Validate a multi-WAN routing rule and encode its masked `meta mark` value.
    /// Explicitly rejects any attempt to target `MarkPlane::CtMark`.
    pub fn validate_multiwan_rule(
        &self,
        rule: &MultiWanPolicyRule,
    ) -> Result<u32, MetadataConflictError> {
        if rule.target_plane == MarkPlane::CtMark {
            return Err(MetadataConflictError::MultiWanCtMarkForbidden {
                rule_name: rule.name.clone(),
            });
        }
        if rule.line_selector == 0 || rule.line_selector == 0xFF {
            return Err(MetadataConflictError::InvalidMultiWanSelector {
                selector: rule.line_selector,
            });
        }
        let val = rule.line_selector as u32;
        self.validate_meta_value(&MetadataOwner::MultiWanRouting, val)?;
        Ok(val)
    }

    /// Emit a masked nftables `meta mark` update expression that preserves all other owners' bits:
    /// `meta mark set (meta mark & 0x<clear_mask>) | 0x<value>`.
    pub fn nft_set_meta_mark_expr(
        &self,
        owner: &MetadataOwner,
        value: u32,
    ) -> Result<String, MetadataConflictError> {
        let mask = self.validate_meta_value(owner, value)?;
        let clear_mask = !mask;
        Ok(format!(
            "meta mark set (meta mark & 0x{clear_mask:08x}) | 0x{value:08x}"
        ))
    }

    /// Emit a masked `meta mark` update setting BOTH a subsystem value and the current
    /// `policy_generation` tag atomically (preserving all other owners' bits).
    pub fn nft_set_meta_mark_with_gen_expr(
        &self,
        owner: &MetadataOwner,
        value: u32,
    ) -> Result<String, MetadataConflictError> {
        let mask = self.validate_meta_value(owner, value)?;
        let gen_mask = self
            .mask_for(&MetadataOwner::PolicyGeneration, MarkPlane::MetaMark)
            .ok_or(MetadataConflictError::UnregisteredOwner {
                owner: MetadataOwner::PolicyGeneration,
                plane: MarkPlane::MetaMark,
            })?;
        let gen_val = self.encode_generation_meta_mark();
        let combined_mask = mask | gen_mask;
        let combined_val = value | gen_val;
        let clear_mask = !combined_mask;
        Ok(format!(
            "meta mark set (meta mark & 0x{clear_mask:08x}) | 0x{combined_val:08x}"
        ))
    }

    /// Validate and emit an nftables `ct mark set` expression.
    /// Rejects ANY owner other than `MetadataOwner::SqmClassifier` and any non-`0x5300` value.
    pub fn nft_set_ct_mark_expr(
        &self,
        owner: &MetadataOwner,
        ct_mark: u32,
    ) -> Result<String, MetadataConflictError> {
        if *owner != MetadataOwner::SqmClassifier {
            return Err(MetadataConflictError::CtMarkOwnerViolation {
                offending_owner: owner.clone(),
                requested_mask: CT_MARK_FULL_MASK,
            });
        }
        decode_and_validate_sqm_ct_mark(ct_mark)?;
        Ok(format!("ct mark set 0x{ct_mark:08x}"))
    }

    /// Pure bit-level simulation helper: apply a masked `meta mark` write and verify
    /// all unowned bits remain untouched.
    pub fn apply_meta_mark(
        &self,
        current_meta_mark: u32,
        owner: &MetadataOwner,
        value: u32,
    ) -> Result<u32, MetadataConflictError> {
        let mask = self.validate_meta_value(owner, value)?;
        Ok((current_meta_mark & !mask) | value)
    }

    /// Serialize contract layout and active `policy_generation` for `ferro-apid`.
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        w.kv_u64("contract_version", self.contract_version as u64);
        w.kv_u64("policy_generation", self.policy_generation);
        w.kv_u64("generation_epoch", self.generation_epoch_u8() as u64);
        w.kv_bool("ct_mark_exclusive_sqm", true);
        w.key_arr("meta_mark_owners");
        for a in &self.meta_allocations {
            w.begin_obj();
            w.kv_str("owner", a.owner.as_str());
            w.kv_str("plane", a.plane.as_str());
            w.kv_str("mask_hex", &format!("0x{:08x}", a.mask));
            w.kv_u64("mask", a.mask as u64);
            w.kv_str("description", &a.description);
            w.end_obj();
        }
        w.end_arr();
        w.key_arr("ct_mark_owners");
        for a in &self.ct_allocations {
            w.begin_obj();
            w.kv_str("owner", a.owner.as_str());
            w.kv_str("plane", a.plane.as_str());
            w.kv_str("mask_hex", &format!("0x{:08x}", a.mask));
            w.kv_u64("mask", a.mask as u64);
            w.kv_str("description", &a.description);
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }
}

impl Default for PolicyMetadataContract {
    fn default() -> Self {
        Self::ferro_v4(1)
    }
}

fn validate_plane(
    allocs: &[BitfieldAllocation],
    expected_plane: MarkPlane,
    errs: &mut Vec<MetadataConflictError>,
) {
    for (i, a) in allocs.iter().enumerate() {
        if a.plane != expected_plane {
            errs.push(MetadataConflictError::PlaneMismatch {
                owner: a.owner.clone(),
                expected: expected_plane,
                actual: a.plane,
            });
        }
        if a.mask == 0 {
            errs.push(MetadataConflictError::EmptyMask {
                owner: a.owner.clone(),
                plane: expected_plane,
            });
        }
        for b in &allocs[i + 1..] {
            if a.owner == b.owner {
                errs.push(MetadataConflictError::DuplicateOwner {
                    owner: a.owner.clone(),
                    plane: expected_plane,
                });
            }
            let overlap = a.mask & b.mask;
            if overlap != 0 {
                errs.push(MetadataConflictError::BitmaskOverlap {
                    plane: expected_plane,
                    owner_a: a.owner.clone(),
                    mask_a: a.mask,
                    owner_b: b.owner.clone(),
                    mask_b: b.mask,
                    overlap_bits: overlap,
                });
            }
        }
    }
}

/// Validate and decode a Patch 317 SQM `ct mark`.
pub fn decode_and_validate_sqm_ct_mark(mark: u32) -> Result<SqmCtMarkDecoded, MetadataConflictError> {
    if (mark & SQM_CT_PREFIX_MASK) != SQM_CT_PREFIX {
        return Err(MetadataConflictError::InvalidSqmCtMark {
            value: mark,
            reason: "upper 16 bits [31:16] must equal 0x5300 (Patch 317 SQM prefix)".to_string(),
        });
    }
    let is_l7_app_drop = mark == SQM_CT_L7_APP_DROP;
    let is_legacy_pin = (mark & SQM_CT_LEGACY_MASK) == SQM_CT_LEGACY_PREFIX;
    let queue = (mark & SQM_CT_QUEUE_MASK) as u8;
    let flags = (mark & SQM_CT_FLAGS_MASK) as u8;
    let meta_byte = ((mark & SQM_CT_META_MASK) >> 8) as u8;
    let is_final = (mark & SQM_CT_F_FINAL) != 0;
    Ok(SqmCtMarkDecoded {
        raw: mark,
        queue,
        flags,
        meta_byte,
        is_legacy_pin,
        is_l7_app_drop,
        is_final,
    })
}

/// Static audit of a compiled nftables ruleset verifying P0-04 metadata isolation:
/// - Every `ct mark set 0x...` writes a valid `0x5300_xxxx` SQM value (never multi-WAN/VPN).
/// - Multi-WAN and VPN chains never write `ct mark`.
/// - SQM/HQoS rules never write `meta mark`.
pub fn audit_ruleset_metadata_isolation(ruleset: &str) -> Result<MetadataIsolationAudit, Vec<String>> {
    let mut errs = Vec::new();
    let mut ct_mark_writes = 0usize;
    let mut meta_mark_writes = 0usize;
    let mut multiwan_meta_writes = 0usize;
    let mut vpn_meta_writes = 0usize;
    let mut current_chain = String::new();

    for (idx, raw_line) in ruleset.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("chain ") {
            if let Some(name) = rest.split_whitespace().next() {
                current_chain = name.trim_end_matches('{').to_string();
            }
            continue;
        }
        if line == "}" {
            current_chain.clear();
            continue;
        }

        if let Some(pos) = line.find("ct mark set ") {
            ct_mark_writes += 1;
            let after = &line[pos + "ct mark set ".len()..];
            let tok = after.split_whitespace().next().unwrap_or("");
            if current_chain.contains("multiwan") || current_chain.contains("vpn") {
                errs.push(format!(
                    "line {line_no} (chain {current_chain}): forbidden ct mark write in routing/VPN chain: {line}"
                ));
            }
            if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
                match u32::from_str_radix(hex, 16) {
                    Ok(v) => {
                        if let Err(e) = decode_and_validate_sqm_ct_mark(v) {
                            errs.push(format!("line {line_no}: {e}"));
                        }
                    }
                    Err(_) => errs.push(format!(
                        "line {line_no}: unparseable ct mark literal '{tok}'"
                    )),
                }
            } else {
                errs.push(format!(
                    "line {line_no}: non-literal ct mark expression '{tok}' is disallowed"
                ));
            }
        }

        if line.contains("meta mark set ") {
            meta_mark_writes += 1;
            if current_chain.contains("classify") || line.contains("zwrt:hqos") {
                errs.push(format!(
                    "line {line_no} (chain {current_chain}): SQM/HQoS rule must not write meta mark: {line}"
                ));
            }
            if line.contains("zwrt:multiwan:") {
                multiwan_meta_writes += 1;
            }
            if line.contains("zwrt:vpn:") {
                vpn_meta_writes += 1;
            }
        }
    }

    if errs.is_empty() {
        Ok(MetadataIsolationAudit {
            ct_mark_writes,
            meta_mark_writes,
            multiwan_meta_writes,
            vpn_meta_writes,
        })
    } else {
        Err(errs)
    }
}

/// Summary produced by [`audit_ruleset_metadata_isolation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetadataIsolationAudit {
    pub ct_mark_writes: usize,
    pub meta_mark_writes: usize,
    pub multiwan_meta_writes: usize,
    pub vpn_meta_writes: usize,
}
