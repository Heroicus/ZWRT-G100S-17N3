// SPDX-License-Identifier: GPL-2.0-only
//! Three-class configuration authority model for FerroOS 4.0 (`Managed` / `Structured` / `External`).
//!
//! Enforces strict write-ownership boundaries so declarative configuration transactions never
//! silently overwrite third-party packages, external tasks, or undeclared UCI fields.

use std::collections::BTreeMap;
use std::fmt;

use zte_sys::json::JsonWriter;

use crate::diff::ConfigDiff;

/// Three-class configuration authority tier defined by FerroOS 4.0 architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DomainAuthority {
    /// Strong managed domain: changes may cause admin lockout, WAN drop, or routing disruption.
    /// Requires full generational WAL transaction, preflight check, drift guard, and confirm/rollback.
    Managed,
    /// Controlled structured domain: modified through structured adapters with field preservation
    /// and failure rollback; does not force 60s confirm on minor tweaks unless paired with Managed changes.
    Structured,
    /// External / task / third-party domain: packages, tasks, or extensions outside declarative ownership.
    /// Declarative projection MUST NEVER overwrite these files or silently drop their fields.
    External,
}

impl DomainAuthority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Managed => "managed",
            Self::Structured => "structured",
            Self::External => "external",
        }
    }

    pub fn from_str_name(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "managed" => Self::Managed,
            "structured" => Self::Structured,
            _ => Self::External,
        }
    }

    /// True if changes in this domain mandate confirmed-commit rollback safety.
    pub const fn requires_confirmed_tx(self) -> bool {
        matches!(self, Self::Managed)
    }

    /// True if `zwrt-txcfg` is permitted to declaratively project managed keys into this domain.
    pub const fn allows_declarative_projection(self) -> bool {
        matches!(self, Self::Managed | Self::Structured)
    }

    /// True if unmanaged/unknown fields within this domain must be preserved verbatim.
    pub const fn preserves_unknown_fields(self) -> bool {
        true
    }
}

impl fmt::Display for DomainAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle phases for External task domains (package ops, firmware upgrade, disk ops, diagnostics).
/// Distinct from declarative `Staging -> Precheck -> Journaled -> Applied -> Confirmed | RolledBack`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalTaskPhase {
    Created,
    Validated,
    Running,
    Verifying,
    Succeeded,
    Failed,
    RecoveryRequired,
}

impl ExternalTaskPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Validated => "validated",
            Self::Running => "running",
            Self::Verifying => "verifying",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::RecoveryRequired => "recovery_required",
        }
    }
}

/// Static policy record describing a known configuration domain and its second-writer surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainSpec {
    pub canonical_name: &'static str,
    pub aliases: &'static [&'static str],
    pub authority: DomainAuthority,
    pub requires_confirm: bool,
    pub second_writers: &'static [&'static str],
    pub description: &'static str,
}

/// Explicit violation returned when a declarative write attempts to cross an authority boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityViolation {
    pub target: String,
    pub authority: DomainAuthority,
    pub attempted_op: String,
    pub reason: String,
}

impl fmt::Display for AuthorityViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "authority violation on '{}' (domain={}): {} denied — {}",
            self.target,
            self.authority.as_str(),
            self.attempted_op,
            self.reason
        )
    }
}

impl std::error::Error for AuthorityViolation {}

impl AuthorityViolation {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(256);
        self.write_json(&mut w);
        w.into_string()
    }

    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.kv_str("code", "AUTHORITY_VIOLATION");
        w.kv_str("target", &self.target);
        w.kv_str("authority", self.authority.as_str());
        w.kv_str("attempted_op", &self.attempted_op);
        w.kv_str("reason", &self.reason);
        w.end_obj();
    }
}

/// Classification summary for all paths changed in a `ConfigDiff`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiffAuthoritySummary {
    pub managed_paths: Vec<String>,
    pub structured_paths: Vec<String>,
    pub external_paths: Vec<String>,
    pub requires_confirmed_tx: bool,
}

impl DiffAuthoritySummary {
    /// Highest-strictness domain authority touched by this diff.
    pub fn dominant_authority(&self) -> DomainAuthority {
        if !self.external_paths.is_empty() {
            DomainAuthority::External
        } else if !self.managed_paths.is_empty() {
            DomainAuthority::Managed
        } else {
            DomainAuthority::Structured
        }
    }

    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.kv_bool("requires_confirmed_tx", self.requires_confirmed_tx);
        w.kv_str("dominant_authority", self.dominant_authority().as_str());
        w.key_arr("managed_paths");
        for p in &self.managed_paths {
            w.val_str(p);
        }
        w.end_arr();
        w.key_arr("structured_paths");
        for p in &self.structured_paths {
            w.val_str(p);
        }
        w.end_arr();
        w.key_arr("external_paths");
        for p in &self.external_paths {
            w.val_str(p);
        }
        w.end_arr();
        w.end_obj();
    }
}

/// Canonical FerroOS 4.0 UCI package authority specifications.
pub static CANONICAL_UCI_DOMAINS: &[DomainSpec] = &[
    // Class 1: Managed (strong transactional ownership)
    DomainSpec {
        canonical_name: "network",
        aliases: &[],
        authority: DomainAuthority::Managed,
        requires_confirm: true,
        second_writers: &["zte-pon-mgr", "zte-iptv-ctl", "99-zte-onu-network"],
        description: "LAN management IP, WAN interfaces, bridge devices, VLANs, base routes",
    },
    DomainSpec {
        canonical_name: "wireless",
        aliases: &[],
        authority: DomainAuthority::Managed,
        requires_confirm: true,
        second_writers: &["96-g100s-wifi-mesh", "wifi-scripts"],
        description: "Primary Wi-Fi radios, SSIDs, security keys, MLO/WOE/AQL",
    },
    DomainSpec {
        canonical_name: "firewall",
        aliases: &[],
        authority: DomainAuthority::Managed,
        requires_confirm: true,
        second_writers: &["zte-pon-mgr", "zte-iptv-ctl", "95-g100s-17n3-defaults"],
        description: "Management access zones, core forwarding, NAT, FullCone, fast-path offload",
    },
    DomainSpec {
        canonical_name: "dhcp",
        aliases: &[],
        authority: DomainAuthority::Managed,
        requires_confirm: true,
        second_writers: &["95-g100s-17n3-defaults", "zte-sqm-ctl"],
        description: "Management LAN DHCPv4, DNS resolver, static leases, IPv6 RA/DHCPv6",
    },
    DomainSpec {
        canonical_name: "pon",
        aliases: &["zte_pon"],
        authority: DomainAuthority::Managed,
        requires_confirm: true,
        second_writers: &["zte-pon-mgr"],
        description: "ISP GPON/XG-PON optical authentication, LOID/SN, OMCI identity",
    },
    DomainSpec {
        canonical_name: "multidial",
        aliases: &["ferro_routing"],
        authority: DomainAuthority::Managed,
        requires_confirm: true,
        second_writers: &["zte-pon-mgr"],
        description: "Multi-WAN line identity, policy rules, dial-up instances, failover/balance state",
    },
    DomainSpec {
        canonical_name: "dropbear",
        aliases: &[],
        authority: DomainAuthority::Managed,
        requires_confirm: true,
        second_writers: &["99_11_failsafe_dropbear_quick"],
        description: "SSH management daemon instances, port, interface, and auth policy",
    },
    DomainSpec {
        canonical_name: "uhttpd",
        aliases: &["ferro_auth"],
        authority: DomainAuthority::Managed,
        requires_confirm: true,
        second_writers: &[],
        description: "Management HTTPS/TLS listener, UDS reverse-proxy, and control-plane auth",
    },
    // Class 2: Structured (controlled adapters, field-preserving, no forced 60s confirm)
    DomainSpec {
        canonical_name: "sqm-npu",
        aliases: &["zte_sqm"],
        authority: DomainAuthority::Structured,
        requires_confirm: false,
        second_writers: &["zte-sqm-ctl"],
        description: "NPU hardware QoS, SQM profiles, autorate, per-client limits",
    },
    DomainSpec {
        canonical_name: "zte_iptv",
        aliases: &[],
        authority: DomainAuthority::Structured,
        requires_confirm: false,
        second_writers: &["zte-iptv-ctl"],
        description: "IPTV VLAN/IPoE/multicast orchestration adapter",
    },
    DomainSpec {
        canonical_name: "zte_roam",
        aliases: &[],
        authority: DomainAuthority::Structured,
        requires_confirm: false,
        second_writers: &["96-g100s-wifi-mesh"],
        description: "Wi-Fi fast roaming policy presets and FDB eviction",
    },
    DomainSpec {
        canonical_name: "usteer",
        aliases: &[],
        authority: DomainAuthority::Structured,
        requires_confirm: false,
        second_writers: &["96-g100s-wifi-mesh", "zte-roam"],
        description: "OpenWrt usteer band/node steering parameters",
    },
    DomainSpec {
        canonical_name: "zte_fttr",
        aliases: &["zte-miniolt", "zte_miniolt", "zwrt-olt"],
        authority: DomainAuthority::Structured,
        requires_confirm: false,
        second_writers: &["zte-fttrd", "zwrt-olt"],
        description: "FTTR Mini-OLT exclusive optical hardware ownership state machine",
    },
    DomainSpec {
        canonical_name: "zte_mesh",
        aliases: &[],
        authority: DomainAuthority::Structured,
        requires_confirm: false,
        second_writers: &["zte-meshd"],
        description: "Mesh controller role, cluster sync, backhaul policy",
    },
    DomainSpec {
        canonical_name: "system",
        aliases: &[],
        authority: DomainAuthority::Structured,
        requires_confirm: false,
        second_writers: &["99-zte-onu-network", "09_istoreos"],
        description: "Hostname, timezone, NTP, syslog, ZRAM, LED triggers",
    },
    DomainSpec {
        canonical_name: "cpufreq",
        aliases: &[],
        authority: DomainAuthority::Structured,
        requires_confirm: false,
        second_writers: &["95-g100s-17n3-defaults"],
        description: "CPU governor and thermal-safe OPP frequency bounds",
    },
    DomainSpec {
        canonical_name: "fstab",
        aliases: &["cifs"],
        authority: DomainAuthority::Structured,
        requires_confirm: false,
        second_writers: &["blockmount"],
        description: "Storage mount and CIFS declarations validated against live block devices",
    },
    DomainSpec {
        canonical_name: "ksmbd",
        aliases: &[],
        authority: DomainAuthority::Structured,
        requires_confirm: false,
        second_writers: &[],
        description: "SMB share declarations and mount-dependent lifecycle",
    },
    DomainSpec {
        canonical_name: "ddns",
        aliases: &[],
        authority: DomainAuthority::Structured,
        requires_confirm: false,
        second_writers: &[],
        description: "Dynamic DNS provider instances and update status",
    },
    DomainSpec {
        canonical_name: "upnpd",
        aliases: &[],
        authority: DomainAuthority::Structured,
        requires_confirm: false,
        second_writers: &["41_upnp_force"],
        description: "UPnP/NAT-PMP dynamic lease policy",
    },
    DomainSpec {
        canonical_name: "strongswan",
        aliases: &["ipsec", "ferro_ipsec", "ferro_wg"],
        authority: DomainAuthority::Structured,
        requires_confirm: false,
        second_writers: &[],
        description: "IPsec/strongSwan and WireGuard tunnel templates and SA policies",
    },
    DomainSpec {
        canonical_name: "luci-wol",
        aliases: &["ttyd"],
        authority: DomainAuthority::Structured,
        requires_confirm: false,
        second_writers: &[],
        description: "Structured system utility profiles (WOL targets and on-demand terminal config)",
    },
    DomainSpec {
        canonical_name: "zte_ota",
        aliases: &[],
        authority: DomainAuthority::Structured,
        requires_confirm: false,
        second_writers: &["zte-ota"],
        description: "OTA channel, mirror policy, and passive check interval",
    },
];

/// Policy registry governing configuration authority for UCI packages and TOML config sections.
#[derive(Clone, Debug)]
pub struct AuthorityRegistry {
    uci_map: BTreeMap<String, (String, DomainAuthority, bool)>,
    toml_map: BTreeMap<String, DomainAuthority>,
}

impl Default for AuthorityRegistry {
    fn default() -> Self {
        Self::ferro_default()
    }
}

impl AuthorityRegistry {
    /// Construct the canonical FerroOS 4.0 three-class authority registry.
    pub fn ferro_default() -> Self {
        let mut uci_map = BTreeMap::new();
        for spec in CANONICAL_UCI_DOMAINS {
            uci_map.insert(
                spec.canonical_name.to_string(),
                (
                    spec.canonical_name.to_string(),
                    spec.authority,
                    spec.requires_confirm,
                ),
            );
            for alias in spec.aliases {
                uci_map.insert(
                    (*alias).to_string(),
                    (
                        spec.canonical_name.to_string(),
                        spec.authority,
                        spec.requires_confirm,
                    ),
                );
            }
        }

        let mut toml_map = BTreeMap::new();
        // Class 1: Managed TOML roots
        for key in ["lan", "wan", "wifi", "firewall", "pon", "control_plane"] {
            toml_map.insert(key.to_string(), DomainAuthority::Managed);
        }
        // Class 2: Structured TOML roots
        for key in ["system", "sqm", "fttr", "mesh", "storage"] {
            toml_map.insert(key.to_string(), DomainAuthority::Structured);
        }
        // Class 3: External / third-party sandboxed apps & task roots
        for key in ["sandbox", "external", "tasks"] {
            toml_map.insert(key.to_string(), DomainAuthority::External);
        }

        Self { uci_map, toml_map }
    }

    /// Register an additional UCI package classification (primarily for extensibility/tests).
    pub fn register_uci_package(
        &mut self,
        package: impl Into<String>,
        canonical: impl Into<String>,
        authority: DomainAuthority,
    ) {
        let pkg = package.into();
        let can = canonical.into();
        self.uci_map
            .insert(pkg, (can, authority, authority.requires_confirmed_tx()));
    }

    /// Classify an OpenWrt `/etc/config/<package>` file.
    /// Any undeclared or third-party package defaults strictly to `DomainAuthority::External`.
    pub fn classify_uci_package(&self, package: &str) -> DomainAuthority {
        let norm = package.trim();
        self.uci_map
            .get(norm)
            .map(|(_, auth, _)| *auth)
            .unwrap_or(DomainAuthority::External)
    }

    /// Resolve a legacy UCI package alias (e.g. `zte_pon` -> `pon`, `zte_sqm` -> `sqm-npu`).
    pub fn canonical_uci_package(&self, package: &str) -> String {
        let norm = package.trim();
        self.uci_map
            .get(norm)
            .map(|(canonical, _, _)| canonical.clone())
            .unwrap_or_else(|| norm.to_string())
    }

    /// Classify a TOML dotted path (e.g. `lan.ipaddr`, `sqm.upload_kbps`, `sandbox.mihomo.enabled`).
    /// Undeclared top-level roots default strictly to `DomainAuthority::External`.
    pub fn classify_config_path(&self, path: &str) -> DomainAuthority {
        let root = path
            .split(['.', '['])
            .next()
            .unwrap_or("")
            .trim();
        // SSH / admin access fields inside `[system]` can lock out management -> elevate to Managed!
        if root == "system" {
            if matches!(
                path,
                "system.ssh_enabled"
                    | "system.ssh_port"
                    | "system.http_port"
                    | "system.https_enabled"
                    | "system.admin_allow_lan"
            ) {
                return DomainAuthority::Managed;
            }
        }
        self.toml_map
            .get(root)
            .copied()
            .unwrap_or(DomainAuthority::External)
    }

    /// Authorize declarative write/projection onto a UCI package.
    /// Strictly refuses `External` (third-party / undeclared) packages.
    pub fn authorize_uci_write(&self, package: &str) -> Result<DomainAuthority, AuthorityViolation> {
        let auth = self.classify_uci_package(package);
        if !auth.allows_declarative_projection() {
            return Err(AuthorityViolation {
                target: format!("uci:{package}"),
                authority: auth,
                attempted_op: "declarative_uci_write".to_string(),
                reason: format!(
                    "UCI package '{package}' belongs to External/third-party authority; declarative overwrite is forbidden"
                ),
            });
        }
        Ok(auth)
    }

    /// Authorize declarative write onto a TOML config path.
    pub fn authorize_config_path(&self, path: &str) -> Result<DomainAuthority, AuthorityViolation> {
        let auth = self.classify_config_path(path);
        if !auth.allows_declarative_projection() {
            return Err(AuthorityViolation {
                target: path.to_string(),
                authority: auth,
                attempted_op: "declarative_config_write".to_string(),
                reason: format!(
                    "path '{path}' belongs to External/third-party authority; use the dedicated external task manager instead of declarative overwrite"
                ),
            });
        }
        Ok(auth)
    }

    /// Classify every path modified in `diff` and reject unauthorized External domain mutations
    /// unless `allow_external` is explicitly requested by an external orchestrator.
    pub fn authorize_diff(
        &self,
        diff: &ConfigDiff,
        allow_external: bool,
    ) -> Result<DiffAuthoritySummary, AuthorityViolation> {
        let mut summary = DiffAuthoritySummary::default();
        for entry in &diff.entries {
            match self.classify_config_path(&entry.path) {
                DomainAuthority::Managed => {
                    summary.managed_paths.push(entry.path.clone());
                    summary.requires_confirmed_tx = true;
                }
                DomainAuthority::Structured => {
                    summary.structured_paths.push(entry.path.clone());
                }
                DomainAuthority::External => {
                    if !allow_external {
                        return Err(AuthorityViolation {
                            target: entry.path.clone(),
                            authority: DomainAuthority::External,
                            attempted_op: format!("config_diff_{}", entry.kind.as_str()),
                            reason: format!(
                                "cannot mutate External domain path '{}' through declarative transaction without explicit external authorization",
                                entry.path
                            ),
                        });
                    }
                    summary.external_paths.push(entry.path.clone());
                }
            }
        }
        Ok(summary)
    }

    /// Serialize canonical domain specifications as JSON for control-plane inspection.
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(2048);
        w.begin_obj();
        w.kv_str("model", "three-class-authority/v1");
        w.key_arr("uci_domains");
        for spec in CANONICAL_UCI_DOMAINS {
            w.begin_obj();
            w.kv_str("canonical_name", spec.canonical_name);
            w.kv_str("authority", spec.authority.as_str());
            w.kv_bool("requires_confirm", spec.requires_confirm);
            w.key_arr("aliases");
            for a in spec.aliases {
                w.val_str(a);
            }
            w.end_arr();
            w.key_arr("second_writers");
            for sw in spec.second_writers {
                w.val_str(sw);
            }
            w.end_arr();
            w.kv_str("description", spec.description);
            w.end_obj();
        }
        w.end_arr();
        w.key_obj("toml_domains");
        for (k, v) in &self.toml_map {
            w.kv_str(k, v.as_str());
        }
        w.end_obj();
        w.end_obj();
        w.into_string()
    }
}
