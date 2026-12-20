// SPDX-License-Identifier: GPL-2.0-only
//! Five-dimensional deterministic execution receipt (`Receipt5D`) aligned 1:1 with
//! `docs/ferroos/api/receipts.yaml` and `docs/ferroos/api/openapi.yaml`.
//!
//! Enforces strict separation of orthogonal dimensions (`stage`, `health`, `evidence`,
//! `freshness`, `support`) and the unique 9-level deterministic visual precedence:
//! `Unsupported > Failed > Disabled > Unknown > Stale > Experimental > Degraded > Correlated > Direct`.

use zte_sys::json::JsonWriter;

/// Top-level visual/API precedence status matching `receipts.yaml` and `openapi.yaml`.
///
/// Ordered from lowest severity (`Direct`, solid green) to highest severity (`Unsupported`),
/// so `max()` / `worst()` always selects the weakest dimension and prevents fake green lights.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TopStatus {
    Direct = 0,
    Correlated = 1,
    Degraded = 2,
    Experimental = 3,
    Stale = 4,
    Unknown = 5,
    Disabled = 6,
    Failed = 7,
    Unsupported = 8,
}

impl TopStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "Direct",
            Self::Correlated => "Correlated",
            Self::Degraded => "Degraded",
            Self::Experimental => "Experimental",
            Self::Stale => "Stale",
            Self::Unknown => "Unknown",
            Self::Disabled => "Disabled",
            Self::Failed => "Failed",
            Self::Unsupported => "Unsupported",
        }
    }

    pub const fn worst(self, other: Self) -> Self {
        if (self as u8) >= (other as u8) {
            self
        } else {
            other
        }
    }
}

/// Hardware programming verification status (`hw_programmed` dimension in `Receipt5D`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HwProgrammed {
    True,
    False,
    NotApplicable,
    Unknown,
}

impl HwProgrammed {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::True => "true",
            Self::False => "false",
            Self::NotApplicable => "not_applicable",
            Self::Unknown => "unknown",
        }
    }

    pub const fn to_top_status(self) -> TopStatus {
        match self {
            Self::True | Self::NotApplicable => TopStatus::Direct,
            Self::False => TopStatus::Degraded,
            Self::Unknown => TopStatus::Unknown,
        }
    }
}

/// Operational health status (`health` orthogonal dimension).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthStatus {
    Healthy,
    Degraded,
    Failed,
    Disabled,
}

impl HealthStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::Degraded => "Degraded",
            Self::Failed => "Failed",
            Self::Disabled => "Disabled",
        }
    }

    pub const fn to_top_status(self) -> TopStatus {
        match self {
            Self::Healthy => TopStatus::Direct,
            Self::Degraded => TopStatus::Degraded,
            Self::Failed => TopStatus::Failed,
            Self::Disabled => TopStatus::Disabled,
        }
    }
}

/// Orthogonal evidence source level (`evidence` + `evidence_verified`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceLevel {
    Direct,
    Correlated,
    Unknown,
}

impl EvidenceLevel {
    /// PascalCase representation for `evidence` / SSE `evidence_state`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "Direct",
            Self::Correlated => "Correlated",
            Self::Unknown => "Unknown",
        }
    }

    /// Lowercase representation for `Receipt5D.evidence_verified` per `openapi.yaml`.
    pub const fn as_lower_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Correlated => "correlated",
            Self::Unknown => "unknown",
        }
    }

    pub const fn to_top_status(self) -> TopStatus {
        match self {
            Self::Direct => TopStatus::Direct,
            Self::Correlated => TopStatus::Correlated,
            Self::Unknown => TopStatus::Unknown,
        }
    }
}

/// Orthogonal freshness of a sampled reading (`freshness`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    Stale,
    Missing,
}

impl Freshness {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "Fresh",
            Self::Stale => "Stale",
            Self::Missing => "Missing",
        }
    }

    pub const fn to_top_status(self) -> TopStatus {
        match self {
            Self::Fresh => TopStatus::Direct,
            Self::Stale => TopStatus::Stale,
            Self::Missing => TopStatus::Unknown,
        }
    }
}

/// Orthogonal board/hardware support maturity (`support`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupportLevel {
    Supported,
    Experimental,
    Unsupported,
}

impl SupportLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "Supported",
            Self::Experimental => "Experimental",
            Self::Unsupported => "Unsupported",
        }
    }

    pub const fn as_lower_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Experimental => "experimental",
            Self::Unsupported => "unsupported",
        }
    }

    pub const fn to_top_status(self) -> TopStatus {
        match self {
            Self::Supported => TopStatus::Direct,
            Self::Experimental => TopStatus::Experimental,
            Self::Unsupported => TopStatus::Unsupported,
        }
    }
}

/// Orthogonal execution lifecycle stage (`stage`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionStage {
    Requested,
    Accepted,
    Programmed,
    Observed,
    Proven,
}

impl ExecutionStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "Requested",
            Self::Accepted => "Accepted",
            Self::Programmed => "Programmed",
            Self::Observed => "Observed",
            Self::Proven => "Proven",
        }
    }
}

/// Canonical flat five-dimensional execution receipt matching `openapi.yaml#Receipt5D`.
///
/// Top-level `top_status` is ALWAYS determined by the weakest dimension across the
/// 5 execution fields and the 4 orthogonal gates (`health`, `evidence`, `freshness`, `support`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt5D {
    pub config_saved: bool,
    pub runtime_applied: bool,
    pub hw_programmed: HwProgrammed,
    pub evidence_verified: EvidenceLevel,
    pub rollback_ready: bool,
    pub stage: ExecutionStage,
    pub health: HealthStatus,
    pub evidence: EvidenceLevel,
    pub freshness: Freshness,
    pub support: SupportLevel,
    pub sampled_mono_ms: u64,
    pub ttl_ms: u64,
    pub summary: String,
}

impl Receipt5D {
    /// Deterministic weakest-dimension precedence resolution matching `receipts.yaml`.
    /// Never fabricates solid green (`TopStatus::Direct`) if any dimension is degraded,
    /// unknown, stale, experimental, disabled, failed, or unsupported.
    pub fn top_status(&self) -> TopStatus {
        let mut worst = TopStatus::Direct;
        if !self.config_saved {
            worst = worst.worst(TopStatus::Failed);
        }
        if !self.runtime_applied {
            worst = worst.worst(TopStatus::Degraded);
        }
        worst = worst.worst(self.hw_programmed.to_top_status());
        worst = worst.worst(self.evidence_verified.to_top_status());
        if !self.rollback_ready {
            worst = worst.worst(TopStatus::Degraded);
        }
        worst = worst.worst(self.health.to_top_status());
        worst = worst.worst(self.evidence.to_top_status());
        worst = worst.worst(self.freshness.to_top_status());
        worst = worst.worst(self.support.to_top_status());
        worst
    }

    /// True ONLY when every single dimension and orthogonal gate resolves to `TopStatus::Direct`.
    pub fn is_green(&self) -> bool {
        self.top_status() == TopStatus::Direct
    }

    /// Serialize to canonical flat `openapi.yaml` `Receipt5D` JSON object.
    pub fn write_json(&self, w: &mut JsonWriter) {
        let top = self.top_status();
        w.begin_obj();
        w.kv_bool("config_saved", self.config_saved);
        w.kv_bool("runtime_applied", self.runtime_applied);
        w.kv_str("hw_programmed", self.hw_programmed.as_str());
        w.kv_str("evidence_verified", self.evidence_verified.as_lower_str());
        w.kv_bool("rollback_ready", self.rollback_ready);
        w.kv_str("top_status", top.as_str());
        w.kv_bool("is_green", top == TopStatus::Direct);
        w.kv_str("stage", self.stage.as_str());
        w.kv_str("health", self.health.as_str());
        w.kv_str("evidence", self.evidence.as_str());
        w.kv_str("freshness", self.freshness.as_str());
        w.kv_str("support", self.support.as_str());
        w.kv_u64("sampled_mono_ms", self.sampled_mono_ms);
        w.kv_u64("ttl_ms", self.ttl_ms);
        w.kv_str("summary", &self.summary);
        w.end_obj();
    }
}
