// SPDX-License-Identifier: GPL-2.0-only
//! Five-dimensional deterministic execution receipt (`Receipt5D`) with strict
//! weakest-dimension top-level precedence to eliminate fake green lights.

use zte_sys::json::JsonWriter;

/// State of an individual receipt dimension, ordered from strongest/greenest to
/// weakest/most severe according to the canonical precedence law:
/// `Unsupported > Failed > Disabled > Unknown > Stale > Experimental > Degraded > Pending > Correlated > Ok`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DimStatus {
    Ok = 0,
    Correlated = 1,
    Pending = 2,
    Degraded = 3,
    Experimental = 4,
    Stale = 5,
    Unknown = 6,
    Disabled = 7,
    Failed = 8,
    Unsupported = 9,
}

impl DimStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Correlated => "correlated",
            Self::Pending => "pending",
            Self::Degraded => "degraded",
            Self::Experimental => "experimental",
            Self::Stale => "stale",
            Self::Unknown => "unknown",
            Self::Disabled => "disabled",
            Self::Failed => "failed",
            Self::Unsupported => "unsupported",
        }
    }

    pub const fn severity_rank(self) -> u8 {
        self as u8
    }

    pub fn worst(self, other: Self) -> Self {
        if self.severity_rank() >= other.severity_rank() {
            self
        } else {
            other
        }
    }
}

/// Orthogonal evidence source level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceLevel {
    Direct,
    Correlated,
    Unknown,
}

impl EvidenceLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Correlated => "correlated",
            Self::Unknown => "unknown",
        }
    }

    pub const fn to_dim_status(self) -> DimStatus {
        match self {
            Self::Direct => DimStatus::Ok,
            Self::Correlated => DimStatus::Correlated,
            Self::Unknown => DimStatus::Unknown,
        }
    }
}

/// Orthogonal freshness of a sampled reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    Stale,
    Missing,
}

impl Freshness {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::Missing => "missing",
        }
    }

    pub const fn to_dim_status(self) -> DimStatus {
        match self {
            Self::Fresh => DimStatus::Ok,
            Self::Stale => DimStatus::Stale,
            Self::Missing => DimStatus::Unknown,
        }
    }
}

/// Orthogonal board/hardware support maturity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupportLevel {
    Supported,
    Experimental,
    Unsupported,
}

impl SupportLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Experimental => "experimental",
            Self::Unsupported => "unsupported",
        }
    }

    pub const fn to_dim_status(self) -> DimStatus {
        match self {
            Self::Supported => DimStatus::Ok,
            Self::Experimental => DimStatus::Experimental,
            Self::Unsupported => DimStatus::Unsupported,
        }
    }
}

/// Orthogonal execution lifecycle stage.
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
            Self::Requested => "requested",
            Self::Accepted => "accepted",
            Self::Programmed => "programmed",
            Self::Observed => "observed",
            Self::Proven => "proven",
        }
    }
}

/// Five-dimensional deterministic execution receipt.
///
/// The top-level status is ALWAYS dictated by the weakest dimension across the
/// five execution dimensions AND the orthogonal evidence/freshness/support gates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt5D {
    pub config_saved: DimStatus,
    pub runtime_applied: DimStatus,
    pub hw_programmed: DimStatus,
    pub evidence_verified: DimStatus,
    pub rollback_ready: DimStatus,
    pub stage: ExecutionStage,
    pub evidence: EvidenceLevel,
    pub freshness: Freshness,
    pub support: SupportLevel,
    pub summary: String,
}

impl Receipt5D {
    /// Returns the weakest (highest-severity) status across all 5 dimensions
    /// and orthogonal evidence/freshness/support bounds. Never fabricates green.
    pub fn top_level_status(&self) -> DimStatus {
        self.config_saved
            .worst(self.runtime_applied)
            .worst(self.hw_programmed)
            .worst(self.evidence_verified)
            .worst(self.rollback_ready)
            .worst(self.evidence.to_dim_status())
            .worst(self.freshness.to_dim_status())
            .worst(self.support.to_dim_status())
    }

    /// True ONLY when every single dimension and orthogonal gate is strictly healthy/direct/fresh/supported.
    pub fn is_green(&self) -> bool {
        self.top_level_status() == DimStatus::Ok
    }

    /// Serialize to canonical JSON representation.
    pub fn write_json(&self, w: &mut JsonWriter) {
        let top = self.top_level_status();
        w.begin_obj();
        w.kv_str("top_level_status", top.as_str());
        w.kv_bool("is_green", top == DimStatus::Ok);
        w.key_obj("dimensions");
        w.kv_str("config_saved", self.config_saved.as_str());
        w.kv_str("runtime_applied", self.runtime_applied.as_str());
        w.kv_str("hw_programmed", self.hw_programmed.as_str());
        w.kv_str("evidence_verified", self.evidence_verified.as_str());
        w.kv_str("rollback_ready", self.rollback_ready.as_str());
        w.end_obj();
        w.kv_str("stage", self.stage.as_str());
        w.kv_str("evidence", self.evidence.as_str());
        w.kv_str("freshness", self.freshness.as_str());
        w.kv_str("support", self.support.as_str());
        w.kv_str("summary", &self.summary);
        w.end_obj();
    }
}
