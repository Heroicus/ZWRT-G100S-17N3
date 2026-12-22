// SPDX-License-Identifier: GPL-2.0-only
//! Shared internal infrastructure primitives for `ferro-apid`.
//!
//! Callers import directly via `crate::infra::{json, sys, uci}::*` to keep
//! dependency edges explicit and avoid unused re-export warnings.

pub(crate) mod json;
pub(crate) mod sys;
pub(crate) mod uci;
