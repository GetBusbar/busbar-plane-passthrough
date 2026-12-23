// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Route admission helper for the passthrough plane (`D_ROUTE_ADMISSION`).

use busbar_plugin_sdk::typed::plane::Items;
use busbar_plugin_sdk::typed::Describe;

const SCOPE_WALK: u32 = 2;
const MONEY_UNIT: u32 = 2;
const CALLERS_SHARED: u32 = 1;

/// Admission declaration for a passthrough route: judged in core's walk under `kind`,
/// opening a billable unit with shared caller state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Admission {
    kind: &'static str,
}

impl Admission {
    /// Walk-scoped route admission under `kind`.
    pub(crate) const fn walk(kind: &'static str) -> Self {
        Self { kind }
    }

    /// Emit the `D_ROUTE_ADMISSION` item for `route`.
    pub(crate) fn state(&self, d: &mut Describe<'_>, route: u32) {
        d.route_admission(route, SCOPE_WALK, MONEY_UNIT, CALLERS_SHARED, self.kind);
    }
}
