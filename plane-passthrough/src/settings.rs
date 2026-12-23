// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Configuration schema (`D_SCHEMA`) and settings parser for the `passthrough:` section.
//!
//! Core owns `pools:` (via `D_GROUP_PATH`) and member connection fields (`provider:`, `url:`,
//! `tls:`, `auth:`, `hooks:`, `max_requests:`, `max_concurrent:`) at `D_UPSTREAM_PATH`
//! (`/upstreams/*`). The plane owns route matching (`match:`, optional `pool:`, optional
//! `strip_prefix:`) and refuses unknown top-level keys, unknown route keys, missing `match`,
//! invalid `strip_prefix`, pools without `members`, and unknown pool references at `check`/`open`.

use std::collections::{BTreeMap, BTreeSet};

use busbar_plugin_sdk::fail::{refused, Fail};
use serde::Deserialize;

use crate::matcher::Pattern;

/// JSON Schema of the `passthrough:` section (`D_SCHEMA`).
pub(crate) const SCHEMA: &str = r##"{"type":"object","properties":{"upstreams":{"additionalProperties":{"$ref":"#/$defs/route"}},"pools":{"type":"object"}},"$defs":{"route":{"description":"One passthrough route member at D_UPSTREAM_PATH `/upstreams/*`. Core reads `provider`, `url`, `tls`, `auth`, and `hooks`; the plane reads `match`, `pool`, and `strip_prefix`.","required":["match"],"properties":{"match":{"type":"string","description":"Path pattern: exact (`/a/b`), prefix (`/api/*`), glob (`/v1/*/status`), regex (`~^/v[0-9]+/.*$`), or catch-all (`/*`)."},"pool":{"type":"string","description":"Optional pool name under `passthrough.pools` to route matched requests to instead of this route's direct member."},"strip_prefix":{"type":"string","description":"Optional literal path prefix starting with `/` stripped before forwarding upstream."}}}}}"##;

/// Top-level keys permitted in the `passthrough:` section.
const ALLOWED_TOP_KEYS: &[&str] = &[
    "upstreams",
    "pools",
    "hooks",
    "upstream_credentials",
    "rate_card",
    "fees",
    "public_url",
];

/// Keys permitted on one route object under `passthrough.upstreams.<name>`:
/// plane-owned keys (`match`, `pool`, `strip_prefix`) plus core-owned member keys.
const ALLOWED_ROUTE_KEYS: &[&str] = &[
    "match",
    "pool",
    "strip_prefix",
    "provider",
    "protocol",
    "base_url",
    "api_key",
    "url",
    "command",
    "tls",
    "auth",
    "upstream_credentials",
    "allow_private",
    "insecure_transport",
    "hooks",
    "max_requests",
    "max_concurrent",
    "attempt_timeout_ms",
    "weight",
    "tier",
    "tags",
    "health",
    "timeout_secs",
    "per_request_fee",
    "rate_card",
    "fees",
];

/// Compiled passthrough route entry.
#[derive(Clone, Debug)]
pub(crate) struct RouteEntry {
    /// Logical route key from `passthrough.upstreams.<name>`.
    pub(crate) name: String,
    /// Walk target handed to core via `W_MEMBER` (either `pool` if set, or `name`).
    pub(crate) target: String,
    /// Compiled path matcher.
    pub(crate) pattern: Pattern,
    /// Optional literal prefix stripped from the path before forwarding.
    pub(crate) strip_prefix: Option<String>,
}

/// Parsed and validated `passthrough:` settings.
#[derive(Clone, Debug, Default)]
pub(crate) struct Settings {
    /// Specificity-ranked route table evaluated on each incoming request.
    pub(crate) routes: Vec<RouteEntry>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawPoolMember {
    Name(String),
    ByName { name: String },
    ByUpstream { upstream: String },
}

impl RawPoolMember {
    fn member_name(&self) -> &str {
        match self {
            Self::Name(s) | Self::ByName { name: s } | Self::ByUpstream { upstream: s } => {
                s.as_str()
            }
        }
    }
}

#[derive(Deserialize)]
struct RawPool {
    members: Vec<RawPoolMember>,
}

impl Settings {
    /// Parse and validate `passthrough:` settings JSON bytes.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, Fail> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        let doc: BTreeMap<String, busbar_plugin_sdk::json::Value> =
            busbar_plugin_sdk::json::parse(bytes).map_err(|_| {
                Fail::refused_because(
                    refused::R_CONFIG,
                    "passthrough settings must be a valid JSON object",
                )
            })?;

        for key in doc.keys() {
            if !ALLOWED_TOP_KEYS.contains(&key.as_str()) {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    format!("passthrough: unknown member `{key}`"),
                ));
            }
        }

        let mut known_pools = BTreeSet::new();
        let mut pool_members: Vec<(String, Vec<String>)> = Vec::new();
        if let Some(pools_val) = doc.get("pools") {
            let raw_pools: BTreeMap<String, busbar_plugin_sdk::json::Value> =
                busbar_plugin_sdk::json::from_value(pools_val).map_err(|_| {
                    Fail::refused_because(
                        refused::R_CONFIG,
                        "passthrough.pools must be a map of pool objects",
                    )
                })?;
            for (pool_name, pool_val) in &raw_pools {
                let pool: RawPool =
                    busbar_plugin_sdk::json::from_value(pool_val).map_err(|_| {
                        Fail::refused_because(
                            refused::R_CONFIG,
                            format!(
                                "passthrough.pools.{pool_name} must be an object with a `members` array"
                            ),
                        )
                    })?;
                if pool.members.is_empty()
                    || pool
                        .members
                        .iter()
                        .any(|m| m.member_name().trim().is_empty())
                {
                    return Err(Fail::refused_because(
                        refused::R_CONFIG,
                        format!(
                            "passthrough.pools.{pool_name}.members must contain at least one non-empty member name"
                        ),
                    ));
                }
                let names: Vec<String> = pool
                    .members
                    .iter()
                    .map(|m| m.member_name().to_owned())
                    .collect();
                pool_members.push((pool_name.clone(), names));
                known_pools.insert(pool_name.clone());
            }
        }

        let Some(routes_val) = doc.get("upstreams") else {
            if let Some((pool_name, members)) = pool_members.first() {
                if let Some(member) = members.first() {
                    return Err(Fail::refused_because(
                        refused::R_CONFIG,
                        format!(
                            "passthrough.pools.{pool_name}.members references unknown upstream `{member}`"
                        ),
                    ));
                }
            }
            return Ok(Self::default());
        };

        let raw_routes: BTreeMap<String, BTreeMap<String, busbar_plugin_sdk::json::Value>> =
            busbar_plugin_sdk::json::from_value(routes_val).map_err(|_| {
                Fail::refused_because(
                    refused::R_CONFIG,
                    "passthrough.upstreams must be a map of route objects",
                )
            })?;

        let known_upstreams: BTreeSet<String> = raw_routes.keys().cloned().collect();
        for (pool_name, members) in &pool_members {
            for member in members {
                if !known_upstreams.contains(member) {
                    return Err(Fail::refused_because(
                        refused::R_CONFIG,
                        format!(
                            "passthrough.pools.{pool_name}.members references unknown upstream `{member}`"
                        ),
                    ));
                }
            }
        }

        let mut routes: Vec<RouteEntry> = Vec::with_capacity(raw_routes.len());
        for (name, fields) in raw_routes {
            if known_pools.contains(&name) {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    format!(
                        "passthrough.upstreams.{name} collides with pool `{name}`; route and pool names must be distinct"
                    ),
                ));
            }
            for key in fields.keys() {
                if !ALLOWED_ROUTE_KEYS.contains(&key.as_str()) {
                    return Err(Fail::refused_because(
                        refused::R_CONFIG,
                        format!("passthrough.upstreams.{name}: unknown key `{key}`"),
                    ));
                }
            }

            let has_destination = ["provider", "url", "base_url", "pool"]
                .iter()
                .any(|k| fields.get(*k).is_some_and(|v| !v.is_null()));
            if !has_destination {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    format!(
                        "passthrough.upstreams.{name}: route must set `provider`, `url`, `base_url`, or `pool`"
                    ),
                ));
            }

            let pat_val = fields.get("match").ok_or_else(|| {
                Fail::refused_because(
                    refused::R_CONFIG,
                    format!("passthrough.upstreams.{name}: missing required `match` pattern"),
                )
            })?;
            let pat_str: String = busbar_plugin_sdk::json::from_value(pat_val).map_err(|_| {
                Fail::refused_because(
                    refused::R_CONFIG,
                    format!("passthrough.upstreams.{name}.match must be a string"),
                )
            })?;
            let pattern = Pattern::compile(&pat_str).map_err(|err| {
                Fail::refused_because(
                    refused::R_CONFIG,
                    format!("passthrough.upstreams.{name}.match: {err}"),
                )
            })?;
            if routes.iter().any(|r| r.pattern == pattern) {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    format!("passthrough.upstreams.{name}: duplicate `match` pattern `{pat_str}`"),
                ));
            }

            let target = match fields.get("pool") {
                Some(pool_val) => {
                    let pool: String =
                        busbar_plugin_sdk::json::from_value(pool_val).map_err(|_| {
                            Fail::refused_because(
                                refused::R_CONFIG,
                                format!("passthrough.upstreams.{name}.pool must be a string"),
                            )
                        })?;
                    if pool.is_empty() || !known_pools.contains(&pool) {
                        return Err(Fail::refused_because(
                            refused::R_CONFIG,
                            format!(
                                "passthrough.upstreams.{name}.pool references unknown pool `{pool}`"
                            ),
                        ));
                    }
                    pool
                }
                None => name.clone(),
            };

            let strip_prefix = match fields.get("strip_prefix") {
                Some(sp_val) => {
                    let sp: String = busbar_plugin_sdk::json::from_value(sp_val).map_err(|_| {
                        Fail::refused_because(
                            refused::R_CONFIG,
                            format!("passthrough.upstreams.{name}.strip_prefix must be a string"),
                        )
                    })?;
                    if !sp.starts_with('/') {
                        return Err(Fail::refused_because(
                            refused::R_CONFIG,
                            format!(
                                "passthrough.upstreams.{name}.strip_prefix must start with `/`"
                            ),
                        ));
                    }
                    if !pattern.can_match_prefix(&sp) {
                        return Err(Fail::refused_because(
                            refused::R_CONFIG,
                            format!(
                                "passthrough.upstreams.{name}.strip_prefix `{sp}` cannot match pattern `{pat_str}`"
                            ),
                        ));
                    }
                    Some(sp)
                }
                None => None,
            };

            routes.push(RouteEntry {
                name,
                target,
                pattern,
                strip_prefix,
            });
        }

        // Specificity-ranked order: exact > longest prefix > glob > regex > catch-all,
        // with deterministic tie-breaking by route name.
        routes.sort_by(|a, b| {
            a.pattern
                .specificity_key()
                .cmp(&b.pattern.specificity_key())
                .then_with(|| a.name.cmp(&b.name))
        });

        Ok(Self { routes })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_minimal_settings_open() {
        assert!(Settings::parse(b"").is_ok());
        assert!(Settings::parse(b"{}").is_ok());
        let parsed = Settings::parse(
            br#"{"upstreams":{"api":{"match":"/api/*","provider":"backend"}},"pools":{"main":{"members":["api"]}}}"#,
        )
        .expect("valid settings");
        assert_eq!(parsed.routes.len(), 1);
        assert_eq!(parsed.routes[0].name, "api");
        assert_eq!(parsed.routes[0].target, "api");
        assert!(parsed.routes[0].pattern.matches("/api/orders"));
    }

    #[test]
    fn route_can_target_engine_pool_and_strip_prefix() {
        let parsed = Settings::parse(
            br#"{"upstreams":{"edge":{"match":"/v1/*","pool":"backend-pool","strip_prefix":"/v1"}},"pools":{"backend-pool":{"members":[{"upstream":"edge","weight":9}]}}}"#,
        )
        .expect("valid");
        assert_eq!(parsed.routes[0].target, "backend-pool");
        assert_eq!(parsed.routes[0].strip_prefix.as_deref(), Some("/v1"));
    }

    #[test]
    fn unknown_keys_missing_match_bad_pool_and_bad_strip_prefix_are_refused() {
        // Control: every refusal below is the fault it names, not an unknown `upstreams` key.
        assert!(Settings::parse(br#"{"upstreams":{}}"#).is_ok());
        assert!(Settings::parse(br#"{"upstream":{}}"#).is_err());
        assert!(
            Settings::parse(br#"{"upstreams":{"bad":{"match":"~(","provider":"b"}}}"#).is_err()
        );
        assert!(Settings::parse(b"[]").is_err());
        // Missing `match` and typo key `mach` (P1-24).
        assert!(Settings::parse(br#"{"upstreams":{"admin":{"provider":"b"}}}"#).is_err());
        assert!(
            Settings::parse(br#"{"upstreams":{"admin":{"mach":"/admin/*","provider":"b"}}}"#)
                .is_err()
        );
        // Bare list pool without `members` (P1-27).
        assert!(Settings::parse(br#"{"pools":{"backends":["api"]}}"#).is_err());
        assert!(Settings::parse(br#"{"pools":{"backends":{}}}"#).is_err());
        // Unknown pool reference (P2-45).
        assert!(
            Settings::parse(br#"{"upstreams":{"edge":{"match":"/v1/*","pool":"missing"}}}"#)
                .is_err()
        );
        // Unknown pool member name.
        assert!(Settings::parse(
            br#"{"upstreams":{"api":{"match":"/api/*","provider":"b"}},"pools":{"main":{"members":["ap1"]}}}"#
        )
        .is_err());
        // Route and pool name collision.
        assert!(Settings::parse(
            br#"{"upstreams":{"api":{"match":"/api/*","provider":"b"}},"pools":{"api":{"members":["api"]}}}"#
        )
        .is_err());
        // Duplicate match pattern.
        assert!(Settings::parse(
            br#"{"upstreams":{"a":{"match":"/api/*","provider":"b"},"c":{"match":"/api/**","provider":"b"}}}"#
        )
        .is_err());
        // Route without provider/url/base_url/pool.
        assert!(Settings::parse(br#"{"upstreams":{"edge":{"match":"/v1/*"}}}"#).is_err());
        // `match` without leading `/`.
        assert!(
            Settings::parse(br#"{"upstreams":{"edge":{"match":"v1/*","provider":"b"}}}"#).is_err()
        );
        // `strip_prefix` without leading `/` (P2-44).
        assert!(Settings::parse(
            br#"{"upstreams":{"edge":{"match":"/v1/*","provider":"b","strip_prefix":"v1"}}}"#
        )
        .is_err());
        // `strip_prefix` that cannot apply to `match`.
        assert!(Settings::parse(
            br#"{"upstreams":{"edge":{"match":"/api/*","provider":"b","strip_prefix":"/other"}}}"#
        )
        .is_err());
    }
}
