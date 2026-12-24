// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Transport-agnostic routing and byte-for-byte streaming passthrough plane
//! (`module: passthrough`, kind `plane`) on the MIN-3 plugin interface.
//!
//! This plane owns the `passthrough:` configuration block (`upstreams:` and `pools:`, with pools
//! handled by the engine via `D_GROUP_PATH`). Incoming HTTP/1.1, HTTP/2, unary gRPC, and
//! streaming response bytes (method, path, query, end-to-end headers, body, and response
//! trailers) are forwarded byte-for-byte, while core rewrites target authority and scheme from
//! the resolved provider or upstream entry.
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

mod matcher;
mod plane;
mod route_record;
mod settings;

#[cfg(test)]
mod tests;

/// The plane's one public item: the instance type `typed_plugin!` opens.
pub use plane::Passthrough;

busbar_plugin_sdk::typed_plugin!(Plane, Passthrough, former_names: "passthrough");
