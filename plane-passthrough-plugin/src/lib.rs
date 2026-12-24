// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The passthrough plane packaged as a droppable `kind: plane` cdylib (`module: passthrough`).
//!
//! The logic crate holds [`busbar_plane_passthrough::PLUGIN`]. When built with
//! `--features dropped-in`, this crate exports the single `busbar_plugin` symbol via
//! [`busbar_plugin_sdk::export!`].
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

pub use busbar_plane_passthrough::{Passthrough, PLUGIN};

#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_plane_passthrough::PLUGIN);
