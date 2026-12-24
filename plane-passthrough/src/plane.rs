// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `Plugin` and `Plane` implementations for [`Passthrough`].
//!
//! Forwards HTTP/1.1, HTTP/2, unary gRPC, and streaming responses (SSE, chunked bodies, and
//! response trailers) byte-for-byte while stripping RFC 9110 hop-by-hop request headers,
//! refusing path traversal dot segments, classifying 429/503/529 failover and 5xx server
//! statuses for the engine, and answering active health probes (`M_PROBE`).

use core::fmt;

use busbar_plugin_sdk::codes::route::METHOD_ANY;
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::typed::plane::{
    Answer, Answers, Body, Items, Out, Piece, Plane, Req, Res, Sink, Target,
};
use busbar_plugin_sdk::typed::{refused, Ctx, Describe, Endpoints, Fail, Plugin};

use crate::route_record::Admission;
use crate::settings::{self, RouteEntry, Settings};

/// Top-level config root term owned by this plane (`D_ROOT_TERM`).
pub(crate) const ROOT_TERM: &str = "passthrough";

/// Provider protocol word served by this plane (`D_PROVIDER_PROTOCOL`).
const PROVIDER_PROTOCOL: &str = "passthrough";

/// Member path in `passthrough:` (`D_UPSTREAM_PATH`). Never `/routes/*`: `routes` is core's own section word
/// (`routes.<id>.auth_instances`), which core lifts off the block before the plane opens.
const MEMBER_PATH: &str = "/upstreams/*";

/// Pool path in `passthrough:` (`D_GROUP_PATH`), handled by `busbar-engine`.
const GROUP_PATH: &str = "/pools/*";

/// Catch-all route pattern declared in `describe` (0 literal segments: never shadows other planes).
pub(crate) const CATCH_ALL_ROUTE_PATTERN: &str = "/{*path}";

/// Single catch-all route id declared in `describe`.
const ROUTE_CATCH_ALL: u32 = 1;

/// `CALLER_HOLDER` caller class: core verifies the caller's credential.
const CALLER_HOLDER: u32 = 1;

/// Methods implemented by this plane.
const METHODS: u64 =
    plane::M_REQUEST | plane::M_UPSTREAM | plane::M_PIECE | plane::M_END | plane::M_PROBE;

/// Closed empty provider schema: core owns all provider connection keys (`url`, `tls`, `auth`).
const PROVIDER_SCHEMA: &str = r#"{"type":"object","additionalProperties":false,"properties":{}}"#;

/// Maximum request path length accepted by the passthrough plane.
pub(crate) const MAX_PATH_LEN: usize = 8192;

/// Maximum response body bytes buffered for a retryable upstream reply (429/5xx) in case the
/// pool exhausts and the last upstream error must be relayed to the client.
const MAX_RETRYABLE_BODY_BYTES: usize = 64 * 1024;

/// Static RFC 9110 section 7.6.1 hop-by-hop request headers stripped before forwarding upstream.
/// `TE` is handled separately so `TE: trailers` (required by gRPC over HTTP/2) is preserved
/// while any other `TE` value is dropped.
const STATIC_HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-authenticate",
    "proxy-authorization",
];

/// Metric label words published by core for this plane.
const METRIC_WORDS: &[(&str, &str)] = &[
    ("member_set_label", "pool"),
    ("member_label", "route"),
    ("noun.member", "route"),
    ("noun.members", "routes"),
];

/// Route admission: walk-scoped under `passthrough`, opening a billable unit.
const ADMISSION: Admission = Admission::walk(ROOT_TERM);

/// Opened passthrough plane instance.
#[derive(Debug, Default)]
pub struct Passthrough {
    pub(crate) routes: Vec<RouteEntry>,
}

impl Passthrough {
    /// Construct an instance from parsed settings.
    pub(crate) fn from_settings(parsed: Settings) -> Self {
        Self {
            routes: parsed.routes,
        }
    }

    /// Match `path` against configured routes in specificity order.
    pub(crate) fn match_route(&self, path: &str) -> Option<&RouteEntry> {
        self.routes.iter().find(|r| r.pattern.matches(path))
    }
}

/// Buffered retryable upstream response (429/5xx) held in case all pool members exhaust.
#[derive(Clone, Default)]
pub(crate) struct RetryableReply {
    pub(crate) status: u32,
    pub(crate) headers: Vec<(String, Vec<u8>)>,
    pub(crate) body: Vec<u8>,
    pub(crate) truncated: bool,
}

/// In-flight retryable upstream response buffered before emitting `ATT_RETRY` at `P_END`,
/// `P_ERROR`, or when the 64 KiB body cap is reached.
#[derive(Clone)]
pub(crate) struct PendingRetry {
    pub(crate) reply: RetryableReply,
    pub(crate) class: u32,
    pub(crate) retry_after_s: u64,
    pub(crate) reason: &'static str,
}

/// Per-request relay state tracking whether the client response has started and whether the
/// current upstream attempt is buffering or retrying on a 429/5xx status.
#[derive(Clone, Default)]
pub(crate) struct RelayState {
    pub(crate) responded: bool,
    /// Trailers closed the client response in their own answer.
    pub(crate) trailers_ended: bool,
    pub(crate) retrying: bool,
    pub(crate) pending_retry: Option<PendingRetry>,
    pub(crate) last_retryable: Option<RetryableReply>,
}

/// Per-request session state carried from `request` (or `probe`) through `upstream`/`piece` to `end`.
pub struct Session {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) query: String,
    pub(crate) headers: Vec<(String, Vec<u8>)>,
    /// Length of the client request body. The bytes stay with core, which relays them unchanged.
    pub(crate) body_len: usize,
    pub(crate) relay: RelayState,
    pub(crate) is_probe: bool,
    pub(crate) probe_status: u32,
}

impl Session {
    /// Construct a probe session for active health checking (`M_PROBE`).
    pub(crate) fn probe() -> Self {
        Self {
            method: String::new(),
            path: String::new(),
            query: String::new(),
            headers: Vec::new(),
            body_len: 0,
            relay: RelayState::default(),
            is_probe: true,
            probe_status: 0,
        }
    }
}

/// Redacted `Debug`: never prints header values, query values, or body bytes so credentials
/// such as `Authorization` cannot leak into logs or panic diagnostics.
impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("query_bytes", &self.query.len())
            .field("header_count", &self.headers.len())
            .field("body_bytes", &self.body_len)
            .field("responded", &self.relay.responded)
            .field("retrying", &self.relay.retrying)
            .field("is_probe", &self.is_probe)
            .finish()
    }
}

impl Plugin for Passthrough {
    const SCHEMA: &'static str = settings::SCHEMA;

    fn open(_cx: Ctx<'static>, raw: &[u8]) -> Result<Self, Fail> {
        let parsed = Settings::parse(raw)?;
        Ok(Self::from_settings(parsed))
    }

    fn check(_cx: Ctx<'static>, raw: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Settings::parse(raw).map(drop)
    }

    fn describe(d: &mut Describe<'_>) {
        d.root_term(ROOT_TERM);
        d.route(
            ROUTE_CATCH_ALL,
            METHOD_ANY,
            0,
            CATCH_ALL_ROUTE_PATTERN,
            CALLER_HOLDER,
        );
        ADMISSION.state(d, ROUTE_CATCH_ALL);
        d.provider_protocol(PROVIDER_PROTOCOL);
        d.provider_schema(PROVIDER_SCHEMA);
        d.requires_section("providers");
        d.upstream_path(MEMBER_PATH);
        d.group_path(GROUP_PATH);
        for &(slot, word) in METRIC_WORDS {
            d.metric_label(slot, word);
        }
        // Intentionally omit `D_HEAD_READ` so core lends every non-withheld client header
        // unchanged (core still strips client credential carriers).
    }
}

impl Plane for Passthrough {
    type Session = Session;
    const METHODS: u64 = METHODS;

    fn request(&self, _cx: Ctx, req: &Req, body: Body, out: &mut Out) -> Res<Session> {
        validate_request_path(req.path())?;

        let Some(route) = self.match_route(req.path()) else {
            return Err(no_route_matched_error());
        };

        let path = apply_strip_prefix(req.path(), route.strip_prefix.as_deref());
        validate_request_path(&path)?;

        out.forward(0)?;
        out.fact_text(plane::W_MEMBER, &route.target)?;

        let headers = strip_hop_by_hop_headers(req.headers());

        Ok(Session {
            method: req.method().to_owned(),
            path,
            query: req.query().to_owned(),
            headers,
            body_len: body.get().len(),
            relay: RelayState::default(),
            is_probe: false,
            probe_status: 0,
        })
    }

    fn upstream(&self, _cx: Ctx, s: &mut Session, target: &Target, out: &mut Out) -> Res {
        s.relay = RelayState::default();
        encode_upstream(s, target.base_path(), out)
    }

    fn piece(&self, _cx: Ctx, s: &mut Session, piece: Piece, out: &mut Out) -> Res {
        if s.is_probe {
            if piece.from == plane::FROM_UPSTREAM
                && piece.exchange == 0
                && piece.flags & plane::P_HEAD != 0
            {
                s.probe_status = extract_head_status(piece.bytes).unwrap_or(0);
            }
            return Ok(());
        }

        match piece.from {
            plane::FROM_UPSTREAM if piece.exchange == 0 => relay_upstream(&mut s.relay, piece, out),
            plane::FROM_CORE => relay_core(&mut s.relay, piece, out),
            _ => Ok(()),
        }
    }

    fn end(&self, _cx: Ctx, s: Session, out: &mut Out) -> Res {
        if s.is_probe {
            finish_probe(s.probe_status, out)?;
        }
        Ok(())
    }

    fn probe(&self, _cx: Ctx, target: &Target, out: &mut Out) -> Res<Session> {
        encode_probe(target.base_path(), out)?;
        Ok(Session::probe())
    }
}

/// Static refusal returned when no configured route matches the incoming path.
/// Contains no request headers, query parameters, or credentials.
pub(crate) fn no_route_matched_error() -> Fail {
    Fail::refused_because(
        refused::R_NOT_FOUND,
        "no passthrough route matched request path",
    )
}

/// Validate a request path before route matching and after `strip_prefix`:
/// - refuses paths exceeding [`MAX_PATH_LEN`],
/// - refuses any `.` or `..` segment in literal or percent-encoded form (`.`, `%2e`, `..`,
///   `.%2e`, `%2e.`, `%2e%2e`, case-insensitive), treating `/`, `\`, `%5c`, and `%2f` as segment
///   separators.
pub(crate) fn validate_request_path(path: &str) -> Result<(), Fail> {
    if path.len() > MAX_PATH_LEN {
        return Err(Fail::refused_because(
            refused::R_INVALID,
            "request path exceeds maximum length",
        ));
    }
    if has_dot_segment(path) {
        return Err(Fail::refused_because(
            refused::R_INVALID,
            "request path must not contain dot segments",
        ));
    }
    Ok(())
}

/// Return `true` if `path` contains a `.` or `..` segment in literal or percent-encoded form,
/// treating `/`, `\`, `%5c`, and `%2f` (case-insensitive) as segment boundaries.
pub(crate) fn has_dot_segment(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let sep_len = if bytes[i] == b'/' || bytes[i] == b'\\' {
            1
        } else if i + 2 < bytes.len()
            && (bytes[i..i + 3].eq_ignore_ascii_case(b"%5c")
                || bytes[i..i + 3].eq_ignore_ascii_case(b"%2f"))
        {
            3
        } else {
            0
        };
        if sep_len > 0 {
            if is_dot_segment(&bytes[start..i]) {
                return true;
            }
            i += sep_len;
            start = i;
        } else {
            i += 1;
        }
    }
    is_dot_segment(&bytes[start..])
}

fn is_dot_segment(seg: &[u8]) -> bool {
    seg == b"."
        || seg.eq_ignore_ascii_case(b"%2e")
        || seg == b".."
        || seg.eq_ignore_ascii_case(b".%2e")
        || seg.eq_ignore_ascii_case(b"%2e.")
        || seg.eq_ignore_ascii_case(b"%2e%2e")
}

/// Strip RFC 9110 section 7.6.1 hop-by-hop request headers (`Connection`, `Keep-Alive`,
/// `Proxy-Connection`, `Trailer`, `Transfer-Encoding`, `Upgrade`, `Proxy-Authenticate`,
/// `Proxy-Authorization`, and non-`trailers` `TE`) plus any header names listed in `Connection`
/// header values. `TE: trailers` is preserved because gRPC over HTTP/2 requires it.
pub(crate) fn strip_hop_by_hop_headers<'a>(
    headers: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Vec<(String, Vec<u8>)> {
    let raw: Vec<(&'a str, &'a [u8])> = headers.into_iter().collect();
    let mut conn_tokens: Vec<&'a [u8]> = Vec::new();
    for &(name, value) in &raw {
        if name.eq_ignore_ascii_case("connection") {
            for token in value.split(|&b| b == b',') {
                let trimmed = token.trim_ascii();
                if !trimmed.is_empty() {
                    conn_tokens.push(trimmed);
                }
            }
        }
    }

    raw.into_iter()
        .filter(|&(name, value)| {
            if name.eq_ignore_ascii_case("te") {
                return value.trim_ascii().eq_ignore_ascii_case(b"trailers");
            }
            let is_static = STATIC_HOP_BY_HOP
                .iter()
                .any(|h| h.eq_ignore_ascii_case(name));
            if is_static {
                return false;
            }
            !conn_tokens
                .iter()
                .any(|tok| tok.eq_ignore_ascii_case(name.as_bytes()))
        })
        .map(|(name, value)| (name.to_owned(), value.to_vec()))
        .collect()
}

/// Encode an active health probe (`HEAD` against `base_path` + `/`) into any `Sink`.
pub(crate) fn encode_probe(base_path: &str, out: &mut impl Sink) -> Res {
    out.method("HEAD")?;
    let target = build_upstream_target(base_path, "/", "");
    out.path(&target)?;
    out.up_end()?;
    Ok(())
}

/// Emit `F_PROBE_OK` (`1` for any HTTP status below 500, matching core's default, `0` otherwise)
/// at the end of a probe session.
pub(crate) fn finish_probe(status: u32, out: &mut impl Sink) -> Res {
    out.fact(plane::F_PROBE_OK, u64::from((100..500).contains(&status)))?;
    Ok(())
}

/// Encode the upstream request head, headers, body, and end into any `Sink`.
///
/// The body is stated as unchanged instead of copied, so its size is not bounded by the 16 MiB
/// cap on one plugin answer, and every failover attempt relays the same client bytes.
pub(crate) fn encode_upstream(s: &Session, base_path: &str, out: &mut impl Sink) -> Res {
    out.method(&s.method)?;
    let upstream_target = build_upstream_target(base_path, &s.path, &s.query);
    out.path(&upstream_target)?;
    for (name, value) in &s.headers {
        out.pair(name, value)?;
    }
    if s.body_len != 0 {
        out.up_body_unchanged()?;
    }
    out.up_end()?;
    Ok(())
}

/// Classify upstream 429/5xx status codes for engine attempt reporting (`ATT_RETRY`).
/// The engine fails over to another pool member on 429, 503, and 529 (`FC_RATE_LIMIT` /
/// `FC_OVERLOADED`); other 5xx statuses report `FC_SERVER` and stop the walk.
fn retryable_failure_class(status: u32) -> Option<(u32, &'static str)> {
    match status {
        429 => Some((plane::FC_RATE_LIMIT, "upstream rate limited (429)")),
        503 => Some((plane::FC_OVERLOADED, "upstream service unavailable (503)")),
        529 => Some((plane::FC_OVERLOADED, "upstream overloaded (529)")),
        500..=599 => Some((plane::FC_SERVER, "upstream server error (5xx)")),
        _ => None,
    }
}

fn parse_retry_after_secs(value: &[u8]) -> u64 {
    core::str::from_utf8(value)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn extract_head_status(bytes: &[u8]) -> Option<u32> {
    for record in Answers::new(bytes) {
        if let Ok(Answer::HeadStatus(code)) = record {
            return Some(code);
        }
    }
    None
}

fn is_framing_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("transfer-encoding")
}

/// Finalize a buffered retryable attempt by emitting `ATT_RETRY` and saving the buffered reply
/// for exhaustion replay.
fn emit_pending_retry(state: &mut RelayState, out: &mut impl Sink) -> Res {
    if let Some(pending) = state.pending_retry.take() {
        out.attempt(
            plane::ATT_RETRY,
            pending.class,
            pending.retry_after_s,
            pending.reason,
        )?;
        state.retrying = true;
        state.last_retryable = Some(pending.reply);
    }
    Ok(())
}

/// Relay upstream pieces (head, body chunks, trailers, error, end) byte-for-byte.
///
/// On 429/5xx statuses, buffers the head and body up to [`MAX_RETRYABLE_BODY_BYTES`] before
/// emitting `out.attempt(ATT_RETRY, ...)` at `P_END`, `P_ERROR`, or when the buffer cap is
/// reached. Once `ATT_RETRY` is emitted, `busbar-engine` stops sending pieces for this attempt;
/// buffering first ensures the upstream error body is preserved if the pool exhausts. Framing
/// headers (`content-length` and `transfer-encoding`) are stripped so the transport frames the
/// replayed bytes cleanly, and bodies exceeding the 64 KiB cap signal truncation via
/// `x-busbar-body-truncated: true`.
///
/// If `P_ERROR` arrives after the response has already started (`state.responded == true`),
/// `out.end()` is withheld so core cuts the truncated stream rather than reporting it complete.
pub(crate) fn relay_upstream(state: &mut RelayState, piece: Piece, out: &mut impl Sink) -> Res {
    if piece.flags & plane::P_HEAD != 0 {
        let code = extract_head_status(piece.bytes).unwrap_or(200);
        if let Some((class, reason)) = retryable_failure_class(code) {
            let mut headers = Vec::new();
            let mut retry_after_s = 0u64;
            for record in Answers::new(piece.bytes) {
                if let Ok(Answer::Pair(name, value)) = record {
                    if name.eq_ignore_ascii_case("retry-after") {
                        retry_after_s = parse_retry_after_secs(value);
                    }
                    if !is_framing_header(name) {
                        headers.push((name.to_owned(), value.to_vec()));
                    }
                }
            }
            state.pending_retry = Some(PendingRetry {
                reply: RetryableReply {
                    status: code,
                    headers,
                    body: Vec::new(),
                    truncated: false,
                },
                class,
                retry_after_s,
                reason,
            });
            if piece.flags & (plane::P_END | plane::P_ERROR) != 0 {
                emit_pending_retry(state, out)?;
            }
            return Ok(());
        }

        state.pending_retry = None;
        state.retrying = false;
        state.last_retryable = None;
        state.responded = true;
        out.respond(code, 0)?;
        for record in Answers::new(piece.bytes) {
            if let Ok(Answer::Pair(name, value)) = record {
                out.pair(name, value)?;
            }
        }
    }

    if state.pending_retry.is_some() {
        if piece.flags & plane::P_BODY != 0 && !piece.bytes.is_empty() {
            let mut exceeded = false;
            if let Some(pending) = state.pending_retry.as_mut() {
                let remaining = MAX_RETRYABLE_BODY_BYTES.saturating_sub(pending.reply.body.len());
                if piece.bytes.len() > remaining {
                    pending
                        .reply
                        .body
                        .extend_from_slice(&piece.bytes[..remaining]);
                    pending.reply.truncated = true;
                    exceeded = true;
                } else {
                    pending.reply.body.extend_from_slice(piece.bytes);
                }
            }
            if exceeded {
                emit_pending_retry(state, out)?;
                return Ok(());
            }
        }
        if piece.flags & (plane::P_END | plane::P_ERROR) != 0 {
            emit_pending_retry(state, out)?;
        }
        return Ok(());
    }

    if state.retrying {
        return Ok(());
    }

    if piece.flags & plane::P_BODY != 0 && !piece.bytes.is_empty() {
        out.body(piece.bytes)?;
    }

    if piece.flags & plane::P_TRAILERS != 0 {
        out.trailers()?;
        for record in Answers::new(piece.bytes) {
            if let Ok(Answer::Pair(name, value)) = record {
                out.pair(name, value)?;
            }
        }
        // The SDK validates each piece's answer separately and requires TRAILERS
        // to end that answer. Core delivers the upstream END as a later piece.
        out.end()?;
        state.trailers_ended = true;
    }

    if piece.flags & plane::P_ERROR != 0 {
        if !state.responded {
            state.responded = true;
            let refusal = parse_refusal(piece.bytes);
            if refusal.has_refusal {
                emit_refusal(&refusal, out)?;
            } else {
                out.respond(502, 0)?;
                out.end()?;
            }
        }
        return Ok(());
    }

    if piece.flags & plane::P_END != 0 && !state.trailers_ended {
        out.end()?;
    }
    Ok(())
}

/// Relay core lifecycle signals (`P_CLIENT_GONE` disconnect abort, `P_EXHAUSTED` refusal).
///
/// When `P_EXHAUSTED` arrives after the response has already started (`state.responded == true`),
/// `out.end()` is withheld so core cuts the truncated stream rather than reporting it complete.
pub(crate) fn relay_core(state: &mut RelayState, piece: Piece, out: &mut impl Sink) -> Res {
    if piece.flags & plane::P_CLIENT_GONE != 0 {
        out.up_cut()?;
        return Ok(());
    }
    if piece.flags & plane::P_EXHAUSTED != 0 {
        if state.responded {
            return Ok(());
        }
        state.responded = true;
        let buffered = state
            .last_retryable
            .take()
            .or_else(|| state.pending_retry.take().map(|p| p.reply));
        if let Some(reply) = buffered {
            out.respond(reply.status, 0)?;
            for (name, value) in &reply.headers {
                if !is_framing_header(name) {
                    out.pair(name, value)?;
                }
            }
            if reply.truncated {
                out.pair("x-busbar-body-truncated", b"true")?;
            }
            if !reply.body.is_empty() {
                out.body(&reply.body)?;
            }
            out.end()?;
            return Ok(());
        }

        let refusal = parse_refusal(piece.bytes);
        emit_refusal(&refusal, out)?;
    }
    Ok(())
}

struct ParsedRefusal<'a> {
    has_refusal: bool,
    status: u32,
    code: Option<u32>,
    text: &'a [u8],
    retry_after: Option<&'a [u8]>,
    connect_url: Option<&'a [u8]>,
}

#[derive(serde::Serialize)]
struct ConnectRequiredBody<'a> {
    error: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    connect_url: Option<&'a str>,
}

/// Render a core refusal (including `R_CONNECT_REQUIRED` with optional `RF_CONNECT_URL`).
fn emit_refusal(refusal: &ParsedRefusal<'_>, out: &mut impl Sink) -> Res {
    if refusal.code == Some(refused::R_CONNECT_REQUIRED) {
        let msg = core::str::from_utf8(refusal.text)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or("upstream connection required");
        let url = refusal
            .connect_url
            .and_then(|u| core::str::from_utf8(u).ok())
            .filter(|u| !u.is_empty());
        let body = busbar_plugin_sdk::json::to_vec(&ConnectRequiredBody {
            error: msg,
            connect_url: url,
        })
        .unwrap_or_else(|_| b"{\"error\":\"upstream connection required\"}".to_vec());
        out.respond(refusal.status, 0)?;
        out.pair("content-type", b"application/json")?;
        out.body(&body)?;
        out.end()?;
        return Ok(());
    }

    out.respond(refusal.status, 0)?;
    if let Some(ra) = refusal.retry_after {
        out.pair("retry-after", ra)?;
    } else if refusal.status == 503 && refusal.code == Some(refused::R_NO_ROUTE) {
        out.pair("retry-after", b"1")?;
    }
    if !refusal.text.is_empty() {
        out.pair("content-type", b"text/plain; charset=utf-8")?;
        out.body(refusal.text)?;
    }
    out.end()?;
    Ok(())
}

/// Extract status, refusal code, message text, optional `Retry-After`, and optional
/// `RF_CONNECT_URL` from `P_ERROR` / `P_EXHAUSTED` bytes.
fn parse_refusal(bytes: &[u8]) -> ParsedRefusal<'_> {
    let mut parsed = ParsedRefusal {
        has_refusal: false,
        status: 502,
        code: None,
        text: &[],
        retry_after: None,
        connect_url: None,
    };

    for record in Answers::new(bytes) {
        match record {
            Ok(Answer::Refusal {
                status: s,
                code: c,
                text: t,
            }) => {
                parsed.has_refusal = true;
                parsed.status = s;
                parsed.code = Some(c);
                parsed.text = t;
            }
            Ok(Answer::Pair(name, value)) if name.eq_ignore_ascii_case("retry-after") => {
                parsed.retry_after = Some(value);
            }
            Ok(Answer::ConnectUrl(url)) => {
                parsed.connect_url = Some(url);
            }
            _ => {}
        }
    }

    parsed
}

/// Strip an optional literal prefix on a segment boundary, preserving at least `"/"`.
pub(crate) fn apply_strip_prefix(path: &str, prefix: Option<&str>) -> String {
    let Some(prefix) = prefix else {
        return path.to_owned();
    };
    let trimmed = prefix.trim_end_matches('/');
    if trimmed.is_empty() {
        return path.to_owned();
    }
    match path.strip_prefix(trimmed) {
        Some("") => "/".to_owned(),
        Some(rest) if rest.starts_with('/') => rest.to_owned(),
        _ => path.to_owned(),
    }
}

/// Build the upstream request target from `base_path`, `path`, and raw `query` without re-encoding.
pub(crate) fn build_upstream_target(base_path: &str, path: &str, query: &str) -> String {
    let base = base_path.trim_end_matches('/');
    let mut out = String::with_capacity(base.len() + path.len() + query.len() + 2);
    if !base.is_empty() {
        out.push_str(base);
    }
    if path.is_empty() {
        if out.is_empty() {
            out.push('/');
        }
    } else {
        if !path.starts_with('/') {
            out.push('/');
        }
        out.push_str(path);
    }
    if !query.is_empty() {
        out.push('?');
        out.push_str(query);
    }
    out
}
