// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Production-readiness unit and ABI-level relay tests for `busbar-plane-passthrough`.
//!
//! Covers:
//! 1. Specificity-ranked route matching (exact > longest prefix > glob > regex > catch-all)
//!    and non-shadowing of first-party planes.
//! 2. Byte-for-byte passthrough fidelity (method, path, query, end-to-end headers, status,
//!    streaming SSE chunks across pauses, response trailers, and 20 MiB large payloads).
//! 3. Security and privacy (dot-segment path traversal refusal across all encodings and after
//!    `strip_prefix`, hop-by-hop header stripping, `Authorization` redaction in logs/errors,
//!    malformed config/pattern refusals at open).
//! 4. Failover, active health probes, and streaming edge cases (`ATT_RETRY` on 429/5xx,
//!    `M_PROBE` / `F_PROBE_OK`, `P_CLIENT_GONE`, truncated-stream cut without `END`,
//!    exhaustion message + `Retry-After` relay, empty bodies).

use std::collections::BTreeMap;

use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::json;
use busbar_plugin_sdk::plane::{self, tag, AttemptRec, RefusalRec, Respond};
use busbar_plugin_sdk::records::{tag as rtag, FactRec, Records, Reply, U32Rec, Writer};
use busbar_plugin_sdk::typed::plane::{Piece, Staged};

use crate::plane::{
    apply_strip_prefix, build_upstream_target, encode_probe, encode_upstream, finish_probe,
    no_route_matched_error, relay_core, relay_upstream, strip_hop_by_hop_headers,
    validate_request_path, Passthrough, RelayState, Session, CATCH_ALL_ROUTE_PATTERN, MAX_PATH_LEN,
};
use crate::settings::Settings;

fn open_instance(json: &[u8]) -> Passthrough {
    let parsed = Settings::parse(json).expect("valid settings");
    Passthrough::from_settings(parsed)
}

fn build_head(status: u32, pairs: &[(&str, &[u8])]) -> Reply {
    let mut head = Reply::new();
    head.put_pod(
        rtag::H_STATUS,
        &U32Rec {
            value: status,
            _r: 0,
        },
    )
    .expect("fits");
    for &(name, value) in pairs {
        head.put_pair(rtag::PAIR, name, value).expect("fits");
    }
    head
}

fn build_trailers(pairs: &[(&str, &[u8])]) -> Reply {
    let mut trailers = Reply::new();
    for &(name, value) in pairs {
        trailers.put_pair(rtag::PAIR, name, value).expect("fits");
    }
    trailers
}

// ---------------------------------------------------------------------------
// 1. Route matching: specificity precedence and non-shadowing (P1-19, P2-47)
// ---------------------------------------------------------------------------

#[test]
fn route_precedence_specificity_order_with_readme_names() {
    // Uses the README's exact route names (`api`, `catch-all`, `grpc-service`) where
    // `"catch-all"` sorts alphabetically BEFORE `"grpc-service"`. Specificity ranking must
    // still evaluate exact > longest prefix > glob > regex > catch-all.
    let p = open_instance(
        br#"{
            "upstreams": {
                "catch-all": { "match": "/*", "provider": "backend-b" },
                "api": { "match": "/api/*", "provider": "backend-a" },
                "api-v1": { "match": "/api/v1/*", "provider": "backend-a" },
                "ping": { "match": "/api/v1/ping", "provider": "backend-a" },
                "files": { "match": "/files/**/*.bin", "provider": "backend-a" },
                "grpc-service": { "match": "~^/pkg\\.[A-Za-z]+/[A-Za-z]+$", "pool": "backends" }
            },
            "pools": {
                "backends": { "members": ["api", "catch-all"] }
            }
        }"#,
    );

    assert_eq!(
        p.match_route("/api/v1/ping").map(|r| r.name.as_str()),
        Some("ping")
    );
    assert_eq!(
        p.match_route("/api/v1/orders").map(|r| r.name.as_str()),
        Some("api-v1")
    );
    assert_eq!(
        p.match_route("/api/v2/orders").map(|r| r.name.as_str()),
        Some("api")
    );
    assert_eq!(
        p.match_route("/files/a/b/c.bin").map(|r| r.name.as_str()),
        Some("files")
    );
    assert_eq!(
        p.match_route("/pkg.Echo/Say").map(|r| r.name.as_str()),
        Some("grpc-service")
    );
    assert_eq!(
        p.match_route("/anything/else").map(|r| r.name.as_str()),
        Some("catch-all")
    );
}

#[test]
fn catch_all_route_pattern_is_a_pure_wildcard_with_no_literal_segments() {
    // Passthrough declares a single pure-wildcard catch-all route (`/{*path}`) so core's router
    // always ranks more specific literal-segment routes from other planes ahead of it.
    assert_eq!(CATCH_ALL_ROUTE_PATTERN, "/{*path}");
    let has_literal_segment = CATCH_ALL_ROUTE_PATTERN
        .split('/')
        .any(|s| !s.is_empty() && !s.starts_with('{'));
    assert!(!has_literal_segment);
}

// ---------------------------------------------------------------------------
// 2. Byte-for-byte passthrough fidelity
// ---------------------------------------------------------------------------

#[test]
fn encode_upstream_preserves_method_path_query_headers_and_body_byte_for_byte() {
    let raw_query = "filter=a%2Fb&raw=1+2&empty=&dup=x&dup=y";
    let raw_headers = vec![
        (
            "content-type".to_owned(),
            b"application/grpc+proto".to_vec(),
        ),
        ("grpc-timeout".to_owned(), b"15S".to_vec()),
        ("x-custom-bin".to_owned(), vec![0xde, 0xad, 0xbe, 0xef]),
        ("x-dup".to_owned(), b"one".to_vec()),
        ("x-dup".to_owned(), b"two".to_vec()),
    ];
    let session = Session {
        method: "POST".to_owned(),
        path: "/pkg.EchoService/Unary".to_owned(),
        query: raw_query.to_owned(),
        headers: raw_headers.clone(),
        body_len: 8,
        relay: RelayState::default(),
        is_probe: false,
        probe_status: 0,
    };

    let mut staged = Staged::new();
    encode_upstream(&session, "/upstream/", &mut staged).expect("encodes");

    let mut method = None;
    let mut path = None;
    let mut pairs = Vec::new();
    let mut body_unchanged = false;
    let mut saw_end = false;

    for rec in Records::new(staged.as_bytes()) {
        let rec = rec.expect("valid record");
        match rec.tag {
            rtag::H_METHOD => method = Some(rec.text().expect("utf8").to_owned()),
            rtag::H_PATH => path = Some(rec.text().expect("utf8").to_owned()),
            rtag::PAIR => {
                let (k, v) = rec.pair().expect("pair");
                pairs.push((k.to_owned(), v.to_vec()));
            }
            tag::UP_BODY_UNCHANGED => body_unchanged = true,
            tag::UP_END => saw_end = true,
            other => panic!("unexpected record tag {other:#x}"),
        }
    }

    assert_eq!(method.as_deref(), Some("POST"));
    assert_eq!(
        path.as_deref(),
        Some("/upstream/pkg.EchoService/Unary?filter=a%2Fb&raw=1+2&empty=&dup=x&dup=y")
    );
    assert_eq!(pairs, raw_headers);
    assert!(body_unchanged, "core must relay the client body itself");
    assert!(saw_end);
}

#[test]
fn relay_upstream_preserves_status_headers_body_and_trailers_byte_for_byte() {
    let head = build_head(
        201,
        &[
            ("content-type", b"application/grpc"),
            ("x-trace-id", b"00-abc-def-01"),
            ("x-multi", b"a"),
            ("x-multi", b"b"),
        ],
    );
    let trailers = build_trailers(&[("grpc-status", b"0"), ("grpc-message", b"ok")]);

    let mut state = RelayState::default();
    let mut staged = Staged::new();

    relay_upstream(
        &mut state,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_HEAD,
            bytes: head.as_bytes(),
        },
        &mut staged,
    )
    .expect("head");
    relay_upstream(
        &mut state,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_BODY,
            bytes: b"chunk-1-",
        },
        &mut staged,
    )
    .expect("body 1");
    relay_upstream(
        &mut state,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_BODY,
            bytes: b"chunk-2",
        },
        &mut staged,
    )
    .expect("body 2");
    relay_upstream(
        &mut state,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_TRAILERS,
            bytes: trailers.as_bytes(),
        },
        &mut staged,
    )
    .expect("trailers");
    relay_upstream(
        &mut state,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_END,
            bytes: &[],
        },
        &mut staged,
    )
    .expect("end");

    assert!(state.responded);

    let mut status = None;
    let mut in_trailers = false;
    let mut resp_headers = Vec::new();
    let mut resp_trailers = Vec::new();
    let mut body = Vec::new();
    let mut saw_end = false;

    for rec in Records::new(staged.as_bytes()) {
        let rec = rec.expect("valid");
        match rec.tag {
            tag::RESPOND => status = Some(rec.pod::<Respond>().expect("pod").status),
            rtag::PAIR => {
                let (k, v) = rec.pair().expect("pair");
                if in_trailers {
                    resp_trailers.push((k.to_owned(), v.to_vec()));
                } else {
                    resp_headers.push((k.to_owned(), v.to_vec()));
                }
            }
            tag::BODY => body.extend_from_slice(rec.body),
            tag::TRAILERS => in_trailers = true,
            tag::END => saw_end = true,
            other => panic!("unexpected record tag {other:#x}"),
        }
    }

    assert_eq!(status, Some(201));
    assert_eq!(
        resp_headers,
        vec![
            ("content-type".to_owned(), b"application/grpc".to_vec()),
            ("x-trace-id".to_owned(), b"00-abc-def-01".to_vec()),
            ("x-multi".to_owned(), b"a".to_vec()),
            ("x-multi".to_owned(), b"b".to_vec()),
        ]
    );
    assert_eq!(body, b"chunk-1-chunk-2");
    assert_eq!(
        resp_trailers,
        vec![
            ("grpc-status".to_owned(), b"0".to_vec()),
            ("grpc-message".to_owned(), b"ok".to_vec()),
        ]
    );
    assert!(saw_end);
}

// R2-P1-08: core invokes the plane separately for upstream trailers and end.
// Each Staged value below is one answer, unlike the cumulative fidelity test above.
#[test]
fn trailers_complete_their_own_answer_and_the_later_end_is_empty() {
    for flags in [plane::P_TRAILERS, plane::P_TRAILERS | plane::P_END] {
        for status in [b"0".as_slice(), b"13".as_slice()] {
            let head = build_head(200, &[("content-type", b"application/grpc")]);
            let trailers = build_trailers(&[
                ("grpc-status", status),
                ("grpc-message", b"unchanged%20message"),
                ("x-tail", b"first"),
                ("x-tail", b"second"),
            ]);
            let mut state = RelayState::default();
            let mut head_out = Staged::new();
            relay_upstream(
                &mut state,
                Piece {
                    from: plane::FROM_UPSTREAM,
                    exchange: 0,
                    flags: plane::P_HEAD,
                    bytes: head.as_bytes(),
                },
                &mut head_out,
            )
            .expect("head answer");

            let mut trailer_out = Staged::new();
            relay_upstream(
                &mut state,
                Piece {
                    from: plane::FROM_UPSTREAM,
                    exchange: 0,
                    flags,
                    bytes: trailers.as_bytes(),
                },
                &mut trailer_out,
            )
            .expect("trailer answer");
            let records: Vec<_> = Records::new(trailer_out.as_bytes())
                .map(|record| record.expect("valid record"))
                .collect();
            assert_eq!(
                records.iter().map(|record| record.tag).collect::<Vec<_>>(),
                [
                    tag::TRAILERS,
                    rtag::PAIR,
                    rtag::PAIR,
                    rtag::PAIR,
                    rtag::PAIR,
                    tag::END
                ],
                "trailers must terminate in the same answer, exactly once"
            );
            let pairs: Vec<_> = records[1..5]
                .iter()
                .map(|record| record.pair().expect("trailer pair"))
                .collect();
            assert_eq!(
                pairs,
                [
                    ("grpc-status", status),
                    ("grpc-message", b"unchanged%20message".as_slice()),
                    ("x-tail", b"first".as_slice()),
                    ("x-tail", b"second".as_slice()),
                ]
            );

            let mut end_out = Staged::new();
            relay_upstream(
                &mut state,
                Piece {
                    from: plane::FROM_UPSTREAM,
                    exchange: 0,
                    flags: plane::P_END,
                    bytes: &[],
                },
                &mut end_out,
            )
            .expect("later upstream end");
            assert!(end_out.as_bytes().is_empty(), "do not emit END twice");
        }
    }
}

#[test]
fn streaming_sse_chunks_relay_incrementally_across_pauses() {
    let head = build_head(
        200,
        &[
            ("content-type", b"text/event-stream"),
            ("cache-control", b"no-cache"),
        ],
    );
    let mut state = RelayState::default();

    let mut head_out = Staged::new();
    relay_upstream(
        &mut state,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_HEAD,
            bytes: head.as_bytes(),
        },
        &mut head_out,
    )
    .expect("head");
    assert!(head_out.responds());

    let sse_chunks: &[&[u8]] = &[
        b"event: start\ndata: {\"seq\":1}\n\n",
        b": keep-alive after 60s pause\n\n",
        b"event: delta\ndata: {\"seq\":2}\n\n",
        b"event: done\ndata: [DONE]\n\n",
    ];
    for &chunk in sse_chunks {
        let mut chunk_out = Staged::new();
        relay_upstream(
            &mut state,
            Piece {
                from: plane::FROM_UPSTREAM,
                exchange: 0,
                flags: plane::P_BODY,
                bytes: chunk,
            },
            &mut chunk_out,
        )
        .expect("sse chunk");

        let emitted: Vec<&[u8]> = Records::new(chunk_out.as_bytes())
            .map(|r| r.expect("valid"))
            .filter(|r| r.tag == tag::BODY)
            .map(|r| r.body)
            .collect();
        assert_eq!(emitted, vec![chunk]);
    }

    let mut end_out = Staged::new();
    relay_upstream(
        &mut state,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_END,
            bytes: &[],
        },
        &mut end_out,
    )
    .expect("end");
    let has_end = Records::new(end_out.as_bytes())
        .map(|r| r.expect("valid"))
        .any(|r| r.tag == tag::END);
    assert!(has_end);
}

#[test]
fn large_20_mib_payload_passes_through_byte_for_byte() {
    const TWENTY_MIB: usize = 20 * 1024 * 1024;
    let payload: Vec<u8> = (0..TWENTY_MIB)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xff) as u8)
        .collect();

    let session = Session {
        method: "PUT".to_owned(),
        path: "/blobs/large".to_owned(),
        query: String::new(),
        headers: vec![(
            "content-type".to_owned(),
            b"application/octet-stream".to_vec(),
        )],
        body_len: payload.len(),
        relay: RelayState::default(),
        is_probe: false,
        probe_status: 0,
    };
    let mut up_out = Staged::new();
    encode_upstream(&session, "", &mut up_out).expect("20 MiB upstream");
    let up_tags: Vec<u16> = Records::new(up_out.as_bytes())
        .map(|r| r.expect("valid").tag)
        .collect();
    // The answer states the body unchanged: a copy would exceed the 16 MiB cap on one answer.
    assert_eq!(
        up_tags,
        vec![
            rtag::H_METHOD,
            rtag::H_PATH,
            rtag::PAIR,
            tag::UP_BODY_UNCHANGED,
            tag::UP_END,
        ]
    );

    let mut state = RelayState {
        responded: true,
        ..RelayState::default()
    };
    let mut relayed = Vec::with_capacity(TWENTY_MIB);
    for chunk in payload.chunks(1024 * 1024) {
        let mut out = Staged::new();
        relay_upstream(
            &mut state,
            Piece {
                from: plane::FROM_UPSTREAM,
                exchange: 0,
                flags: plane::P_BODY,
                bytes: chunk,
            },
            &mut out,
        )
        .expect("1 MiB chunk");
        for rec in Records::new(out.as_bytes()) {
            let rec = rec.expect("valid");
            if rec.tag == tag::BODY {
                relayed.extend_from_slice(rec.body);
            }
        }
    }
    assert_eq!(relayed.len(), TWENTY_MIB);
    assert_eq!(relayed, payload);
}

#[test]
fn upstream_target_preserves_path_and_query_byte_for_byte() {
    let raw_query = "filter=a%2Fb&raw=1+2&empty=&dup=x&dup=y";
    assert_eq!(
        build_upstream_target("", "/v1/items/42", raw_query),
        format!("/v1/items/42?{raw_query}")
    );
    assert_eq!(
        build_upstream_target("/upstream/", "/v1/items/42", raw_query),
        format!("/upstream/v1/items/42?{raw_query}")
    );
    assert_eq!(build_upstream_target("", "/", ""), "/");
}

#[test]
fn strip_prefix_preserves_remainder_and_segment_boundaries() {
    assert_eq!(
        apply_strip_prefix("/api/v1/users", Some("/api")),
        "/v1/users"
    );
    assert_eq!(apply_strip_prefix("/api", Some("/api")), "/");
    assert_eq!(
        apply_strip_prefix("/apiv2/users", Some("/api")),
        "/apiv2/users"
    );
    assert_eq!(apply_strip_prefix("/v1/users", None), "/v1/users");
}

// ---------------------------------------------------------------------------
// 3. Security and privacy (P0-03, P1-23, P1-28)
// ---------------------------------------------------------------------------

#[test]
fn dot_segments_and_backslash_traversal_are_refused_in_all_encodings() {
    let bad_paths = [
        "/public/../admin/users",
        "/public/./admin",
        "/public/..",
        "/public/.",
        "/public/%2e/admin",
        "/public/%2E/admin",
        "/public/.%2e/admin",
        "/public/.%2E/admin",
        "/public/%2e./admin",
        "/public/%2E./admin",
        "/public/%2e%2e/admin",
        "/public/%2E%2E/admin",
        r"/public\..\admin",
        r"/public/..\admin",
        r"/public\%2e%2e\admin",
        "/public%5c..%5cadmin",
        "/public%5C%2e%2e%5Cadmin",
        "/public/..%2fadmin",
        "/public/..%2Fadmin",
        "/public%2f%2e%2e%2fadmin",
        "/public/.%2fadmin",
    ];
    for path in bad_paths {
        let err = validate_request_path(path).expect_err("traversal must be refused");
        assert_eq!(err.code(), refused::R_INVALID, "path: {path}");
    }

    // Defense-in-depth re-check after `strip_prefix` still rejects dot segments.
    let stripped = apply_strip_prefix("/api/..%5cadmin", Some("/api"));
    assert!(validate_request_path(&stripped).is_err());

    // Paths exceeding MAX_PATH_LEN are refused.
    let too_long = format!("/{}", "a".repeat(MAX_PATH_LEN));
    assert_eq!(
        validate_request_path(&too_long)
            .expect_err("too long")
            .code(),
        refused::R_INVALID
    );

    // Benign paths with dots inside filenames or `%2F` inside non-dot segments are allowed.
    for ok_path in [
        "/v1/pkg.Echo/Say",
        "/files/archive.tar.gz",
        "/v1/..hidden/file",
        "/v1/file..name",
        "/v1/.well-known/jwks.json",
        "/groups/team%2Fproject/issues",
    ] {
        assert!(validate_request_path(ok_path).is_ok(), "path: {ok_path}");
    }
}

#[test]
fn hop_by_hop_request_headers_and_connection_nominated_headers_are_stripped() {
    let incoming: Vec<(&str, &[u8])> = vec![
        ("Connection", b"close, TE, X-Custom-Hop, x-other-hop"),
        ("Keep-Alive", b"timeout=5"),
        ("TE", b"trailers"),
        ("te", b"gzip"),
        ("TE", b"deflate, trailers"),
        ("Upgrade", b"websocket"),
        ("Proxy-Connection", b"keep-alive"),
        ("Transfer-Encoding", b"chunked"),
        ("Trailer", b"x-checksum"),
        ("Proxy-Authenticate", b"Basic"),
        ("Proxy-Authorization", b"Basic abc"),
        ("X-Custom-Hop", b"drop-me"),
        ("X-Other-Hop", b"drop-me-too"),
        ("content-type", b"application/grpc"),
        ("x-trace-id", b"trace-123"),
    ];
    let filtered = strip_hop_by_hop_headers(incoming);
    assert_eq!(
        filtered,
        vec![
            ("TE".to_owned(), b"trailers".to_vec()),
            ("content-type".to_owned(), b"application/grpc".to_vec()),
            ("x-trace-id".to_owned(), b"trace-123".to_vec()),
        ]
    );
}

#[test]
fn authorization_header_never_appears_in_debug_logs_or_errors() {
    let secret_bearer = "Bearer super-secret-token-9f8e7d6c";
    let secret_api_key = "busbar-test-key-fixture-value";
    let secret_query = "api_key=query-secret-xyz";
    let session = Session {
        method: "POST".to_owned(),
        path: "/private/data".to_owned(),
        query: secret_query.to_owned(),
        headers: vec![
            (
                "authorization".to_owned(),
                secret_bearer.as_bytes().to_vec(),
            ),
            ("x-api-key".to_owned(), secret_api_key.as_bytes().to_vec()),
        ],
        body_len: 24,
        relay: RelayState::default(),
        is_probe: false,
        probe_status: 0,
    };

    let debug_str = format!("{session:?}");
    assert!(
        !debug_str.contains(secret_bearer),
        "leaked bearer: {debug_str}"
    );
    assert!(
        !debug_str.contains(secret_api_key),
        "leaked api key: {debug_str}"
    );
    assert!(
        !debug_str.contains(secret_query),
        "leaked query: {debug_str}"
    );

    let err = no_route_matched_error();
    assert_eq!(err.code(), refused::R_NOT_FOUND);
    let err_text = format!("{} {:?}", err.text(), err);
    assert!(!err_text.contains("Authorization"));
    assert!(!err_text.contains(secret_bearer));
    assert!(!err_text.contains(secret_api_key));
}

#[test]
fn malformed_route_patterns_and_invalid_config_refused_at_open() {
    let long_regex = format!(
        r#"{{"upstreams":{{"r":{{"match":"~{}"}}}}}}"#,
        "a".repeat(600)
    );
    let invalid_configs: &[&[u8]] = &[
        b"not json",
        b"[]",
        b"null",
        br#"{"unknown_section":{}}"#,
        br#"{"upstreams":"not-a-map"}"#,
        br#"{"upstreams":{"missing_match":{"provider":"b"}}}"#,
        br#"{"upstreams":{"typo":{"mach":"/admin/*","provider":"b"}}}"#,
        br#"{"upstreams":{"empty":{"match":""}}}"#,
        br#"{"upstreams":{"empty_re":{"match":"~"}}}"#,
        br#"{"upstreams":{"unclosed":{"match":"~^/v1/(foo"}}}"#,
        br#"{"upstreams":{"bad_class":{"match":"~^/[z-a]"}}}"#,
        br#"{"upstreams":{"bad_quant":{"match":"~*foo"}}}"#,
        br#"{"upstreams":{"bad_braces":{"match":"~^/v[0-9]{1,3}$"}}}"#,
        br#"{"upstreams":{"bad_esc":{"match":"~^/\\D+$"}}}"#,
        br#"{"upstreams":{"bad_strip":{"match":"/api/*","strip_prefix":"api"}}}"#,
        br#"{"upstreams":{"bad_pool":{"match":"/api/*","pool":"nonexistent"}}}"#,
        br#"{"pools":{"bare_list":["api"]}}"#,
        br#"{"pools":{"no_members":{}}}"#,
        long_regex.as_bytes(),
    ];

    // Control: every refusal below is the fault it names, not an unknown `upstreams` key.
    assert!(Settings::parse(br#"{"upstreams":{}}"#).is_ok());

    for raw in invalid_configs {
        let err = Settings::parse(raw).expect_err("invalid config must be refused");
        assert_eq!(
            err.code(),
            refused::R_CONFIG,
            "expected R_CONFIG for {:?}",
            String::from_utf8_lossy(raw)
        );
    }
}

/// The section words core lifts off a plane's block before the plane opens (`CORE_WORDS` in the
/// engine's `busbar-config`). A key the plane declares under one of them never reaches it.
const CORE_SECTION_WORDS: &[&str] = &[
    "hooks",
    "upstream_credentials",
    "usage_observations",
    "work",
    "rate_card",
    "fees",
    "expected_units",
    "insecure_transport",
    "routes",
];

#[test]
fn no_declared_section_key_is_a_core_section_word() {
    let schema = json::parse_value(crate::settings::SCHEMA.as_bytes()).expect("schema is JSON");
    let properties = json::pointer(&schema, "/properties").expect("schema has properties");
    let properties: BTreeMap<String, json::Value> =
        json::from_value(properties).expect("properties is a map");
    assert!(!properties.is_empty());
    for key in properties.keys() {
        assert!(
            !CORE_SECTION_WORDS.contains(&key.as_str()),
            "core strips `passthrough.{key}` before the plane sees it"
        );
    }
}

#[test]
fn upstreams_reach_the_plane_through_cores_section_strip() {
    // The README block beside core's own section words, as an operator writes it.
    let mut block: BTreeMap<String, json::Value> = json::parse(
        br#"{
            "hooks": ["audit"],
            "routes": { "1": { "auth_instances": ["keys"] } },
            "upstreams": {
                "api": { "match": "/api/*", "provider": "backend-a" },
                "grpc-service": { "match": "~^/pkg\\.[A-Za-z]+/[A-Za-z]+$", "pool": "backends" },
                "catch-all": { "match": "/*", "provider": "backend-b" }
            },
            "pools": { "backends": { "members": ["api", "catch-all"] } }
        }"#,
    )
    .expect("valid block");
    block.retain(|key, _| !CORE_SECTION_WORDS.contains(&key.as_str()));

    let p = open_instance(&json::to_vec(&block).expect("serializes"));
    let target = |path: &str| p.match_route(path).map(|r| r.target.as_str());
    assert_eq!(p.routes.len(), 3);
    assert_eq!(target("/api/orders"), Some("api"));
    assert_eq!(target("/pkg.Echo/Say"), Some("backends"));
    assert_eq!(target("/other"), Some("catch-all"));
}

// ---------------------------------------------------------------------------
// 4. Failover, active probes, and streaming edge cases (P1-21, P1-25, P1-29, P2-43)
// ---------------------------------------------------------------------------

#[test]
fn retryable_statuses_emit_att_retry_and_relay_on_exhaustion() {
    for (code, expected_class, ra_header, expected_ra) in [
        (429u32, plane::FC_RATE_LIMIT, Some(&b"12"[..]), 12u64),
        (503u32, plane::FC_OVERLOADED, Some(&b"5"[..]), 5u64),
        (529u32, plane::FC_OVERLOADED, None, 0u64),
        (500u32, plane::FC_SERVER, None, 0u64),
        (502u32, plane::FC_SERVER, None, 0u64),
        (504u32, plane::FC_SERVER, None, 0u64),
    ] {
        let mut pairs: Vec<(&str, &[u8])> = vec![("x-upstream-err", b"1")];
        if let Some(ra) = ra_header {
            pairs.push(("retry-after", ra));
        }
        let head = build_head(code, &pairs);
        let body_msg = format!("upstream error {code}");
        let mut state = RelayState::default();

        // Engine piece order: P_HEAD first. The plane must buffer without emitting ATT_RETRY yet,
        // because once ATT_RETRY is emitted the engine stops delivering body pieces.
        let mut head_out = Staged::new();
        relay_upstream(
            &mut state,
            Piece {
                from: plane::FROM_UPSTREAM,
                exchange: 0,
                flags: plane::P_HEAD,
                bytes: head.as_bytes(),
            },
            &mut head_out,
        )
        .expect("head");
        assert!(
            head_out.as_bytes().is_empty(),
            "must buffer before emitting ATT_RETRY"
        );
        assert!(!state.responded);
        assert!(!state.retrying);
        assert!(state.pending_retry.is_some());

        // Engine delivers P_BODY while no verdict has been emitted yet.
        let mut body_out = Staged::new();
        relay_upstream(
            &mut state,
            Piece {
                from: plane::FROM_UPSTREAM,
                exchange: 0,
                flags: plane::P_BODY,
                bytes: body_msg.as_bytes(),
            },
            &mut body_out,
        )
        .expect("body");
        assert!(
            body_out.as_bytes().is_empty(),
            "must keep buffering body below 64 KiB"
        );

        // Engine delivers P_END; now ATT_RETRY is emitted and no further pieces arrive.
        let mut end_out = Staged::new();
        relay_upstream(
            &mut state,
            Piece {
                from: plane::FROM_UPSTREAM,
                exchange: 0,
                flags: plane::P_END,
                bytes: &[],
            },
            &mut end_out,
        )
        .expect("end");

        // Must emit ATT_RETRY and MUST NOT respond to client yet so engine can fail over.
        assert!(!state.responded);
        assert!(state.retrying);
        let mut saw_attempt = None;
        for rec in Records::new(end_out.as_bytes()) {
            let rec = rec.expect("valid");
            assert_ne!(rec.tag, tag::RESPOND, "must not respond before failover");
            if rec.tag == tag::ATTEMPT {
                let (att, _tail) = rec.pod_tail::<AttemptRec>().expect("attempt");
                saw_attempt = Some((att.verdict, att.class, att.retry_after_s));
            }
        }
        assert_eq!(
            saw_attempt,
            Some((plane::ATT_RETRY, expected_class, expected_ra))
        );

        // If the pool exhausts, core sends P_EXHAUSTED and the buffered upstream error is relayed.
        let mut exh_out = Staged::new();
        relay_core(
            &mut state,
            Piece {
                from: plane::FROM_CORE,
                exchange: 0,
                flags: plane::P_EXHAUSTED,
                bytes: &[],
            },
            &mut exh_out,
        )
        .expect("exhausted");

        let mut got_status = None;
        let mut got_body = Vec::new();
        let mut saw_end = false;
        for rec in Records::new(exh_out.as_bytes()) {
            let rec = rec.expect("valid");
            match rec.tag {
                tag::RESPOND => got_status = Some(rec.pod::<Respond>().expect("pod").status),
                tag::BODY => got_body.extend_from_slice(rec.body),
                tag::END => saw_end = true,
                _ => {}
            }
        }
        assert_eq!(got_status, Some(code));
        assert_eq!(got_body, body_msg.as_bytes());
        assert!(saw_end);
    }
}

#[test]
fn retryable_body_over_64kib_emits_att_retry_and_marks_truncation_on_exhaustion() {
    let head = build_head(
        500,
        &[
            ("content-type", b"text/plain"),
            ("content-length", b"70000"),
        ],
    );
    let mut state = RelayState::default();
    let mut head_out = Staged::new();
    relay_upstream(
        &mut state,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_HEAD,
            bytes: head.as_bytes(),
        },
        &mut head_out,
    )
    .expect("500 head");
    assert!(head_out.as_bytes().is_empty());

    let oversized = vec![b'x'; 70 * 1024];
    let mut body_out = Staged::new();
    relay_upstream(
        &mut state,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_BODY,
            bytes: &oversized,
        },
        &mut body_out,
    )
    .expect("oversized body");
    assert!(state.retrying);
    assert!(Records::new(body_out.as_bytes())
        .map(|r| r.expect("valid"))
        .any(|r| r.tag == tag::ATTEMPT));

    let mut exh_out = Staged::new();
    relay_core(
        &mut state,
        Piece {
            from: plane::FROM_CORE,
            exchange: 0,
            flags: plane::P_EXHAUSTED,
            bytes: &[],
        },
        &mut exh_out,
    )
    .expect("exhausted");

    let mut truncated_header = false;
    let mut got_body_len = 0usize;
    for rec in Records::new(exh_out.as_bytes()) {
        let rec = rec.expect("valid");
        match rec.tag {
            rtag::PAIR => {
                let (k, v) = rec.pair().expect("pair");
                assert!(!k.eq_ignore_ascii_case("content-length"));
                if k.eq_ignore_ascii_case("x-busbar-body-truncated") && v == b"true" {
                    truncated_header = true;
                }
            }
            tag::BODY => got_body_len += rec.body.len(),
            _ => {}
        }
    }
    assert!(truncated_header);
    assert_eq!(got_body_len, 64 * 1024);
}

#[test]
fn retryable_reply_strips_framing_headers_on_exhaustion_replay() {
    let head = build_head(
        503,
        &[
            ("Content-Length", b"9999"),
            ("Transfer-Encoding", b"chunked"),
            ("content-length", b"9999"),
            ("transfer-encoding", b"chunked"),
            ("content-type", b"text/plain"),
            ("retry-after", b"3"),
        ],
    );

    // Case 1: P_EXHAUSTED arrives after P_HEAD | P_END with 0 body bytes buffered.
    let mut state_empty = RelayState::default();
    let mut attempt_out = Staged::new();
    relay_upstream(
        &mut state_empty,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_HEAD | plane::P_END,
            bytes: head.as_bytes(),
        },
        &mut attempt_out,
    )
    .expect("503 head");

    let buffered = state_empty
        .last_retryable
        .as_ref()
        .expect("buffered retryable reply");
    assert!(
        !buffered.headers.iter().any(|(k, _)| {
            k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("transfer-encoding")
        }),
        "framing headers must be stripped on capture: {:?}",
        buffered.headers
    );

    let mut exh_empty = Staged::new();
    relay_core(
        &mut state_empty,
        Piece {
            from: plane::FROM_CORE,
            exchange: 0,
            flags: plane::P_EXHAUSTED,
            bytes: &[],
        },
        &mut exh_empty,
    )
    .expect("exhausted empty");

    let mut status = None;
    let mut headers = Vec::new();
    let mut body = Vec::new();
    let mut saw_end = false;
    for rec in Records::new(exh_empty.as_bytes()) {
        let rec = rec.expect("valid");
        match rec.tag {
            tag::RESPOND => status = Some(rec.pod::<Respond>().expect("pod").status),
            rtag::PAIR => {
                let (k, v) = rec.pair().expect("pair");
                headers.push((k.to_owned(), v.to_vec()));
            }
            tag::BODY => body.extend_from_slice(rec.body),
            tag::END => saw_end = true,
            other => panic!("unexpected record tag {other:#x}"),
        }
    }
    assert_eq!(status, Some(503));
    assert_eq!(
        headers,
        vec![
            ("content-type".to_owned(), b"text/plain".to_vec()),
            ("retry-after".to_owned(), b"3".to_vec()),
        ]
    );
    assert!(body.is_empty());
    assert!(saw_end);

    // Case 2: P_EXHAUSTED arrives after a partial body shorter than the stale content-length.
    let mut state_partial = RelayState::default();
    let mut partial_attempt = Staged::new();
    relay_upstream(
        &mut state_partial,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_HEAD,
            bytes: head.as_bytes(),
        },
        &mut partial_attempt,
    )
    .expect("503 head");
    relay_upstream(
        &mut state_partial,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_BODY | plane::P_END,
            bytes: b"overloaded",
        },
        &mut partial_attempt,
    )
    .expect("partial body");

    let mut exh_partial = Staged::new();
    relay_core(
        &mut state_partial,
        Piece {
            from: plane::FROM_CORE,
            exchange: 0,
            flags: plane::P_EXHAUSTED,
            bytes: &[],
        },
        &mut exh_partial,
    )
    .expect("exhausted partial");

    let mut partial_status = None;
    let mut partial_headers = Vec::new();
    let mut partial_body = Vec::new();
    let mut partial_end = false;
    for rec in Records::new(exh_partial.as_bytes()) {
        let rec = rec.expect("valid");
        match rec.tag {
            tag::RESPOND => partial_status = Some(rec.pod::<Respond>().expect("pod").status),
            rtag::PAIR => {
                let (k, v) = rec.pair().expect("pair");
                partial_headers.push((k.to_owned(), v.to_vec()));
            }
            tag::BODY => partial_body.extend_from_slice(rec.body),
            tag::END => partial_end = true,
            other => panic!("unexpected record tag {other:#x}"),
        }
    }
    assert_eq!(partial_status, Some(503));
    assert_eq!(
        partial_headers,
        vec![
            ("content-type".to_owned(), b"text/plain".to_vec()),
            ("retry-after".to_owned(), b"3".to_vec()),
        ]
    );
    assert_eq!(partial_body, b"overloaded");
    assert!(partial_end);
}

#[test]
fn non_retryable_client_error_statuses_propagate_immediately() {
    for code in [400u32, 401, 403, 404] {
        let head = build_head(code, &[("x-upstream-err", b"1")]);
        let body_msg = format!("client error {code}");
        let mut state = RelayState::default();
        let mut staged = Staged::new();

        relay_upstream(
            &mut state,
            Piece {
                from: plane::FROM_UPSTREAM,
                exchange: 0,
                flags: plane::P_HEAD,
                bytes: head.as_bytes(),
            },
            &mut staged,
        )
        .expect("head");
        relay_upstream(
            &mut state,
            Piece {
                from: plane::FROM_UPSTREAM,
                exchange: 0,
                flags: plane::P_BODY | plane::P_END,
                bytes: body_msg.as_bytes(),
            },
            &mut staged,
        )
        .expect("body+end");

        assert!(state.responded);
        let mut got_status = None;
        let mut got_body = Vec::new();
        for rec in Records::new(staged.as_bytes()) {
            let rec = rec.expect("valid");
            match rec.tag {
                tag::RESPOND => got_status = Some(rec.pod::<Respond>().expect("pod").status),
                tag::BODY => got_body.extend_from_slice(rec.body),
                _ => {}
            }
        }
        assert_eq!(got_status, Some(code));
        assert_eq!(got_body, body_msg.as_bytes());
    }
}

#[test]
fn active_health_probe_encodes_head_and_reports_f_probe_ok() {
    let mut probe_out = Staged::new();
    encode_probe("/backend", &mut probe_out).expect("probe");

    let mut method = None;
    let mut path = None;
    let mut saw_up_end = false;
    for rec in Records::new(probe_out.as_bytes()) {
        let rec = rec.expect("valid");
        match rec.tag {
            rtag::H_METHOD => method = Some(rec.text().expect("utf8").to_owned()),
            rtag::H_PATH => path = Some(rec.text().expect("utf8").to_owned()),
            tag::UP_END => saw_up_end = true,
            other => panic!("unexpected record tag {other:#x}"),
        }
    }
    assert_eq!(method.as_deref(), Some("HEAD"));
    assert_eq!(path.as_deref(), Some("/backend/"));
    assert!(saw_up_end);

    for (status, want) in [
        (200u32, 1u64),
        (204, 1),
        (301, 1),
        (401, 1),
        (404, 1),
        (405, 1),
        (500, 0),
        (503, 0),
        (0, 0),
    ] {
        let mut end_out = Staged::new();
        finish_probe(status, &mut end_out).expect("finish probe");
        let mut got = None;
        for rec in Records::new(end_out.as_bytes()) {
            let rec = rec.expect("valid");
            if rec.tag == rtag::FACT {
                let f = rec.pod::<FactRec>().expect("fact");
                if f.key == plane::F_PROBE_OK {
                    got = Some(f.value);
                }
            }
        }
        assert_eq!(got, Some(want), "status {status}");
    }
}

#[test]
fn client_disconnect_aborts_upstream_with_up_cut() {
    let mut state = RelayState::default();
    let mut staged = Staged::new();
    relay_core(
        &mut state,
        Piece {
            from: plane::FROM_CORE,
            exchange: 0,
            flags: plane::P_CLIENT_GONE,
            bytes: &[],
        },
        &mut staged,
    )
    .expect("client gone");

    let tags: Vec<u16> = Records::new(staged.as_bytes())
        .map(|r| r.expect("valid").tag)
        .collect();
    assert_eq!(tags, vec![tag::UP_CUT]);
}

#[test]
fn midstream_error_and_exhaustion_withhold_end_so_truncated_stream_is_cut() {
    // Error before any head: emits 502 + END.
    let mut state = RelayState::default();
    let mut before_head = Staged::new();
    relay_upstream(
        &mut state,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_ERROR,
            bytes: &[],
        },
        &mut before_head,
    )
    .expect("pre-head error");
    let mut saw_502 = false;
    let mut saw_end = false;
    for rec in Records::new(before_head.as_bytes()) {
        let rec = rec.expect("valid");
        if rec.tag == tag::RESPOND {
            saw_502 = rec.pod::<Respond>().expect("pod").status == 502;
        } else if rec.tag == tag::END {
            saw_end = true;
        }
    }
    assert!(saw_502 && saw_end);

    // P1-29: Error AFTER head was already sent must withhold END so core cuts the stream.
    let mut after_head = Staged::new();
    relay_upstream(
        &mut state,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_ERROR,
            bytes: &[],
        },
        &mut after_head,
    )
    .expect("post-head error");
    let tags: Vec<u16> = Records::new(after_head.as_bytes())
        .map(|r| r.expect("valid").tag)
        .collect();
    assert!(
        tags.is_empty(),
        "must withhold END after response started: {tags:?}"
    );

    // P1-29: P_EXHAUSTED AFTER head was already sent must also withhold END.
    let mut after_exh = Staged::new();
    relay_core(
        &mut state,
        Piece {
            from: plane::FROM_CORE,
            exchange: 0,
            flags: plane::P_EXHAUSTED,
            bytes: &[],
        },
        &mut after_exh,
    )
    .expect("post-head exhausted");
    let exh_after_tags: Vec<u16> = Records::new(after_exh.as_bytes())
        .map(|r| r.expect("valid").tag)
        .collect();
    assert!(
        exh_after_tags.is_empty(),
        "must withhold END on post-head P_EXHAUSTED: {exh_after_tags:?}"
    );

    // P2-43: Core P_EXHAUSTED before response relays status, message body, and Retry-After.
    let mut refusal = Reply::new();
    refusal
        .put_pod_tail(
            tag::REFUSAL,
            &RefusalRec {
                status: 503,
                code: refused::R_NO_ROUTE,
            },
            b"all pool members tripped",
        )
        .expect("fits");
    let mut exh_state = RelayState::default();
    let mut exh_out = Staged::new();
    relay_core(
        &mut exh_state,
        Piece {
            from: plane::FROM_CORE,
            exchange: 0,
            flags: plane::P_EXHAUSTED,
            bytes: refusal.as_bytes(),
        },
        &mut exh_out,
    )
    .expect("exhausted");

    let mut exh_status = None;
    let mut exh_retry_after = None;
    let mut exh_body = Vec::new();
    let mut exh_end = false;
    for rec in Records::new(exh_out.as_bytes()) {
        let rec = rec.expect("valid");
        match rec.tag {
            tag::RESPOND => exh_status = Some(rec.pod::<Respond>().expect("pod").status),
            rtag::PAIR => {
                let (k, v) = rec.pair().expect("pair");
                if k.eq_ignore_ascii_case("retry-after") {
                    exh_retry_after = Some(v.to_vec());
                }
            }
            tag::BODY => exh_body.extend_from_slice(rec.body),
            tag::END => exh_end = true,
            _ => {}
        }
    }
    assert_eq!(exh_status, Some(503));
    assert_eq!(exh_retry_after.as_deref(), Some(&b"1"[..]));
    assert_eq!(exh_body, b"all pool members tripped");
    assert!(exh_end);
}

#[test]
fn empty_request_and_response_bodies_relay_cleanly() {
    let session = Session {
        method: "GET".to_owned(),
        path: "/healthz".to_owned(),
        query: String::new(),
        headers: Vec::new(),
        body_len: 0,
        relay: RelayState::default(),
        is_probe: false,
        probe_status: 0,
    };
    let mut up_out = Staged::new();
    encode_upstream(&session, "", &mut up_out).expect("empty request");
    let up_tags: Vec<u16> = Records::new(up_out.as_bytes())
        .map(|r| r.expect("valid").tag)
        .collect();
    assert!(!up_tags.contains(&tag::UP_BODY));
    assert!(!up_tags.contains(&tag::UP_BODY_UNCHANGED));
    assert!(up_tags.contains(&tag::UP_END));

    let head = build_head(204, &[]);
    let mut state = RelayState::default();
    let mut resp_out = Staged::new();
    relay_upstream(
        &mut state,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_HEAD,
            bytes: head.as_bytes(),
        },
        &mut resp_out,
    )
    .expect("204 head");
    relay_upstream(
        &mut state,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_BODY | plane::P_END,
            bytes: &[],
        },
        &mut resp_out,
    )
    .expect("empty body+end");
    let resp_tags: Vec<u16> = Records::new(resp_out.as_bytes())
        .map(|r| r.expect("valid").tag)
        .collect();
    assert_eq!(resp_tags, vec![tag::RESPOND, tag::END]);
}

#[test]
fn connect_required_refusal_relays_403_and_connect_url_on_error_and_exhausted() {
    let mut refusal = Reply::new();
    refusal
        .put_pod_tail(
            tag::REFUSAL,
            &RefusalRec {
                status: 403,
                code: refused::R_CONNECT_REQUIRED,
            },
            b"upstream connection required",
        )
        .expect("fits");
    refusal
        .put_text(
            tag::RF_CONNECT_URL,
            "https://gateway.example/auth/connect?id=tok-123",
        )
        .expect("fits");

    // Case 1: delivered via FROM_UPSTREAM P_ERROR.
    let mut err_state = RelayState::default();
    let mut err_out = Staged::new();
    relay_upstream(
        &mut err_state,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_ERROR,
            bytes: refusal.as_bytes(),
        },
        &mut err_out,
    )
    .expect("connect required on P_ERROR");

    // Case 2: delivered via FROM_CORE P_EXHAUSTED.
    let mut exh_state = RelayState::default();
    let mut exh_out = Staged::new();
    relay_core(
        &mut exh_state,
        Piece {
            from: plane::FROM_CORE,
            exchange: 0,
            flags: plane::P_EXHAUSTED,
            bytes: refusal.as_bytes(),
        },
        &mut exh_out,
    )
    .expect("connect required on P_EXHAUSTED");

    for staged in [err_out, exh_out] {
        let mut status = None;
        let mut content_type = None;
        let mut body = Vec::new();
        let mut saw_end = false;
        for rec in Records::new(staged.as_bytes()) {
            let rec = rec.expect("valid");
            match rec.tag {
                tag::RESPOND => status = Some(rec.pod::<Respond>().expect("pod").status),
                rtag::PAIR => {
                    let (k, v) = rec.pair().expect("pair");
                    if k.eq_ignore_ascii_case("content-type") {
                        content_type = Some(v.to_vec());
                    }
                }
                tag::BODY => body.extend_from_slice(rec.body),
                tag::END => saw_end = true,
                _ => {}
            }
        }
        assert_eq!(status, Some(403));
        assert_eq!(content_type.as_deref(), Some(&b"application/json"[..]));
        assert!(saw_end);
        let parsed: BTreeMap<String, String> = json::parse(&body).expect("valid JSON");
        assert_eq!(
            parsed.get("error").map(String::as_str),
            Some("upstream connection required")
        );
        assert_eq!(
            parsed.get("connect_url").map(String::as_str),
            Some("https://gateway.example/auth/connect?id=tok-123")
        );
    }
}

#[test]
fn new_attempt_reset_clears_stale_retryable_reply_before_exhaustion() {
    let head = build_head(429, &[("retry-after", b"5")]);
    let mut state = RelayState::default();
    let mut out = Staged::new();
    relay_upstream(
        &mut state,
        Piece {
            from: plane::FROM_UPSTREAM,
            exchange: 0,
            flags: plane::P_HEAD | plane::P_END,
            bytes: head.as_bytes(),
        },
        &mut out,
    )
    .expect("member A 429");
    assert!(state.last_retryable.is_some());

    // Starting member B resets the relay state (as Plane::upstream does).
    state = RelayState::default();
    assert!(state.last_retryable.is_none());

    // Member B times out (504) on P_EXHAUSTED; client must see 504, not A's stale 429.
    let mut refusal = Reply::new();
    refusal
        .put_pod_tail(
            tag::REFUSAL,
            &RefusalRec {
                status: 504,
                code: refused::R_NO_ROUTE,
            },
            b"upstream timed out",
        )
        .expect("fits");
    let mut exh_out = Staged::new();
    relay_core(
        &mut state,
        Piece {
            from: plane::FROM_CORE,
            exchange: 0,
            flags: plane::P_EXHAUSTED,
            bytes: refusal.as_bytes(),
        },
        &mut exh_out,
    )
    .expect("exhausted 504");

    let mut status = None;
    for rec in Records::new(exh_out.as_bytes()) {
        let rec = rec.expect("valid");
        if rec.tag == tag::RESPOND {
            status = Some(rec.pod::<Respond>().expect("pod").status);
        }
    }
    assert_eq!(status, Some(504));
}
