# busbar-plane-passthrough

Routing and byte-for-byte streaming passthrough plane for Busbar (`module: passthrough`, `kind: plane`).

## Design

- **Byte-for-byte passthrough**: forwards HTTP/1.1, HTTP/2, unary gRPC (including `TE: trailers`), and streaming responses (SSE, chunked bodies, and response trailers) unchanged for non-withheld end-to-end headers while stripping RFC 9110 hop-by-hop request headers. Core rewrites target authority and scheme from the resolved provider or upstream entry.
- **Engine-owned pools and governance**: `D_UPSTREAM_PATH` (`/upstreams/*`) and `D_GROUP_PATH` (`/pools/*`) let `busbar-engine` handle weighted pools, circuit breakers, active health probes (`HEAD /`, any HTTP status below 500 counts as healthy), failover on 429, 503, and 529 (500/502/504 report server errors and stop the walk), TLS, outbound auth, rate limiting, and audit with zero engine changes.
- **Specificity-ranked route matching**: routes are evaluated in specificity order (exact path > longest segment-boundary prefix > glob > bounded linear-time regex > catch-all `/*`), with equal-specificity ties (such as overlapping regexes) broken deterministically by route name; duplicate `match` patterns are refused. A trailing `/*` with no other wildcards (e.g. `/api/*`) is a segment-boundary prefix matching any depth under `/api`; inside a glob (e.g. `/tenants/*/files/*`), `*` matches a single path segment (no `/`), `?` matches one non-`/` byte, and `**` matches across segments (including zero segments in `/**/`). Paths containing dot segments (`.`, `..`, `%2e`, `.%2e`, `%2e.`, `%2e%2e`, with `/`, `\`, `%5c`, or `%2f` separators) are refused before matching.

## Current Limitations

- **Withheld headers and compression**: `busbar-engine` withholds caller credential headers (`Authorization`, `Cookie`, and configured API-key headers) from upstream requests and sets `accept-encoding: identity`.
- **3xx responses**: `busbar-engine` currently treats 3xx upstream responses (including redirects and `304 Not Modified`) as failed attempts rather than passing them to the plane. Passing 3xx responses through unchanged requires a future opt-in engine plane fact.
- **WebSocket and bidirectional streaming**: WebSocket upgrade (`ROUTE_UPGRADE`) and full-duplex bidirectional streaming (such as gRPC bidi streams that wait for server frames before ending the request body) are not yet implemented.

## Configuration Example

```yaml
providers:
  backend-a:
    protocol: passthrough
    base_url: https://api-a.internal:8443
  backend-b:
    protocol: passthrough
    base_url: https://api-b.internal:8443

passthrough:
  upstreams:
    api:
      match: /api/*
      provider: backend-a
    grpc-service:
      match: ~^/pkg\.[A-Za-z]+/[A-Za-z]+$
      pool: backends
    catch-all:
      match: /*
      provider: backend-b
  pools:
    backends:
      members:
        - api
        - catch-all
```

Each entry under `passthrough.upstreams` is one route: `match` is required, `provider` (or an inline `url`) or `pool` says where matched requests go, and `strip_prefix` is optional. Pool `members` name these entries.

Do not write routes under `passthrough.routes`. Core reserves `routes` in every plane section for its own per-route settings (`routes.<id>.auth_instances`) and removes it before the plane opens, so entries there never take effect.

## License

Licensed under Apache-2.0. See [LICENSE](LICENSE).
