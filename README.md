# dnsieve-cfw

A lightweight Cloudflare Worker that acts as a DNS-over-HTTPS (DoH) multi-upstream proxy with
built-in blocking detection, per-profile routing, and dual-layer caching.

> [!NOTE]
> A Go implementation with better performance and additional capabilities is available at
> <https://github.com/secu-tools/dnsieve>. Prefer it for higher throughput or self-hosted
> deployment outside Cloudflare Workers.

If you hit a problem, open a report in the [Issues](../../issues) section with the app version
and commit sha, steps to reproduce, and a screenshot when possible.

## Script Privacy

The app communicates only with the upstream DoH servers you configure. No telemetry, no
callbacks, no surprises. Feel free to read through the code to verify.

## What it does

dnsieve-cfw receives DoH queries from DNS clients (browsers, dnscrypt-proxy, system resolvers)
and fans them out concurrently to multiple upstream DoH servers. It:

- Accepts queries in wire format (RFC 8484) and JSON format
- Checks each upstream response against that upstream's block signals
- Returns the blocked result when any upstream signals a block, otherwise the best clean answer
- Caches responses at the Cloudflare edge and instructs clients via `Cache-Control`
- Routes queries to different upstream profiles based on the URL path

## Features

| Feature | Detail |
|---|---|
| RFC 8484 compliant | Wire-format GET (`?dns=`) and POST |
| JSON DoH | `?name=example.com&type=A` (Google/Cloudflare convention); works with any upstream |
| IDN / Unicode domains | JSON `?name=` normalised to Punycode |
| Multi-upstream fan-out | All upstreams queried concurrently; best result selected by priority |
| Block detection | Per-upstream [block signals](#block-signals) |
| Configurable blocking mode | Local block responses in `null`, `nxdomain`, `nodata`, or `refused` mode |
| Early block return | Replies as soon as one upstream confirms a block |
| EDE for blocked domains | Extended DNS Error 15 (Blocked) naming the blocking upstream |
| DNSSEC preference | Signed upstream responses (AD flag or RRSIG) preferred over unsigned ones |
| Upstream reply validation | Failed, truncated, malformed or mismatched replies are skipped; SERVFAIL when all fail (never cached) |
| Local request checks | Invalid queries are answered NOTIMP, BADVERS or FORMERR without contacting an upstream ([details](#error-responses)) |
| Per-profile routing | URL path `/p-{6 hex chars}` selects the profile ID for `{PROFILE_ID}` upstream templates |
| Dual-layer caching | Edge cache (`caches.default`) + `Cache-Control` for clients |
| Background cache refresh | Stale-while-revalidate re-query via `ctx.waitUntil()` |
| Separate blocked TTL | Blocked results use a longer, independently configurable TTL |
| DNSSEC-aware caching | Upstreams always queried with DO=1; DNSSEC RRs stripped for non-DO clients |
| DNAME synthesis | The CNAME a DNAME answer implies is added when the upstream omits it (RFC 6672) |
| CORS | `Access-Control-Allow-Origin: *`; `OPTIONS` preflight handled |
| Wire <-> JSON converter | Built-in wire-to-JSON parser, no external dependencies |

## Deployment

### Option 1 - Cloudflare Builds (git-integrated)

> [!IMPORTANT]
> Cloudflare Builds can only connect to a repository you own. Fork this project to your own
> GitHub or GitLab account first; do not connect the original repository directly.

Every push to the connected branch triggers a build and deploy automatically:

1. Fork this repository.
2. In the Cloudflare dashboard, open the Worker and go to **Settings > Builds**.
3. Connect your forked repository.
4. Set the build command to `npm test`; leave the deploy command at the Cloudflare default
   (`npx wrangler deploy`).
5. Push to the configured branch.

Non-production branches upload a preview version by default without making it live.

### Option 2 - Wrangler CLI (manual / CI)

```sh
npm install
npm test
npx wrangler deploy
```

Requires `CLOUDFLARE_API_TOKEN` in the environment (or in `~/.wrangler/config`).

`.github/workflows/ci.yml` runs the test suite on every push and pull request as an additional
safety net; deployment itself is handled by Cloudflare Builds.

### Live tests (real upstreams)

`npm test` uses mocked upstreams. `npm run test:live` checks against the real default
upstreams and is not part of `npm test`.

```sh
npm run test:live

# Also against a deployed worker
LIVE_DOH_URL=https://<your-worker>/dns-query npm run test:live
```

The test domains are in `test/live/domains.js`; if an upstream stops blocking one, replace it.

## Configuration

Two layers are merged at request time by `getConfig(env)`:

1. **`src/config.js`** -- defaults; changing them requires a redeploy.
2. **`wrangler.toml` `[vars]` or the Cloudflare dashboard** (**Workers > Settings >
   Variables**) -- runtime overrides, no redeploy needed.

### Identity

| Variable | Default | Description |
|---|---|---|
| `GENERAL_PROFILE_ID` | `"000000"` | Fallback profile ID when no `/p-{hex}` segment is in the URL |

### Timing and limits

| Variable | Default | Description |
|---|---|---|
| `MIN_WAIT_MS` | `"200"` | Minimum milliseconds to wait before returning an early block result |
| `UPSTREAM_TIMEOUT_MS` | `"1500"` | Per-upstream fetch timeout; timed-out upstreams count as failed |
| `MAX_DNS_MESSAGE_SIZE` | `"65535"` | Maximum accepted DNS message size in bytes (larger requests get HTTP 413) |

### Upstream servers

Default value in `wrangler.toml`:
```toml
UPSTREAM_SERVERS = '''[
  {"address": "https://dns.quad9.net/dns-query",
   "block_signals": ["ede:15", "ede:16", "ede:17", "nxdomain_no_soa"]},
  {"address": "https://security.cloudflare-dns.com/dns-query",
   "block_signals": ["ede:15", "ede:16", "ede:17", "null_ip", "refused"]}
]'''
```

- The defaults are two public resolvers (Quad9 + Cloudflare); no account needed.
- Entries are queried **in parallel**; results are selected in **priority order** (index 0 first).
- An entry is an `https://` URL, or an object with an `address` and its own
  [block signals](#block-signals). Plain `http://` is rejected (RFC 8484 Section 5), and
  redirects from an upstream are not followed.
- Upstream certificates are always fully verified; Workers cannot skip verification or pin a
  certificate.
- `{PROFILE_ID}` in a URL is replaced at request time. For NextDNS, add this as the first entry:
  `{"address": "https://dns.nextdns.io/{PROFILE_ID}", "block_signals": ["ede:15", "ede:16", "ede:17", "null_ip"]}`
- To override via the dashboard, set `UPSTREAM_SERVERS` to a JSON array string. An invalid
  value makes every request fail with HTTP 500 (the log says why).

#### Block signals

Which replies from an upstream count as a block. Join signals with `+` to require all of
them, e.g. `"nxdomain+ede:17"`.

| Signal | Matches |
|---|---|
| `null_ip` | An A `0.0.0.0` or AAAA `::` answer |
| `ip:<addr\|cidr>` | An A or AAAA answer inside it, e.g. `ip:127.0.0.1`, `ip:146.112.61.104/29` |
| `cname:<domain>` | A CNAME answer to the domain or a subdomain of it |
| `nxdomain` | Any NXDOMAIN |
| `nxdomain_no_soa` | NXDOMAIN with an empty authority section (Quad9 style) |
| `nodata` | NOERROR with an empty answer |
| `refused`, `servfail` | That rcode; `rcode:<name\|number>` for any other |
| `ede:<code>` | An Extended DNS Error code, e.g. `ede:17` |
| `default` | `ede:15`, `ede:16`, `ede:17`, `null_ip`, `nxdomain_no_soa`, `refused` (used when none are set) |
| `none` | Never block (must be the only entry) |

`nxdomain`, `nodata` and `servfail` alone also match normal names.

Suggested values:

| Provider | `block_signals` |
|---|---|
| Quad9 | `["ede:15", "ede:16", "ede:17", "nxdomain_no_soa"]` |
| Cloudflare 1.1.1.2 / 1.1.1.3 | `["ede:15", "ede:16", "ede:17", "null_ip", "refused"]` |
| NextDNS, AdGuard DNS | `["ede:15", "ede:16", "ede:17", "null_ip"]` |

### Cache TTLs

| Variable | Default | Description |
|---|---|---|
| `MIN_CACHE_TTL_FLOOR` | `"600"` | Minimum record TTL sent to clients. `0` = upstream TTLs as-is |
| `MIN_NEGATIVE_TTL` | `"600"` | Minimum time clients cache "does not exist" answers. `0` = as the domain owner set it |
| `CLIENT_BLOCKED_CACHE_TTL_SECONDS` | `"86400"` | TTL clients get for a blocked reply |
| `WORKER_CACHE_TTL_SECONDS` | `"1800"` | Minimum time an answer is kept in the edge cache. `0` = no minimum |
| `WORKER_BLOCKED_CACHE_TTL_SECONDS` | `"86400"` | How long a blocked reply is kept in the edge cache. `0` = not cached |
| `CACHE_RENEW_PERCENT` | `"10"` | Remaining-lifetime percentage that triggers a background refresh (`0` = off) |

TTLs are set on each record in the response body, since OS-level DoH clients (such as
iOS/macOS) ignore `Cache-Control`. `max-age` is the lowest TTL in the reply; for a reply
with no answers, never above its SOA MINIMUM (RFC 8484 Section 5.1).

- **Answers:** `max(upstream TTL, MIN_CACHE_TTL_FLOOR)`, capped on a cache hit at the time the
  entry has left.
- **Negative answers (NXDOMAIN / NODATA):** the SOA TTL is raised to `MIN_NEGATIVE_TTL` (its
  MINIMUM too, for clients without DNSSEC).
- **Blocked replies:** `CLIENT_BLOCKED_CACHE_TTL_SECONDS`. A domain removed from a blocklist
  stays blocked on clients until this expires.
- **Errors:** `Cache-Control: no-store`.

### Background cache refresh (stale-while-revalidate)

When a cache hit has less than `CACHE_RENEW_PERCENT`% of its worker-side TTL remaining, the
cached response is returned immediately and a background re-query (via `ctx.waitUntil()`)
refreshes the edge cache using the normal cache-miss rules. Set `CACHE_RENEW_PERCENT = 0` to
disable.

### What is cached

- **Block:** returned and cached as soon as one upstream signals it.
- **Clean answer:** cached when every upstream answered and they agree on whether the name exists.
- **Every upstream failed:** SERVFAIL, never cached.

### Debug logging

| Variable | Default | Description |
|---|---|---|
| `DEBUG` | `"false"` | Set to `"true"` for verbose `console.log` output visible via `wrangler tail` |

> [!CAUTION]
> Keep `DEBUG = "false"` in production -- verbose logs include query details. Toggle it in the
> dashboard temporarily to diagnose issues without redeploying.

### Blocking modes

When an upstream signals that a domain is blocked, the proxy generates a local response in one
of four modes:

| `BLOCKING_MODE` | Description |
|---|---|
| `"null"` **(default)** | NOERROR with `A=0.0.0.0` / `AAAA=::` (Pi-hole NULL equivalent) |
| `"nxdomain"` | NXDOMAIN (rcode=3), empty answer, synthesized SOA in the authority section |
| `"nodata"` | NOERROR (rcode=0), empty answer, synthesized SOA in the authority section |
| `"refused"` | REFUSED (rcode=5) |

Blocked responses to EDNS clients carry Extended DNS Error 15 (Blocked) naming the blocking
upstream.

## Privacy

| Area | Behaviour |
|---|---|
| **Cloudflare Workers Logs** | Disabled via `[observability] enabled = false` in `wrangler.toml`. |
| **Verbose logging** | `DEBUG = "false"` by default; no query names or client details are logged. |
| **Query parameter forwarding** | None. JSON requests are sent upstream as wire queries. |
| **EDNS OPT processing** | Options handled per the privacy modes below; unknown options are stripped both ways. |
| **Query header** | Built by the worker; only the client's CD and AD bits are passed on. |
| **Client headers** | Upstream fetches send only `Accept` and `Content-Type` -- no client IP, `User-Agent`, or cookies. |
| **DNS transaction IDs** | Zeroed before upstream forwarding and caching (RFC 8484); restored only on the client's reply. |

### Configurable EDNS privacy modes

Set in `wrangler.toml [vars]`; all modes default to the most private option.

#### ECS -- EDNS Client Subnet (RFC 7871)

| `PRIVACY_ECS_MODE` | Behaviour |
|---|---|
| `"strip"` **(default)** | ECS removed from all forwarded queries and upstream responses. |
| `"forward"` | Client ECS forwarded if it is a public subnet; answers are cached per subnet. |
| `"substitute"` | ECS replaced with `PRIVACY_ECS_SUBNET` (e.g. the /24 of your public address) -- coarse geolocation without the client address. Use a public subnet; some upstreams refuse private ones. |

#### DNS Cookies (RFC 7873)

| `PRIVACY_COOKIES_MODE` | Behaviour |
|---|---|
| `"strip"` | All cookies removed from forwarded queries and responses. |
| `"reoriginate"` **(default)** | Client cookies never forwarded; the proxy manages its own per-upstream cookie (resets on cold start). |

#### EDNS(0) Padding (RFC 7830 / RFC 8467)

| `PRIVACY_UPSTREAM_PADDING` | Behaviour |
|---|---|
| `"true"` **(default)** | Upstream queries are padded to hide their size. |
| `"false"` | Upstream queries are not padded. |

A client that sends padding always gets a padded reply.

#### NSID -- Name Server Identifier (RFC 5001)

| `PRIVACY_NSID_MODE` | Behaviour |
|---|---|
| `"strip"` **(default)** | NSID removed from forwarded queries and upstream responses. |
| `"forward"` | NSID requests and response data passed through. |
| `"substitute"` | Proxy answers NSID itself with `PRIVACY_NSID_VALUE`; upstream identity stays hidden. |

> [!NOTE]
> Cloudflare itself still processes all traffic as the underlying platform. These measures
> reduce exposure to upstream resolvers, not Cloudflare infrastructure-level visibility.

## Supported client request formats

```
GET  /dns-query?name=example.com&type=A        Accept: application/dns-json
GET  /dns-query?name=muenchen.de&type=AAAA     Accept: application/dns-json   (IDN normalised)
GET  /dns-query?dns=<base64url>                Accept: application/dns-message
POST /dns-query                                Content-Type: application/dns-message
```

## Response headers

Clients receive only `Content-Type`, `Cache-Control`, `Vary` and CORS headers. The headers
below are added only when `DEBUG = "true"`, to keep responses small.

| Header (DEBUG only) | Example | Description |
|---|---|---|
| `X-Profile-Id` | `000000` | Profile ID used for this request |
| `X-Blocked` | `true` | Whether the response was classified as blocked |
| `X-Block-Signal` | `nxdomain_no_soa` | The block signal that matched (only on blocked responses) |
| `X-Blocking-Mode` | `null` | Blocking mode used (only on blocked responses) |
| `X-Upstream-Index` | `0` | Index of the upstream that provided the result |
| `X-All-Responded` | `true` | Whether all upstreams responded before the result was returned |
| `X-Client-Cache-TTL` | `1800` | The `Cache-Control: max-age` value |
| `X-Worker-Version` | `1.0.0` | Version of the deployed worker |

The edge-cache bookkeeping headers (`X-Worker-Cache-TTL`, `X-Cache-Inserted-At`) are internal and
never sent to clients: an insertion timestamp on a shared cache entry would reveal when another
client first looked the domain up.

## Error responses

| HTTP Status | Condition |
|---|---|
| `400` | Not a supported DoH request: bad `?dns=` base64url, a DNS message under 12 bytes, or an invalid JSON `?name=` / `?type=` |
| `405` | Method other than GET, POST, or OPTIONS |
| `413` | DNS message exceeds `MAX_DNS_MESSAGE_SIZE` (default 65535 bytes) |
| `415` | POST with wrong `Content-Type` (must be `application/dns-message`) |
| `200` + SERVFAIL DNS body | No upstream gave a usable answer |
| `200` + NOTIMP / BADVERS / FORMERR DNS body | Invalid wire query: unsupported opcode, EDNS version above 0, or malformed |
| `500` | Invalid `UPSTREAM_SERVERS`, or an internal error |

## URL path and profile routing

A path matching `/p-{6 hex chars}` selects that profile ID; any other path falls back to
`GENERAL_PROFILE_ID`. The ID is substituted into upstream URL templates containing
`{PROFILE_ID}` (e.g. NextDNS).

```
https://your-worker.example.com/p-000000/dns-query?name=example.com&type=A
```

## DNSSEC handling

- Every upstream query carries DO=1 (RFC 4035), so cached responses always contain the full
  DNSSEC record set.
- Cache keys are derived from the query name and type, so DO=0 and DO=1 clients share the
  same cache entry.
- Responses to non-DO clients have RRSIG/NSEC/DNSKEY/NSEC3 removed, unless the client asked
  for that type.
- The AD bit is sent only if the query set DO or AD (RFC 6840). JSON replies always report it.

## Standards compliance

- RFC 1035 - Domain Names - Implementation and Specification (DNS wire format)
- RFC 2308 - Negative Caching of DNS Queries (DNS NCACHE)
- RFC 2782 - A DNS RR for specifying the location of services (SRV)
- RFC 3225 - Indicating Resolver Support of DNSSEC (the DO bit)
- RFC 3596 - DNS Extensions to Support IP Version 6 (AAAA)
- RFC 4034 - Resource Records for the DNS Security Extensions
- RFC 4035 - Protocol Modifications for the DNS Security Extensions
- RFC 4343 - DNS Case-Insensitivity
- RFC 5001 - DNS Name Server Identifier (NSID) option
- RFC 5155 - DNSSEC Hashed Authenticated Denial of Existence (NSEC3)
- RFC 5452 - Measures for Making DNS More Resilient against Forged Answers (question matching)
- RFC 5891 / IDNA 2008 - Internationalized Domain Names
- RFC 6672 - DNAME Redirection in the DNS
- RFC 6840 - Clarifications and Implementation Notes for DNS Security (DNSSEC) (the AD bit)
- RFC 6891 - Extension Mechanisms for DNS (EDNS(0))
- RFC 7830 - The EDNS(0) Padding Option
- RFC 7871 - Client Subnet in DNS Queries (ECS)
- RFC 7873 - Domain Name System (DNS) Cookies
- RFC 8467 - Padding Policies for Extension Mechanisms for DNS (EDNS(0))
- RFC 8484 - DNS Queries over HTTPS
- RFC 8659 - DNS Certification Authority Authorization (CAA) Resource Record
- RFC 8906 - A Common Operational Problem in DNS Servers: Failure to Communicate (NOTIMP for unknown opcodes)
- RFC 8914 - Extended DNS Errors
- RFC 9460 - Service Binding via the DNS (SVCB and HTTPS)
- WHATWG URL Standard - IDN toASCII processing
- Google / Cloudflare JSON DoH API convention

## Deprecated settings

Only relevant when upgrading. These are ignored; delete them.

| Variable | Reason |
|---|---|
| `CLIENT_CACHE_TTL_SECONDS` | client TTLs are no longer capped |

## License

MIT License - Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (<https://jack-l.com>)

See [LICENSE](LICENSE) for the full license text.
