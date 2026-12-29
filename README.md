# dnsieve-cfw

A lightweight Cloudflare Worker that acts as a DNS-over-HTTPS (DoH) multi-upstream proxy with
built-in blocking detection, per-profile routing, and dual-layer caching.

> [!NOTE]
> A Go implementation with better performance and additional capabilities is available at
> <https://github.com/secu-tools/dnsieve>. Prefer it for higher throughput or self-hosted
> deployment outside Cloudflare Workers.

<div align="center">

Watch how the two versions differ:

[<img src="docs/images/compare-video.png" alt="Watch the DNSieve and dnsieve-cfw comparison video on YouTube" width="560">](https://youtu.be/Nznuswi8Mv8)

</div>

If you hit a problem, open a report in the [Issues](../../issues) section with the app version
and commit sha, steps to reproduce, and a screenshot when possible.

## Script Privacy

The app communicates only with the upstream servers you configure. No telemetry, no
callbacks, no surprises. Feel free to read through the code to verify.

## What it does

dnsieve-cfw receives DoH queries from DNS clients (browsers, dnscrypt-proxy, system resolvers)
and fans them out concurrently to multiple upstream DNS providers (DoH or DoT). It:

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
| IDN / Unicode domains | JSON `?name=` normalised to Punycode; a Unicode name IDNA 2008 does not allow, such as an emoji, gets HTTP 400 |
| JSON names | Replies keep the client's upper and lower case and end names with a dot; special characters are written `\.`, `\\` or `\DDD`, in `?name=` too |
| JSON types | `?type=` takes a name, a number or `TYPEnnn` |
| JSON record data | Zone file text, as each type's RFC defines it; other types as `\# <length> <hex>` (RFC 3597) |
| Multi-upstream fan-out | All upstreams queried concurrently; best result selected by priority |
| Upstream groups | Several DoH and DoT servers per upstream, picked by strategy: `fastest`, `adaptive`, `failover`, `round_robin`, `random` |
| Server health | Failing servers skipped for a while; a slow server gets a second one asked alongside it |
| Block detection | Per-upstream [block signals](#block-signals) |
| Configurable blocking mode | Local block responses in `null`, `nxdomain`, `nodata`, or `refused` mode |
| Early block return | Replies as soon as one upstream confirms a block |
| Whole-name blocks | A blocked A, AAAA or HTTPS lookup blocks every record type of the name |
| EDE for blocked domains | Optional Extended DNS Error (15, 16 or 17) naming the blocking upstream |
| Local zones | Special-use names (`localhost`, `invalid`, `home.arpa`, reverse private ranges, ...) answered locally |
| Minimal ANY | ANY queries answered with one HINFO record (RFC 8482) |
| Response scrubbing | Records that do not belong to the question are removed from replies |
| Serve-stale | Expired answers served when the upstreams fail or are slow (RFC 8767) |
| DNSSEC preference | Signed upstream responses (AD flag or RRSIG) preferred over unsigned ones |
| Upstream reply validation | Failed, truncated, malformed or mismatched replies are skipped; SERVFAIL when all fail |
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

### Option 1 - Deploy button

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/secu-tools/dnsieve-cfw)

You need a Cloudflare account and a GitHub or GitLab account. Cloudflare copies this project
to a new repository in your account, then builds and deploys it. The default settings work as
they are; to change them, edit `wrangler.toml` in your new repository
(see [Configuration](#configuration)).

The new repository is a copy, not a fork, so it has no **Sync fork** button for later
versions. If you want that, use option 2.

### Option 2 - Fork and Cloudflare Builds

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

### Option 3 - Wrangler CLI (manual / CI)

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
| `UPSTREAM_TIMEOUT_MS` | `"2000"` | Per-upstream timeout; timed-out upstreams count as failed |
| `MAX_DNS_MESSAGE_SIZE` | `"65535"` | Maximum accepted DNS message size in bytes (larger requests get HTTP 413) |

### Upstream servers

Default value in `wrangler.toml` (the same list is built in and used when `UPSTREAM_SERVERS`
is unset or blank):
```toml
UPSTREAM_SERVERS = '''[
  {"name": "Quad9",
   "address": "https://dns.quad9.net/dns-query",
   "block_signals": ["ede:15", "ede:16", "ede:17", "nxdomain_no_soa"]},
  {"name": "Cloudflare Security",
   "address": "https://security.cloudflare-dns.com/dns-query",
   "block_signals": ["ede:15", "ede:16", "ede:17", "null_ip", "refused"]}
]'''
```

- The defaults are two public filtering resolvers over DoH; no account needed.
- Upstreams are queried **in parallel**; results are selected in **priority order** (index 0
  first). A block from any upstream wins.
- To override via the dashboard, set `UPSTREAM_SERVERS` to a JSON array string. An invalid
  value makes every request fail with HTTP 500 (the log says why).

An upstream is an `https://` URL or an object with these keys:

| Key | Description |
|---|---|
| `address` | A DoH URL (`https://` only), or a DoT `host[:port]` (port 853 by default) |
| `protocol` | `"doh"` (default) or `"dot"` |
| `name` | Shown to clients as `{source}` in the [EDE text](#blocking-modes) instead of the address (up to 64 bytes) |
| `block_signals` | Which replies count as a block; see [Block signals](#block-signals) |
| `servers` | Instead of `address` and `protocol`: up to 16 `{"address", "protocol"}` servers of one provider, DoH and DoT mixed (a group) |
| `strategy` | For a group: which of its servers to ask; see [Strategies](#strategies) |

`{PROFILE_ID}` in an address is replaced with the request's profile ID. Give such an upstream
a `name`, so the ID is not shown to clients. For NextDNS, add this as the first entry:
`{"name": "NextDNS", "address": "https://dns.nextdns.io/{PROFILE_ID}", "block_signals": ["ede:15", "ede:16", "ede:17", "null_ip"]}`

Upstream certificates are always verified, and redirects are not followed.

#### DoT

DoT works, but the default uses DoH only (dnsieve's default lists both): a Worker opens a new
connection for every DoT query, while DoH reuses connections, so DoH is faster. A Worker also
cannot reach Cloudflare's own IP ranges over TCP, so Cloudflare DoT servers such as
`1.1.1.1:853` never answer. To add Quad9's DoT server, replace the Quad9 entry with a group:
```json
{"name": "Quad9", "strategy": "fastest",
 "block_signals": ["ede:15", "ede:16", "ede:17", "nxdomain_no_soa"],
 "servers": [
   {"address": "https://dns.quad9.net/dns-query", "protocol": "doh"},
   {"address": "dns.quad9.net:853", "protocol": "dot"}
 ]}
```

#### Strategies

Which servers of a group are asked for each query:

| `strategy` | Servers asked |
|---|---|
| `"fastest"` **(default)** | All at once; the first usable answer wins |
| `"adaptive"` | The fastest one so far, and now and then a second one |
| `"failover"` | The first one in the listed order |
| `"round_robin"` | Each in turn |
| `"random"` | One at random |

Only healthy servers are asked: a server that keeps failing is skipped for a while (up to
5 minutes). When one server is asked and it is slow, the next one is asked alongside it.
Each Worker instance tracks server health on its own.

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
| `WORKER_CACHE_TTL_SECONDS` | `"1800"` | Minimum time an answer is kept in the edge cache, also one with a TTL of 0. `0` = no minimum, and an answer with a TTL of 0 is not cached |
| `WORKER_BLOCKED_CACHE_TTL_SECONDS` | `"86400"` | How long a blocked reply is kept in the edge cache. `0` = not cached |
| `CACHE_RENEW_PERCENT` | `"10"` | Remaining-lifetime percentage that triggers a background refresh (`0` = off) |

An answer is kept in the edge cache for its lowest record TTL, at most 7 days, but at least
`WORKER_CACHE_TTL_SECONDS`. The SOA of a negative answer counts for at most its MINIMUM
(RFC 2308 Section 5), and the `Age` of a DoH reply is taken off every TTL (RFC 8484 Section 5.1).

TTLs are set on each record in the response body, since OS-level DoH clients (such as
iOS/macOS) ignore `Cache-Control`. `max-age` is the lowest TTL in the reply; for a reply
with no answers, never above its SOA MINIMUM (RFC 8484 Section 5.1).

- **Answers:** `max(upstream TTL, MIN_CACHE_TTL_FLOOR)`.
- **Unconfirmed answers** (an upstream failed, or they disagree on whether the name exists):
  `min(upstream TTL, STALE_TTL)`, with no minimum. They are not cached at the edge.
- **Cache hits:** `max(min(upstream TTL, max(1, seconds left)), MIN_CACHE_TTL_FLOOR)`. An upstream
  TTL of 0 stays 0 without a floor, and `MIN_CACHE_TTL_FLOOR` can outlast the entry.
- **Negative answers (NXDOMAIN / NODATA):** the SOA TTL is raised to `MIN_NEGATIVE_TTL` (its
  MINIMUM too, for clients without DNSSEC).
- **Blocked replies:** `CLIENT_BLOCKED_CACHE_TTL_SECONDS`. A domain removed from a blocklist
  stays blocked on clients until this expires.
- **Errors:** `Cache-Control: no-store`.

### Background cache refresh (stale-while-revalidate)

When a cache hit has less than `CACHE_RENEW_PERCENT`% of its worker-side TTL remaining, the
cached response is returned immediately and a background re-query (via `ctx.waitUntil()`)
refreshes the edge cache using the normal cache-miss rules. One that did not update the cache
is not repeated for `STALE_RECHECK` seconds. Set `CACHE_RENEW_PERCENT = 0` to disable.

### What is cached

- **Block:** returned and cached as soon as one upstream signals it, whenever it arrives and
  whether or not the others answered.
- **Clean answer:** cached when every upstream answered and they agree on whether the name exists.
- **Every upstream failed:** the stale answer if there is one (see below), else SERVFAIL. The
  same query is not sent again for `FAILURE_TTL` seconds, doubling with each failure in a row up
  to `STALE_RECHECK` (RFC 9520). Failures are kept per worker instance and never in the edge cache.
- **Local zone and minimal ANY answers:** built locally, never cached.

### Serve-stale (RFC 8767) and failed lookups (RFC 9520)

When the upstreams fail, an expired answer from the cache is served instead of SERVFAIL.

| Variable | Default | Description |
|---|---|---|
| `SERVE_STALE` | `"true"` | Serve expired answers when the upstreams fail or are slow |
| `STALE_MAX_AGE` | `"86400"` | Seconds an answer is kept after it expires (1 to 604800) |
| `STALE_TTL` | `"30"` | TTL of the records in a stale answer (1 to 3600). Also the highest TTL of an unconfirmed answer (see [Cache TTLs](#cache-ttls)) |
| `STALE_RECHECK` | `"30"` | After a failed lookup, seconds to keep serving the stale answer before asking again (1 to 300). Also the wait before an unsuccessful background refresh is repeated |
| `FAILURE_TTL` | `"2"` | Seconds a lookup no upstream answered is not repeated (1 to 300); doubles with each failure in a row, up to `STALE_RECHECK` |
| `STALE_CLIENT_TIMEOUT_MS` | `"1800"` | Serve the stale answer if the upstreams take longer than this; the lookup still finishes and updates the cache. `0` = only on failure. Ignored unless below `UPSTREAM_TIMEOUT_MS` |

A stale answer carries Extended DNS Error 3 (Stale Answer), or 19 for NXDOMAIN. A blocked
name stays blocked. An answer with a TTL of 0 is never served stale.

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
| `"null"` **(default)** | NOERROR with `A=BLOCKING_IPV4` / `AAAA=BLOCKING_IPV6`; other types get NODATA with a synthesized SOA |
| `"nxdomain"` | NXDOMAIN (rcode=3), empty answer, synthesized SOA in the authority section |
| `"nodata"` | NOERROR (rcode=0), empty answer, synthesized SOA in the authority section |
| `"refused"` | REFUSED (rcode=5) |

| Variable | Default | Description |
|---|---|---|
| `BLOCKING_IPV4` | `"0.0.0.0"` | The A answer in null mode |
| `BLOCKING_IPV6` | `"::"` | The AAAA answer in null mode |
| `BLOCKING_EDE_CODE` | `"0"` | Extended DNS Error added to blocked replies: `0` (none), `15` (Blocked), `16` (Censored) or `17` (Filtered) |
| `BLOCKING_EDE_TEXT` | `"Blocked ({source})"` | Its text (up to 128 bytes); `{source}` is the blocking upstream's `name`, else its address |
| `BLOCK_ALL_TYPES` | `"true"` | When a name's A, AAAA or HTTPS record is blocked, block every record type of that name |

### Locally answered queries

| Variable | Default | Description |
|---|---|---|
| `LOCAL_ZONES_ENABLED` | `"true"` | Answer special-use names locally (see below) |
| `LOCAL_ZONES_EXCLUDE` | `"[]"` | JSON array of local zones to send upstream instead, e.g. `["home.arpa"]` |
| `ANY_QUERIES` | `"minimal"` | `"minimal"`: answer ANY queries with one small record (RFC 8482); `"forward"`: ask the upstreams. dnsieve's `"minimal_udp"` forwards here, as DoH is not UDP |
| `ANY_TTL` | `"3600"` | TTL of that minimal ANY answer |
| `SCRUB_RESPONSES` | `"true"` | Remove records from upstream replies that do not belong to the question |

Local zones are the special-use names that should never reach the internet (RFC 6761,
RFC 6303), the same list as dnsieve: `localhost` gets loopback addresses; `invalid`, `test`,
`local` and `onion` get NXDOMAIN; `home.arpa`, `service.arpa`, `resolver.arpa` and the
reverse zones of private address ranges get empty answers.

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

An NSID is sent only to clients that request it.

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
| `X-Block-Source` | `Quad9` | The blocking upstream's name or address (only on blocked responses) |
| `X-Stale` | `true` | The answer was served stale (RFC 8767) |
| `X-Local` | `true` | The answer was built locally (local zone or minimal ANY) |
| `X-Blocking-Mode` | `null` | Blocking mode used (only on blocked responses) |
| `X-Upstream-Index` | `0` | Index of the upstream that provided the result |
| `X-All-Responded` | `true` | Whether all upstreams responded before the result was returned |
| `X-Cacheable` | `false` | The answer is unconfirmed and was not cached (only on such answers) |
| `X-Client-Cache-TTL` | `1800` | The `Cache-Control: max-age` value |
| `X-Worker-Version` | `1.0.0` | Version of the deployed worker |

The edge-cache bookkeeping headers (`X-Worker-Cache-TTL`, `X-Worker-Stale-TTL`, `X-Cache-Inserted-At`) are internal and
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
| `200` + NOTIMP / BADVERS / FORMERR DNS body | Invalid wire query: unsupported opcode, EDNS version above 0, malformed, or more than 8 records after the question |
| `500` | An invalid setting (such as `UPSTREAM_SERVERS`), or an internal error |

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
- RFC 3597 - Handling of Unknown DNS Resource Record (RR) Types
- RFC 4034 - Resource Records for the DNS Security Extensions
- RFC 4035 - Protocol Modifications for the DNS Security Extensions
- RFC 4343 - DNS Case-Insensitivity
- RFC 5001 - DNS Name Server Identifier (NSID) option
- RFC 5155 - DNSSEC Hashed Authenticated Denial of Existence (NSEC3)
- RFC 5452 - Measures for Making DNS More Resilient against Forged Answers (question matching)
- RFC 5891, 5892, 5893 / IDNA 2008 - Internationalized Domain Names
- RFC 6303 - Locally Served DNS Zones
- RFC 6672 - DNAME Redirection in the DNS
- RFC 6761 - Special-Use Domain Names
- RFC 6762 - Multicast DNS (`local`)
- RFC 6840 - Clarifications and Implementation Notes for DNS Security (DNSSEC) (the AD bit)
- RFC 6891 - Extension Mechanisms for DNS (EDNS(0))
- RFC 7686 - The ".onion" Special-Use Domain Name
- RFC 7766 - DNS Transport over TCP
- RFC 7830 - The EDNS(0) Padding Option
- RFC 7858 - DNS over Transport Layer Security (DoT)
- RFC 7871 - Client Subnet in DNS Queries (ECS)
- RFC 7873 - Domain Name System (DNS) Cookies
- RFC 8375 - Special-Use Domain 'home.arpa.'
- RFC 8467 - Padding Policies for Extension Mechanisms for DNS (EDNS(0))
- RFC 8482 - Providing Minimal-Sized Responses to DNS Queries That Have QTYPE=ANY
- RFC 8484 - DNS Queries over HTTPS
- RFC 8659 - DNS Certification Authority Authorization (CAA) Resource Record
- RFC 8767 - Serving Stale Data to Improve DNS Resiliency
- RFC 8906 - A Common Operational Problem in DNS Servers: Failure to Communicate (NOTIMP for unknown opcodes)
- RFC 8914 - Extended DNS Errors
- RFC 9460 - Service Binding via the DNS (SVCB and HTTPS)
- RFC 9520 - Negative Caching of DNS Resolution Failures
- RFC 9462 - Discovery of Designated Resolvers (`resolver.arpa`)
- RFC 9665 - Service Registration Protocol for DNS-Based Service Discovery (`service.arpa`)
- WHATWG URL Standard - IDN toASCII processing
- Google / Cloudflare JSON DoH API convention

## Deprecated settings

Only relevant when upgrading. These are ignored; delete them.

| Variable | Reason |
|---|---|
| `CLIENT_CACHE_TTL_SECONDS` | client TTLs are no longer capped |
| `MIN_WAIT_MS` | a block ends the wait whenever it arrives |

## License

MIT License - Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (<https://jack-l.com>)

See [LICENSE](LICENSE) for the full license text.
