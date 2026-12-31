# SCaaS app: the node console

The SCaaS app (`scaas/clients/app/`) is a React + Vite single-page app for the operators of one or more `scaas-node`
instances: it logs in to a node's admin API and shows and changes what that API offers. It depends on no ERP. Status:
**SPECIFIED**; nothing of the app is built (the node's admin API and admin auth are specified in
[node/admin-auth](../node/admin-auth.md)).

**Changed 2026-12-30 (owner).** This document used to specify two halves, a dApp for subjects and the console. The
end-user dApp (the old screens 1 to 15) moved to scaas-app; this repository keeps the console, screens 16 to 26, which
keep their numbers. [Section 10](#moved) says where each rule of the dApp half went, and [section 11](#open) lists
what was not carried over and waits for the owner. The document as it stood is kept whole in
[history](../history/specs/2026-12-30-app-console-and-dapp.md). `clientkeys` stays the JavaScript reference for
signing bytes and vectors ([signers-clientkeys](signers-clientkeys.md)); the console imports none of it.

**Contents**

1. [Scope](#1-scope)
2. [Architecture](#2-architecture)
3. [Configuration](#3-configuration)
4. [Screens](#4-screens)
5. [The admin client](#5-the-admin-client)
6. [Security](#security)
7. [i18n](#7-i18n)
8. [Testing](#8-testing)
9. [Build and deploy](#9-build-and-deploy)
10. [The dApp half: where each rule went](#moved)
11. [Not carried over: open for the owner](#open)

## 1. Scope

<a id="scope"></a>

**Console** (login to one node's admin API, built-in users or OIDC): chains, tokens, lanes, namespaces, jobs, mesh
peers (SSRF-guarded), policy, gossip (peers, topics, announces, bans, trusted), DEX markets and homes, external-client
API keys, admin users, audit, and a metrics dashboard link.

**Deployment**: two modes from one build, a static SPA with a runtime `config.json`, or served by `scaas-node` on its
admin listener. English (default) and Vietnamese; dark and light themes.

Not in the console:

| Not here | Why, or where instead |
|---|---|
| Any account, key, signature or transaction of a subject; balances, transfers, wraps, the DEX order book, Zether, PQZ | the end-user client is scaas-app, over `scaas-sdk` ([section 10](#moved)) |
| Any operation of an anonymity pool | [CLI-TUI-0035](../decisions/CLI-TUI-0035.md), point 6 |
| A chain RPC call, a gateway call | the console reads and writes the admin API only; what a node knows of a chain it shows from there |
| Any ERP call | the node is independent of any ERP ([ARCH-POS-0005](../decisions/ARCH-POS-0005.md)) |
| A backend of its own; the job API (`/v1/jobs`, `/v1/events`) | a machine key would sit in the bundle ([NODE-ADM-0006](../node/admin-auth.md#NODE-ADM-0006)) |
| Admin API keys (`scaas_ak1.`) | the admin API has none |
| Offline/PWA, analytics, remote fonts, a Prometheus parser | [CLI-APP-0015](#CLI-APP-0015), [CLI-APP-0020](#CLI-APP-0020) |

## 2. Architecture

<a id="architecture"></a>

<a id="CLI-APP-0001"></a>**CLI-APP-0001** — **One SPA, one build.** Every route but the login needs a node session;
both deployment modes serve the identical `dist/`. Why: one artefact to test and pin. **Change (owner 2026-12-30):**
the rule read "one SPA, two halves, one build"; the dApp half, whose routes needed no login, is gone from this app.

<a id="CLI-APP-0003"></a>**CLI-APP-0003** — **The app has no server of its own and holds no secret.** It talks to
`scaas-node`'s admin API and to the configured OIDC issuers, and to nothing else. It never holds a job-API key, a
gateway `bearer`/`hmac` secret or an RPC provider key, and the config validator refuses a field that would carry one.
Why: machine credentials and admin credentials never cross
([NODE-ADM-0006](../node/admin-auth.md#NODE-ADM-0006)). **Change (owner 2026-12-30):** the dApp's two other peers, the
chain RPCs and the node's gateway, are no longer dialed by this app.

```mermaid
flowchart LR
    subgraph BR["browser (one origin)"]
        direction TB
        BOOT["boot"] --> SHELL["shell"]
        SHELL --> CON["console screens"]
    end
    BR -->|"Bearer /v1/admin/*"| ADM["admin listener<br/>(+ app files)"]
    BR -->|"code + PKCE"| IDP["OIDC issuer<br/>(config)"]
```

| Part | Detail |
|---|---|
| boot | URL guard (fetch/XHR/WebSocket) → frame check → config load + validate → React |
| shell | router(#), Query cache, store (sessions per node; memory) |
| console screens | admin client, auth (builtin or OIDC), role gating |

<a id="stack"></a><a id="CLI-APP-0002"></a>**CLI-APP-0002** — **Stack: React 19 + TypeScript strict + Vite; TanStack
Query for every remote read; no global state library; react-router 7 with hash routes.** A small
`useSyncExternalStore` store holds the in-memory sessions; routes are `#/…`. Why: server state dominates; hash routing
removes SPA-fallback rules from every host and from the node. Cost: deep links look like `/#/…`.

Libraries (the direct allowlist, [CLI-APP-0015](#CLI-APP-0015)):

| Purpose | Package |
|---|---|
| UI | `react`, `react-dom` 19; `tailwindcss` 4 + `@tailwindcss/vite`; shadcn/ui copied into `src/ui/` with `@radix-ui/*`, `class-variance-authority`, `clsx`, `tailwind-merge`, `lucide-react` |
| Build/test (dev) | `vite`, `@vitejs/plugin-react`, `typescript`, `vitest`, `@playwright/test`, `eslint`, `typescript-eslint` |
| Data, routing, i18n, OIDC | `@tanstack/react-query` 5, `react-router` 7, `i18next`, `react-i18next`, `oauth4webapi` |

No chain SDK, no `clientkeys`, no WASM and no worker: the console signs nothing. Package layout:

```
clients/app/
  package.json  package-lock.json  .npmrc (save-exact, ignore-scripts)  tsconfig.json  vite.config.ts  index.html
  budget.json  deps-allowlist.json (direct + transitive)  public/config.example.json
  scripts/ csp.mjs  budget.mjs  i18n-check.mjs  licenses.mjs  deps-gate.mjs
  src/
    boot.ts (URL guard, frame check, config)  main.tsx  routes.tsx
    config/ schema.ts  load.ts
    lib/ store.ts  url-guard.ts  text.ts (untrustedText)  errors.ts
    ui/ shadcn copies, theme.tsx
    locales/ en/*.json  vi/*.json
    node/ admin.ts  auth/{builtin,oidc}.ts  roles.ts
    features/ admin/{overview,chains,tokens,lanes,namespaces,jobs,peers,policy,gossip,markets,keys,users,audit}
  e2e/ playwright.config.ts  fixtures/{mock-node.mjs,mock-idp.mjs}  specs/*.spec.ts
```

## 3. Configuration

<a id="config"></a>

```jsonc
{
  "version": 1,
  "defaultLocale": "en",
  "metricsDashboardUrl": "https://grafana.example.com/d/scaas",
  "nodes": [
    { "id": "main", "label": "Main node",
      "admin": "https://node.example.com",                    // or "self" (node-served)
      "oidc": [ { "issuer": "https://auth.example.com",
                  "connectSrc": ["https://auth.example.com"] } ] }   // allowed issuers ∩ auth-modes (CLI-APP-0012)
  ]
}
```

**Validation** (`src/config/schema.ts`, no library). The app refuses to start, with an English + Vietnamese error
screen, on: an unknown `version`; a duplicate `id`; a URL that is not `https:` (dev builds allow
`http://localhost|127.0.0.1|[::1]`, and `"self"`/`location.origin` may be `http:` only when the page itself is `http:`
on those hosts); userinfo, a query string or a secret-looking path segment in a URL; a non-`https`
`nodes[].oidc[].issuer`; a field of the old dApp half (`chains`, `passkey`, `policy`, `documents`, a node's
`gateway`), so that a config written for the two-half app is not silently half-used. Other unknown fields warn.

<a id="static-mode"></a><a id="CLI-APP-0010"></a>**CLI-APP-0010** — **Static mode reads `./config.json` (same origin,
`no-store`), validates it and refuses to start on error; `config.json` is not signed.** Its integrity is the host's
integrity, so same-origin assets carry no SRI. `npm run csp` writes exact headers for the page; a boot-time frame
check stands in for `frame-ancestors` when headers are missing. Why: one build, every host. Cost: a host without
headers runs the weaker meta CSP.

## 4. Screens

<a id="screens"></a><a id="node-screens"></a>

The numbers are those of the two-half document; 1 to 15 were the dApp's and are not reused.

| # | Screen | Reads | Writes |
|---|---|---|---|
| 16 | Console login | `GET /v1/admin/auth-modes` ∩ config OIDC | built-in login; OIDC redirect |
| 17 | Overview | `/v1/admin/info`, `/me` | — |
| 18 | Chains, Tokens, Lanes | `/v1/admin/chains[/{key}]`, `…/tokens`, `…/lanes` | `PATCH` (hot vs restart labelled), state, breaker reset, fee_recipient, tokens, lanes (`409 LANE_BUSY`) |
| 19 | Namespaces, Jobs | `/v1/admin/namespaces`, `/v1/admin/jobs` | create/patch, job cancel |
| 20 | Peers, Policy | `/v1/admin/mesh/peers`, `…/policy` | CRUD; `url` + `allow_private` admin-only, pre-checked like the node's write-time guard (`https://`/`quic://` `host[:port]`, no userinfo/path/query/fragment, literal loopback/link-local/metadata/multicast refused, private ranges only with the per-peer toggle); pin 64 hex; `multiaddr`; state (operator) |
| 21 | Gossip | `/v1/admin/gossip`, `…/peers`, `…/announces`, `…/trusted` (sanitised text) | ban/unban (operator), trusted (admin) |
| 22 | DEX markets & homes | `/v1/admin/dex/markets`, `…/homes` | create/patch (`gossip`, `unbound`), state |
| 23 | API keys | `/v1/admin/keys` | create (secret shown once), rotate, revoke (`key_custodian`) |
| 24 | Users | `/v1/admin/users` | create, roles ⊆ caller, disable, reset; own password |
| 25 | Audit | `/v1/admin/audit?since=` (sanitised text) | — |
| 26 | Metrics | — | link to `metricsDashboardUrl` |

No screen builds, signs or sends a transaction, and none offers an operation of an anonymity pool
([CLI-TUI-0035](../decisions/CLI-TUI-0035.md)).

<a id="dex"></a><a id="CLI-APP-0021"></a>**CLI-APP-0021** — **The non-EVM DEX is "unavailable" until the node has
non-EVM venue books.** Owner decision (non-EVM DEX books after EVM). Screen 22 lists a market only for a chain whose
venue the node reports; for every other chain it says "unavailable". Why: only the EVM venue has a book. **Change
(owner 2026-12-30):** the order book's screens went with the dApp half; the rule now governs the console's list alone.

<a id="untrusted-text"></a><a id="CLI-APP-0027"></a>**CLI-APP-0027** — **Every string from a node or a chain passes
through `untrustedText(s, max)`.** Sources here: token `name`/`symbol` as the node reports them, gossip peer fields,
audit before/after, peer labels, error details. The function applies NFKC, strips Cc/Cf (bidi controls included), caps
length (symbol 16, name 64, other 256) and flags non-ASCII. No such string is rendered as a link; links go only to
`metricsDashboardUrl`. A secret is shown once (an API key's secret, cleared from memory when the dialog closes); the
clipboard is never read (`clipboard-read=()`). Why: the fields are written by other parties.

## 5. The admin client

<a id="node-clients"></a>

Admin API client (`src/node/admin.ts`): every admin route ([node/admin-auth](../node/admin-auth.md)) with
`Authorization: Bearer`, `credentials: "omit"`, `redirect: "error"`, a 15 s timeout; `401` ⇒ back to login; `403` ⇒
re-read `me`; `409`, `422` ⇒ shown inline; `429` ⇒ backoff; `503 IDP_UNAVAILABLE` ⇒ banner; `X-Request-Id` is shown
in error details; errors are mapped by code (`errors.node.<code>`), and no logic keys on free text. Built-in login:
`GET /v1/admin/auth-modes`; `POST /v1/admin/login` ⇒ `{token, expires_at, roles}` (the password field is cleared
immediately); refresh at `expires_at − 60 s` while the tab is visible (a refusal ⇒ login); `POST /v1/admin/logout`
(bumps `session_epoch` for every session of that user, and the UI says so), then clear the cache. Several nodes:
sessions are keyed by node id, and a token is never sent to another node.

<a id="admin-session"></a><a id="CLI-APP-0011"></a>**CLI-APP-0011** — **Admin tokens live in memory only, per node.**
`sessionStorage` holds only the OIDC `{issuer, code_verifier, state, nonce, returnRoute}` between redirect and
callback, deleted on callback or after 10 min. After a reload: re-login (built-in) or `prompt=none` (OIDC). Logout
clears that node's Query cache. Cost: built-in users retype the password after a reload.

<a id="oidc"></a><a id="CLI-APP-0012"></a>**CLI-APP-0012** — **OIDC is `oauth4webapi`, a public client with code + PKCE
S256.** `state` + `nonce`, RFC 9207 `iss` check; **allowed issuers = `auth-modes` ∩ `config.json` `nodes[].oidc`**, so
a hostile node cannot redirect users to an arbitrary IdP; `redirect_uri = origin + pathname`; renewal by refresh-token
rotation or full-page `prompt=none`, no iframes. Flow: (1) issuer = `auth-modes` ∩ `nodes[].oidc`; the discovery
`issuer` must match byte for byte and every endpoint origin must be in `connectSrc`; (2) write `{node, issuer,
verifier, state, nonce, returnRoute, created}` to `sessionStorage`, then redirect with `response_type=code`,
`client_id`, `redirect_uri`, `scope=openid` (plus `offline_access` when the IdP advertises refresh for public
clients), S256, `state`, `nonce`, and `audience`/`resource` per the node's audience; (3) callback: match `state` and
the stored `issuer`, check `iss` when sent, exchange the code, check the ID token `nonce`/`iss`/`aud`, keep the access
token for that node only, delete the entry, `replaceState` back to `returnRoute`, then `GET /v1/admin/me`; (4) logout
through `end_session_endpoint`. Why: no hand-rolled OAuth. Cost: IdPs without SPA refresh tokens bounce the page once
per token lifetime.

<a id="roles"></a><a id="CLI-APP-0017"></a>**CLI-APP-0017** — **Role gating in the app is UI only**: `viewer ⊂ operator
⊂ admin`, with `key_custodian` separate, read from `GET /v1/admin/me`; grants are ⊆ the caller's roles. The node
enforces roles ([NODE-ADM-0004](../node/admin-auth.md#NODE-ADM-0004)).

<a id="metrics"></a><a id="CLI-APP-0020"></a>**CLI-APP-0020** — **Metrics are a dashboard link**
(`metricsDashboardUrl`). Topics show mesh size and peers from `GET /v1/admin/gossip`; no Prometheus parsing
(`/metrics` is not CORS-enabled; the operations docs own the dashboard).

App serving on the admin listener is defined in [node/admin-auth](../node/admin-auth.md#NODE-ADM-0010).

## <a id="security"></a>6. Security

**Headers.** Node-served, on every app response:

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self';
  style-src-elem 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self';
  connect-src 'self' <origins of nodes[].admin, nodes[].oidc[].connectSrc, [app] extra_connect_src>;
  manifest-src 'self'; frame-src 'none'; worker-src 'none'; frame-ancestors 'none'; form-action 'none';
  base-uri 'none'; object-src 'none'; require-trusted-types-for 'script'; trusted-types 'none'
Cross-Origin-Opener-Policy: same-origin   Cross-Origin-Resource-Policy: same-origin   Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=(),
  publickey-credentials-get=(), publickey-credentials-create=()
```

- **What left with the dApp half:** `'wasm-unsafe-eval'`, the workers and their Trusted Types policy, the chain RPC
  and gateway origins in `connect-src`, and the two passkey permissions.
- **Styles.** `style-src-elem 'unsafe-inline'` exists because Radix `RemoveScroll` injects `<style>` elements
  (`react-style-singleton`); under Trusted Types that is of low value to an attacker.
- **Static mode.** The meta CSP is the same with `connect-src 'self' https:` (dev builds add localhost) and no
  `frame-ancestors`.
- **Frame check.** `boot.ts` runs `if (window.top !== window.self)` before mounting and renders only a warning.
- **Playwright.** Every suite fails on any `securitypolicyviolation` event.

**No secrets in the bundle.** No job-API key, gateway secret, RPC key or OIDC secret in source, `VITE_*` or config; CI
greps `dist/` for `scaas_s1.`, `X-Scaas-Key`, the anvil default keys, and 64-hex strings not in the public-constant
list; tokens stay in memory and `Authorization` is stripped from error reports.

<a id="supply-chain"></a><a id="CLI-APP-0015"></a>**CLI-APP-0015** — **Pinned supply chain and one dev flag.** Exact
pins, a committed lockfile, `npm ci --ignore-scripts`, a **direct and transitive** allowlist (`deps-allowlist.json`;
`scripts/deps-gate.mjs` fails CI on any lockfile package outside it and on a total count above the recorded number),
no runtime CDN, no analytics; CI also runs `npm audit signatures` and `npm audit --omit=dev --audit-level=high`;
`scripts/licenses.mjs` allows MIT, Apache-2.0, BSD and ISC; lockfile changes only in dependency-update PRs. **One dev
flag**: `import.meta.env.DEV`; dev code (mock hooks) is imported only behind it; a `--mode development` build refuses
to start unless `location.hostname ∈ {localhost, 127.0.0.1, ::1}` and shows a permanent banner. Why: every dependency
runs with an admin session in reach. Cost: upgrades are deliberate.

<a id="network-allowlist"></a><a id="CLI-APP-0019"></a>**CLI-APP-0019** — **The app dials only allowlisted origins.**
`config.json`'s admin URLs and the pinned OIDC origins only. DEX homes learned from `/v1/admin/dex/homes` and peer
URLs typed in the console are validated and shown, **never** fetched by the browser. `boot.ts` installs the guard
before anything else loads, by wrapping `globalThis.fetch`, `XMLHttpRequest.prototype.open` and `WebSocket`: the
origin must be in config origins ∪ `nodes[].oidc[].connectSrc`; `fetch` is forced to `redirect: "error"` and
`credentials: "omit"`; `wss:`/`ws:` are refused; anything else throws `UrlRefused`, logged as such. End-to-end suites
assert zero requests to unlisted origins. Why: network-learned URLs are attacker-chosen.

## 7. i18n

<a id="i18n"></a><a id="CLI-APP-0016"></a>**CLI-APP-0016** — **English is the default and every string has a Vietnamese
translation.** react-i18next. Owner decision. Files `src/locales/{en,vi}/{common,admin,errors}.json`, English bundled,
Vietnamese loaded on demand. No detector library: the saved choice (`localStorage`), then `config.defaultLocale`,
then `en`. Keys are stable identifiers; plurals use `_one`/`_other` (Vietnamese uses `_other` only). Error keys:
`errors.node.<CODE>`. CI (`scripts/i18n-check.mjs`): the same key set in both languages, no unused keys, no hard-coded
JSX text (lint); every change writes its translated strings, and a release pass reviews them. **Change (owner
2026-12-30):** the side-by-side rule for risk disclosures served the dApp's disclosures only; the console has none.

## 8. Testing

<a id="testing"></a>

Unit (Vitest, no network):

| Area | Method |
|---|---|
| Config | every validation refusal, the old dApp fields among them |
| Guard, text, CSP | URL guard refusals (redirect, credentials, ws); `untrustedText` (bidi, ZW, NFKC, caps) |
| Auth | built-in refresh; OIDC against `mock-idp.mjs` (issuer pinning, RFC 9207, state/nonce); a `Storage` spy proves only the OIDC entry is written |
| Roles | route × role tables |

End to end (Playwright, Chromium):

| Suite | Against | Covers |
|---|---|---|
| `console` | `mock-node.mjs` + `mock-idp.mjs`; a real node once its admin API exists | login flows, roles, secret shown once, peer URL checks, 409/422, zero requests to unlisted origins |
| `node-served` | `scaas-node` with `[app]` | header bytes **and** behaviour (no CSP violations), same-origin console |

A keyboard-only pass covers login and one write of each screen. A test asserts that no route, string or import of the
dApp half is in `dist/` (no chain SDK, no `clientkeys`, no WASM, no worker).

## 9. Build and deploy

<a id="deploy"></a>

**Static SPA.** (1) `npm ci --ignore-scripts && npm run build` produces `dist/`. (2) The operator adds `config.json`
and serves the headers from `npm run csp -- config.json`. (3) Caching: `config.json` `no-store`, hashed assets
`immutable`, `index.html` `no-cache`. No rewrites are needed (hash routing).

**Served by `scaas-node`** ([NODE-ADM-0010](../node/admin-auth.md#NODE-ADM-0010),
[NODE-ADM-0011](../node/admin-auth.md#NODE-ADM-0011)): only on the **admin listener**, never on the gateway, job-API
or mesh listeners; `nodes[].admin = "self"` (same origin removes admin CORS; the job API stays browser-unreachable;
the admin listener needs TLS in front unless reached on `localhost`):

```toml
[app]
enabled = false
dir = "/opt/scaas/app"                   # built dist/; not writable by the service user
config = "/etc/scaas/app-config.json"    # served at /config.json; validated at start
extra_connect_src = []
```

**Loopback operation.** With the default loopback `admin_bind`, operators tunnel to `localhost`; `"self"` resolves to
`http://localhost:<port>`, which the config validator allows.

**CI job `app`** (paths `clients/app/**`): (1) `npm ci --ignore-scripts`; (2) `tsc --noEmit`, `eslint`, `vitest`; (3)
`vite build`, then `budget.mjs`, `deps-gate.mjs`, `i18n-check.mjs` and the dist secret/dev grep; (4) Playwright
`console`. Heavy steps never run in parallel with the node's `cargo` jobs on the self-hosted box.

**Performance budget.** `budget.json` starts from a measured build plus 15 %; CI fails above the budget, and the
release pass ratchets it to the measured size + 10 %. Starting caps: shell ≤ 200 kB; console ≤ 120 kB; Vietnamese
strings ≤ 40 kB.

Build order (dependencies, not schedule): the skeleton (Vite/React/TS/Tailwind/shadcn, theme, router, i18n, config
validator, store, URL guard, frame check, `untrustedText`, deps gate, CI job) → the node's admin API and app serving →
login and roles → the screens 17 to 26 → the mesh and gossip screens.

## <a id="moved"></a>10. The dApp half: where each rule went

Ruled by the owner on 2026-12-30: the end-user dApp moves to scaas-app, whose keys are the user profile's and whose
every signature is the SDK's. Its plan `docs/plans/2026-11-27-scaas-app-tauri.md` holds the overlap table, screen by
screen, and its task T18; "contract" below is its view-model contract. A rule id is never used again. What stands in
code today is not retired by this table: the code's own rule is named.

| The rule said | Now |
|---|---|
| one adapter interface in the app, one implementation per family | withdrawn. scaas-app has no adapter of its own: the families are the SDK's. `clientkeys`' encoders `fam/*` stand, under [CLI-SGN-0027](signers-clientkeys.md#CLI-SGN-0027) |
| the app builds every byte it asks anyone to sign; the review is decoded from those bytes | superseded by [CLI-SDK-0008](scaas-sdk.md#CLI-SDK-0008) and, for `clientkeys`, [CLI-SGN-0027](signers-clientkeys.md#CLI-SGN-0027) |
| two submission paths, the gateway or self-paid | superseded by [CLI-SDK-0009](scaas-sdk.md#CLI-SDK-0009) |
| intent status is chain truth | superseded by [CLI-SDK-0018](scaas-sdk.md#CLI-SDK-0018) |
| the signing review is rendered from the decoded bytes | superseded by [CLI-SDK-0008](scaas-sdk.md#CLI-SDK-0008) and [CLI-SDK-0035](../decisions/CLI-SDK-0035.md) |
| Zether runs in one session worker | withdrawn. scaas-app: every proof, derivation and scan in a dedicated worker that holds the SDK (plan task WT3) |
| passkeys are origin-bound; backup counting de-duplicates across origins ([CLI-APP-0014](scaas-sdk.md#CLI-APP-0014)) | **moved, still current:** to the SDK's document, where `SdkConfig.rp_id` stands in code. Its find-my-account flow is scaas-app's (T18) |
| chain identity and token metadata are verified, not trusted | superseded by [CLI-RPC-0003](scaas-rpc.md#CLI-RPC-0003) and [CLI-SDK-0015](scaas-sdk.md#CLI-SDK-0015) |
| `approve` only on outside tokens, spenders allowlisted | withdrawn. scaas-app: wrap and DEX entries of the contract (§12.4, §12.10), each the SDK's call with its review. [CLI-SGN-0036](signers-clientkeys.md#CLI-SGN-0036) stands |
| keys run in a dedicated key worker ([CLI-APP-0024](scaas-sdk.md#CLI-APP-0024)) | **moved, still current:** to the SDK's document; it binds every browser client that holds keys. scaas-app: the secret stays in the worker that holds the SDK (WT3) |
| the account model follows the Universal Account design | withdrawn. scaas-app: user profiles and accounts (contract §12.2, §12.3); the passkey and recoverable-account flows and the minimal approvers are T18. [CLI-SGN-0015](signers-clientkeys.md#CLI-SGN-0015) stands |
| token kinds are decoded from `versionOf(token)` | withdrawn. scaas-app: listed and unlisted tokens (contract §5.2), the catalogue browser T18. The kinds' values stand in [CTR-TOK-0021](../contracts/token-wrappers.md#CTR-TOK-0021) |
| confidential balances: the app is a layer that reads the chain | superseded by [CLI-SDK-0010](scaas-sdk.md#CLI-SDK-0010) |
| three display rules that had no id: the burn button and supply caps, a PQZ token in `OFFCHAIN` mode, the two warnings of the PQZ key classes: what a client shows before a holder signs | **moved, unchanged:** [scaas-sdk.md](scaas-sdk.md#client-display-rules), for every client that shows a token |

Each row is one rule id of this document, in the order of the ids. The [decision register](../decisions.md) holds every retired id with its status and its successor, and the entry of this document's first rule lists them together; a retired id is cited nowhere else.

## <a id="open"></a>11. Not carried over: open for the owner

scaas-app does not take these from the dApp half. Nothing is decided here; each waits for the owner's word.

<a id="signers"></a><a id="CLI-APP-0006"></a>**CLI-APP-0006** — **App signers** (open since 2026-12-30). The rule
listed the dApp's signers: the `clientkeys` passkey, the seed vault, UA keys, extension wallets and a dev key.
scaas-app signs through the SDK with the user profile's keys only.

<a id="contract-roles"></a><a id="CLI-APP-0018"></a>**CLI-APP-0018** — **Contract-held roles get calldata, not
transactions** (open since 2026-12-30). The rule emitted a rate operation as Safe Transaction Builder JSON or
`MultiSig.sol` submit data for a contract holder.

1. **Extension-wallet signers** (EIP-6963, the Wallet Standard, AIP-62, Keplr and Leap, Freighter, the GRAM JS bridge;
   CLI-APP-0006): no client of ours signs through one once the dApp is gone. `clientkeys` holds no `wallets/` code.
2. **`clientkeys`' family encoders as a signing path of an app** (`fam/*`, the seed and passkey signers): the code
   stands and stays the JS reference for vectors; no app of ours would call it to sign.
3. **Safe JSON export** for a contract-held role (CLI-APP-0018): scaas-app has the SDK's review and signature in its
   place, which serves no contract holder.
4. **DEX cancel-all**: the SDK's `cancel_all` stands in code; scaas-app offers no screen for it (no signature without
   a review).
5. **Depth polling** (the old market screen read `depth` every 2 s while visible): the SDK's `depth` read stands;
   scaas-app reads on the user's request.
