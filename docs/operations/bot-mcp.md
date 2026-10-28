# Read-only bot access

Keep the existing mailbox host, content connector and human mail client unchanged.
This optional MCP resource server adds Maildesk route and delivery
evidence alongside that workflow. It does not search or retain mail, supply a
composer, send messages, or change bot routines and email triggers.

`workers/mail-mcp/src/index.ts` uses the official MCP SDK and Streamable HTTP.
The closed build includes `generated/mail-workers/mail-mcp/`. The separate
`wrangler.mail-mcp.toml` example stays disabled, with no public route, Email,
Queue, relay-spool or schedule binding. A source build is not a deployment or a
live bot connection.

## Tools and authorization

| Tool | Required scope | Result |
| --- | --- | --- |
| `list_authorized_routes` | `maildesk.routes.read` | At most 32 public route descriptors; policy/principal-bound pagination |
| `get_delivery_status` | `maildesk.status.read` | One assigned route's existing body-free projection, including freshness, provider outcomes and independent proof state |

The default `resource_jwt` profile authenticates a signed OAuth access token. Issuer, resource
audience, RS256, `typ=at+jwt`, issued-at, expiry and scope are verified; the
maximum accepted token age is one hour. The operator is selected by an exact
operator-owned `(subject, client_id)` binding, never by tool arguments or a
token's email claim. The issuer must issue these resource-bound access tokens;
an OIDC ID token or browser Access assertion is not interchangeable with them.

Configure the trusted issuer and its same-origin JWKS URL, the exact HTTPS
resource URL ending in `/mcp`, and `MAILDESK_MCP_BINDINGS_JSON`. A documentation
example binding is:

```json
[{"subject":"operator-subject","client_id":"approved-mcp-client","operator":"operator@example.net"}]
```

In this profile the issuer owns user login, consent, client registration, PKCE,
refresh and revocation. Maildesk supplies the resource server. No real issuer,
client registration or account grant is configured by
the example. Revocation requirements must be qualified: JWT validation is not
per-request token introspection. Disabling MCP or removing a binding blocks
subsequent requests once that configuration is effective; expiry is also
enforced. Do not grant a bot an account-wide Cloudflare credential.

Tool discovery exposes only granted scopes. Each data call reloads the exact
D1-selected immutable policy and verifies complete Rust/D1 inventory parity.
Only routes whose canonical operator set contains the bound operator are
visible. Sink routes with no operator grant no implicit access. Body-free
organization dashboard access is not a message or route grant for this server.
Unknown and unassigned route IDs share one denial. Private operators, message
content, raw object keys, relay tokens, signatures and activation IDs are absent
from results. No caller-supplied SQL, mailbox or public send identity is accepted.

Status reads reuse `readRouteStatusProjection`, including policy/generation,
schema, time and expiry checks. Stale facts stay marked stale; malformed or
missing projections stay unknown. A read never calls the status refresher.
Provider acceptance is not inbox receipt, and a next-action suggestion does not
execute recovery. Policy and recipient changes during a status read withhold the
result. Pagination is a bounded query aid, not an atomic snapshot or authority.

Requests have a 64 KiB body limit and five-second deadline. Late read completion
cannot return a result after the deadline. Finite response bodies, including
legacy SSE replies, complete inside that deadline; token expiry is rechecked
before the response is released. Underlying D1 reads cannot be
cancelled individually; there is no write/send to reconcile. Host and Origin
checks use the configured resource, response caching is disabled, and errors
omit provider/SQL details. Normal provider/rate limits still need a pilot plan.

## Local qualification

```bash
bun test ./tests/workers/mail-mcp.test.ts ./tests/workers/mail-mcp-oauth.test.ts
bun run build:mail-workers
bun run typecheck:workers
```

Tests drive the real SDK client and Streamable HTTP transport through the
production fetch handler in process, with fixture-signed tokens, isolated SQLite
and mock policy storage. They cover legacy and automatic protocol negotiation,
discovery/invocation, cross-user denial, strict inputs, scope isolation, policy
drift, stale/generation-fenced status, unknown sends and zero SQL writes. This
does not prove Grok, ChatGPT, OAuth login, provider access or email-triggered
routines. Full repository CI remains required before publication.

## Connection prerequisites

Before an actual pilot, choose and qualify an existing OAuth authorization
server that satisfies the access-token contract, bind each client's subject and
client ID, and authorize only the required read scopes. Keep the mailbox connector's scopes and
send permissions separate. Confirm the selected database's additive schema,
immutable policy parity and current status readers before enabling this Worker.
There is no production resource or release operation added by this example.

The resource publishes OAuth protected-resource metadata at
`/.well-known/oauth-protected-resource/mcp`; its `WWW-Authenticate` challenge
points there. The issuer must separately publish usable authorization-server
discovery and login/token endpoints. Grok and ChatGPT custom MCP forms take the
qualified `/mcp` resource URL and perform the issuer's consent flow; visible
forms alone do not establish compatible tokens, transport or successful use.
No OAuth clients, credentials, DNS, grants or deployments are created locally.

OpenAI Secure MCP Tunnel is another possible ChatGPT transport for a private
server. It still requires a separately authorized Platform tunnel, running
client, workspace association and runtime credential, plus this server's own
authentication. It does not establish Grok reachability or create bot triggers.
Do not start a tunnel, expose a local server or change release custody as an
implicit part of local tests. A fixture-only ChatGPT pilot is technically
plausible after those transport and auth prerequisites are explicitly bound.

Use the existing release owner and governed preparation/readback contracts for
any later runtime. Private consumers retain their accepted public pin until
upstream review and separately scoped adoption. No mail or activation is part
of MCP connection testing.

References: [MCP SDK HTTP/testing](https://github.com/modelcontextprotocol/typescript-sdk/blob/v2.4.0/docs/testing.md),
[Grok custom connectors](https://docs.x.ai/grok/connectors),
[ChatGPT custom MCP](https://developers.openai.com/api/docs/guides/custom-mcp-server),
[OpenAI authentication](https://developers.openai.com/plugins/build/auth),
[Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels).

## Optional Cloudflare OAuth profile

`MAILDESK_MCP_AUTH_PROFILE=cloudflare_oauth` is a separate opt-in profile. It uses
the pinned Workers OAuth Provider library for both logical OAuth roles in the
same Worker. It requires one `OAUTH_KV` namespace; it adds no signing secret or
Service Binding. OAuth state writes are confined to that namespace. The
Maildesk policy/status reads and the two tools are unchanged. The example
remains disabled and does not bind a namespace by default.

The library owns discovery, dynamic client registration, PKCE, authorization
codes, encrypted token properties, refresh and revocation. Its browser-bound
consent helpers are reused. The application also binds consent to the
verified login subject and requested scope ceiling. The page escapes client
metadata, names the operator/client/redirect destination and read scopes, and
offers Allow and Deny with framing and same-origin form protections.

The pinned provider consumes consent with KV `get` followed by `delete`, and
redeems codes through separate grant reads and writes. Sequential replay is
rejected; simultaneous requests can both pass those operations. Browser-cookie
binding and PKCE remain required, but these operations do not provide distributed
single consumption. Replaying an already-used matching code can revoke the
earlier grant before the verifier check. A duplicate may therefore require fresh
consent; an ambiguous response must not be automatically replayed.

Access protects **only the browser `/authorize` page** for this dedicated MCP
hostname. The Worker verifies that page's Access assertion against the exact
team issuer, application audience, signature and time claims and requires a
user subject/email. Service-token identity fields are rejected. A browser
assertion never authorizes `/mcp`: only a library-validated MCP grant supplies
the resource, subject, client ID, scopes and expiry for the existing operator
binding. Email is not used to select that operator.

For this profile, a binding's `subject` is the lowercase SHA-256 hex digest of
UTF-8 `JSON.stringify([Access issuer origin, verified Access sub])`. Bind that
subject and the exact approved OAuth client ID before consent can succeed.
Registering a client never creates an operator grant.
Client registration uses the library's normal ninety-day lifetime, renewed by
successful use. Expiring a user grant does not require a new client ID or a new
operator binding; reconnecting still requires fresh verified login and consent.
An explicit empty binding list permits discovery/registration for bootstrap,
but consent and tool access remain denied until the binding is configured.
Administrators must obtain
the subject from verified login evidence, rather than decoded unverified claims.

Set the broker issuer to the resource's HTTPS origin, with no path, and configure
`MAILDESK_MCP_REDIRECT_URIS_JSON` with exact reviewed HTTPS callback URLs. Public
clients use `none` at the token endpoint and PKCE `S256`. This profile uses DCR;
CIMD and token exchange are disabled. Obtain actual ChatGPT/Grok callback values
from the selected client flow; do not invent a common callback or use wildcard
redirects. The default JWT profile's JWKS field is not used by this profile.

Access tokens last at most fifteen minutes. Token-specific issued-at properties
preserve the one-hour maximum age check. Refresh is bounded by the original
signed login expiry and a one-hour grant window; it cannot extend that window.
Issuance requires at least sixty seconds left in that window, matching the
library's minimum KV-backed token lifetime; otherwise a fresh login is required.
The current operator/client binding is checked at issue, refresh and every MCP
request, and the MCP response is withheld at expiry. Grant validation includes
the body and token-storage read in the same five-second MCP deadline. OAuth
state-changing endpoints do not race their writes against a read-only timeout.

MCP grant revocation and upstream Access session/policy revocation are distinct.
This broker does not re-evaluate Access policy on a background refresh; a new
verified browser login is required after the bounded grant window. Qualify
actual KV propagation, partial revocation, concurrent requests and Access policy
changes before a production pilot. Local memory-KV tests do not prove provider
consistency or account configuration.

Keep distributed OAuth deployment disabled and unqualified until its consistency,
registration-abuse and revocation boundaries have their own proof. Anonymous
registration currently accepts allowed public-client metadata without a global
quota and creates a client record with the provider's normal lifetime. An empty
operator binding list prevents grants; it does not bound registration storage.
The exact Origin check also rejects browser clients on another origin before
provider CORS handling. This slice targets backend clients, whose actual Origin
behavior must be qualified individually; do not relax that check to force a
connection.

The test-only `LocalOAuthBoundary` supplies a narrower disposable fixture: one
supervised process and store, all requests and host administration serialized
through completion, including registered deferred work, and finite request,
queue, storage-call, record and write-byte limits. Every queued storage call,
including reads, checks the lease before it starts. Registration defaults closed. Its owner may
open one short window with one attempt; malformed input or an uncertain result
can consume that attempt without creating a client. There is no automatic reset.
Unknown writes or lost authority close admission, and an exclusive attempt
journal is reserved by the fixture constructor before a backend opens its bound
namespace, and prevents restarting a used fixture directory even when that store
is empty. Existing state remains for
reconciliation. All writers must use this boundary; it is not an authority for
another process or a distributed deployment. Native cleanup, administrative
coverage and exact artifact/source qualification remain required before claiming
that fixture result. `close()` reports quiescence separately from admission
closure. Failure in one drain branch still waits for other started I/O. A bounded
wait can return with unresolved work; that outcome remains durably uncertain and
non-resumable, and does not claim an unabortable read or write was canceled.
These helpers must never enter a deployable Worker bundle.

An optional native backend requires the boundary. The owner constructs its
Miniflare runtime with the reserved KV directory and namespace, and returns the
store adapter it owns; a backend-supplied namespace label cannot establish
custody. Each owner/store permits one boundary claim, with no release or reset
that could create a second queue. Native backend callbacks receive only the
bounded construction capability, without permission to register a foreign store
or claim another boundary.
The older in-process memory fixture requires an explicit `legacyInMemory` option
and reports `LEGACY_IN_MEMORY_ONLY`; it cannot construct a native backend or
stand as native qualification evidence.

Cloudflare **Managed OAuth** is a different route: it issues an opaque token to
the client and forwards a browser-style assertion to the origin. Do not enable
it in front of this Worker's own OAuth endpoints or treat its header as a
substitute for the subject/client/resource/scope grant context. The existing
UI Access application and its audience are not automatically the MCP login app.

Local qualification covers registration, explicit binding, consent, PKCE,
token exchange, real SDK tool calls, scope isolation, expiry, refresh and
revocation with isolated storage. The `cloudflare:workers` base class is shimmed
for those same-Worker object-handler tests; a compiled-artifact workerd run is
also required. All real IdP configuration, client grants, hosting and release
operations remain separate from this proof.

References: [Workers OAuth Provider](https://github.com/cloudflare/workers-oauth-provider),
[consent helpers](https://github.com/cloudflare/workers-oauth-provider/blob/main/docs/consent-page.md),
[Cloudflare MCP authorization](https://developers.cloudflare.com/agents/model-context-protocol/protocol/authorization/),
[Managed OAuth token format](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/managed-oauth/#token-format).
