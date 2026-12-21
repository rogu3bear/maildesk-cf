# Cloudflare resources used by Maildesk

The [operator procedure](../../docs/operations/cf-contract.md) covers the official
`cf` CLI, profile and token selection, bootstrap previews and verification.
Validate against `ops/cloudflare/maildesk-cf.desired-state.schema.json`.
The source of the installed compatibility check is `scripts/cf-schema.ts`.

| Resource | Commands and proof boundary |
| --- | --- |
| Account and zones | `cf accounts get`, `cf zones list` and `cf dns records list`. Check exact IDs, owner, status and complete pagination. |
| Email Routing | `cf email-routing settings get`, `cf email-routing rules list-account` with a zone, and `cf email-routing rules catch-all get`. Check named rules and catch-all separately. |
| Sender domains | `cf email-sending subdomains list` and the guarded `create` preview. Require independent verified status before enablement. |
| Workers | `cf workers list`, `cf workers deployments list`, `cf workers versions get`. Match the single active version, bindings and available module bytes. |
| Storage | `cf d1 list`, fixed read-only `cf d1 query`, `cf r2 buckets list`, `cf r2 objects list`. Object metadata cannot prove the policy byte digest. |
| Queues | `cf queues list` and `cf queues consumers list`. Verify the intended consumer and dead-letter target. Backlog requires independent evidence. |
| Access | Inspect `cf zero-trust access applications` and account reusable `policies` schemas. Require explicit evidence of application attachment and isolation. |

`d1-migrations.toml`, `d1-policy-projections.toml` and `d1-evidence.toml` are
Maildesk manifests. They do not register commands with the CLI. Read the
[deployment sequence](../../docs/operations/dark-deployment.md) before using
private inputs. Keep unrelated resources and policies intact. Unsupported
ownership, attachment or recovery steps keep live mutation readiness false.
