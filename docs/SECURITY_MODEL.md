# Security model

[Home](../README.md) · [Reporting vulnerabilities](../SECURITY.md)

Administrators and installed Java plugins are trusted. External HTTP callers are not. A key grants only explicitly scoped HTTP actions, action permissions and optional dangerous-action rights. Keys authenticate through the configured header; secret hashes are compared in constant time. Expired and disabled keys are rejected. The default listener binds to localhost and grants only a harmless ping action.

Use HTTPS through a reverse proxy or a private authenticated tunnel when requests leave the host. The embedded listener serves HTTP. Block direct access from untrusted networks and bound header sizes, connection counts and slow clients at the proxy. By default IP rules use the direct TCP peer. Configure only controlled proxy hops in `trusted-proxies` to use the forwarded client address. Both global and key-specific lists apply. Keep API secrets in server-side applications.

Action definitions are executable policy: administrators choose console commands, schemas, permissions and file roots. JSON cannot define commands or paths. Avoid broad command templates and unrestricted regex patterns. No file deletion is enabled by default, and only dedicated allowlisted regular files can be removed. File checks prevent path traversal and existing symlink/junction redirects; an actor who can concurrently replace server files or install Java plugins is already inside the trust boundary.

WebConnector limits request bodies, nesting, queues, identities tracked by rate limiting, workers, webhook attempts and operation records. Use `limits.http` for independent token buckets and an active exchange cap. Legacy fixed-window limits continue to apply when that section is absent. Rejected HTTP requests cannot reserve a new operation. Already accepted game work is independent of request quotas.

The journal stores operation metadata, safe result messages, hashed idempotency identities, and hashed canonical request fingerprints. A player-aware operation also stores validated input, target identity, and the original caller identity and client address needed to resume it. Keep payment data, passwords, and secrets out of action parameters. Restrict access to `operations/` and its backups. Back up the whole directory while the server is stopped and keep it on a filesystem supporting atomic file replacement.

An operation rechecks current caller permissions, the action fingerprint, and the bound player identity before execution. Mark sensitive commands as dangerous. Dangerous actions cannot use `defer`. An individual instance reserves idempotency keys locally. The external service owns cross-server assignment, business reconciliation and any distributed guarantees.

Runtime configuration and webhook headers contain secrets. Restrict filesystem permissions, redact them before sharing, and exclude them from public repositories and backups with wider access. WebConnector logs operation IDs, request IDs, action names and terminal states. It does not log request bodies, headers, secret values or raw handler exceptions. Custom handlers must return safe public messages and avoid leaking secrets through their own logging.

Webhook destinations are administrator-controlled outbound integrations. Use HTTPS for remote receivers, independent signing secrets, a bounded replay window and durable receiver-side deduplication. In-memory webhook delivery may be lost on shutdown. Never use delivery success alone as evidence that an external payment was completed.
