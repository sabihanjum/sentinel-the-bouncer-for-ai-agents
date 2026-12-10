# SENTINEL security model

## Trust boundaries

1. The browser authenticates through FastAPI using an opaque bearer token. The frontend stores it only in JavaScript memory and does not persist it in local storage or cookies.
2. FastAPI resolves the token digest to a current database-backed principal on each protected request. Role, organization, department, team, manager, and permissions are loaded from the server-side identity store; client-provided identity and scope are not trusted.
3. Agent and gateway requests are validated against an explicit server/tool policy registry. Unknown tools, extra arguments, malformed values, and hard-blocked operations stop before any MCP call.
4. The gateway injects tenant and hierarchy filters into database tool calls and prefixes filesystem operations with the authenticated tenant root. The MCP servers are separate processes using the official Python SDK over stdio.
5. MCP results are returned only after authorization. Retrieved file content is treated as untrusted data and inspected for injection-like patterns; detection is a signal, not a complete prevention mechanism.

## Identity and authorization

- Passwords use salted scrypt hashes. Session tokens are random, stored by SHA-256 digest, expire, and can be revoked. Deactivating a user revokes their active sessions.
- Built-in roles are `super_admin`, `organization_admin`, `department_manager`, `team_lead`, `employee`, `auditor`, and `guest`. Permissions are loaded from the database, and the role/permission registry is synchronized from the built-in policy at application startup.
- Tenant administrators are constrained to their organization. Platform administrators may administer multiple tenants. Department managers and team leads are further constrained to their matching hierarchy for user/approval operations.
- Database reads and writes are restricted by tenant, department/team scope, and classification. HR policies are limited to HR and tenant administrators. Salary records are restricted to HR management, explicit tenant-admin grants, or a requester's own record after an authorized approval.
- Users with read-only/audit roles do not receive write permissions. Write actions require approval; deletion tools remain hard-blocked even for administrators.
- Organization access policies can only add `DENY` or `REQUIRE_APPROVAL` rules for registered operations. The API does not expose a route to weaken, deactivate, or override hard-blocked policies.

## Approval integrity

- Approval records persist in SQLite and include tenant, requester, role, hierarchy scope, operation, canonical argument hash, classification, approver-role requirements, status, and expiry.
- An approver must hold `approvals.review`, be in the allowed hierarchy and tenant (platform super administrators are the cross-tenant exception), match an allowed approval role, and not be the requester.
- Approval state transitions use conditional database updates. Requests expire and are atomically consumed once; replayed or altered requests are rejected.
- On execution, SENTINEL reloads the requester and re-evaluates current authorization before calling the MCP server.

## Audit and logging

- Tool decisions are written to the durable audit database, including blocked requests and pending approvals.
- Audit arguments redact content, query, values, and credential-like fields. Response summaries contain metadata/counts rather than returned record or file contents.
- Authentication failures are stored without plaintext email addresses. Known identities are associated with their organization/user for appropriately scoped security-event access.
- Application errors do not include MCP results or database contents. MCP discovery reports server status and tool metadata.

## Operational limits

- The included server, data, and credentials are for a local development demonstration. Do not bind the demo API to a public interface or use the shared demo password outside local development.
- SQLite file permissions and host security remain important; this demo does not encrypt its databases at rest.
- The authentication layer does not implement production SSO/MFA, distributed rate limiting, enterprise secrets management, or centralized key rotation.
- Filesystem path checks reject traversal, absolute paths, and symlinks. As with ordinary path-based filesystem APIs, this local demo is not designed to defend against a hostile process concurrently replacing sandbox directory entries on the same host.
- Prompt-injection pattern detection can miss attacks and can produce false positives. Do not treat it as an authorization control.

## Security regression coverage

The backend tests cover default-deny policies, real MCP discovery/execution, path traversal, parameterized database search, approval expiry/replay and single-use semantics, authenticated approval, self-approval prevention, manager-scoped HR approval, auditor restrictions, cross-tenant denial, role escalation prevention, and audit content redaction.
