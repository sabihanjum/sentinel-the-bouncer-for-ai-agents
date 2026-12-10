# SENTINEL API

Base URL: `http://127.0.0.1:8000`. Except for health and login, routes require `Authorization: Bearer <access_token>`. The API resolves the session to a current server-side user; request bodies cannot set the authenticated identity.

## Authentication

### `POST /api/auth/login` — public

```json
{"email":"admin@acme.test","password":"<SENTINEL_DEMO_PASSWORD set locally>"}
```

For PowerShell examples that use the configured local value, see [README.md](./README.md).

Returns an opaque `access_token`, its expiry, session ID, and public user/role/permission context. Invalid credentials receive the same generic 401 response.

### `GET /api/auth/me`

Returns the current user's role, permission, and tenant context.

### `POST /api/auth/logout`

Revokes the current session. A revoked, expired, inactive, or invalid session is rejected by protected routes.

## Health and gateway

| Method | Route | Access |
|---|---|---|
| `GET` | `/api/health` | Public; reports MCP connectivity |
| `GET` | `/api/tools` | `mcp.read` |
| `POST` | `/api/agent/chat` | Authenticated user |
| `POST` | `/api/gateway/execute` | Authenticated user |

`POST /api/gateway/execute` accepts `server`, `tool`, `arguments`, and an optional `session_id`. The caller cannot supply `organization_id`, department, team, user, classification, or policy flags as tool arguments; these are injected from the authenticated principal after validation.

Example:

```powershell
Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8000/api/gateway/execute" `
  -Headers $headers -ContentType "application/json" `
  -Body '{"server":"database","tool":"read_records","arguments":{"table":"customers","limit":10}}'
```

## Approvals and audit

| Method | Route | Access |
|---|---|---|
| `GET` | `/api/approvals` | `approvals.review`, filtered by tenant, reviewer role, and hierarchy |
| `POST` | `/api/approvals/{request_id}/approve` | Authorized non-requester reviewer |
| `POST` | `/api/approvals/{request_id}/reject` | Authorized non-requester reviewer |
| `GET` | `/api/my/requests` | Authenticated user; own requests only |
| `GET` | `/api/audit` | Authenticated; own records unless `audit.read` |
| `GET` | `/api/audit/{request_id}` | Authenticated; same visibility scope as audit list |
| `GET` | `/api/audit/export?format=json\|csv` | `audit.read` |
| `GET` | `/api/security/events` | Authenticated; own events unless `audit.read` |
| `GET` | `/api/dashboard/stats` | `dashboard.read` |

Approve/reject requests may include `{"reason":"..."}`. Approvals do not accept new operation arguments: the server executes only the exact persisted operation whose argument hash, requester, expiry, authorization, and single-use state are validated.

Audit exports are generated in the authenticated request; browser clients should use `fetch` with the bearer header rather than opening the URL without authorization.

## Organization and access administration

| Method | Route | Permission / scope |
|---|---|---|
| `GET`, `POST` | `/api/organizations` | Read requires `organization.read`; creation requires `organization.manage` and `super_admin` |
| `GET`, `POST` | `/api/departments` | Read requires `organization.read`; create requires `departments.manage` |
| `GET`, `POST` | `/api/teams` | Read requires `organization.read`; create requires `teams.manage` |
| `GET`, `POST` | `/api/users` | Read requires `users.read`; create requires `users.manage` |
| `POST` | `/api/users/{user_id}/roles` | `roles.manage`; built-in role and tenant checks apply |
| `PATCH` | `/api/users/{user_id}/status` | `users.manage`; deactivation revokes sessions |
| `GET` | `/api/roles` | `permissions.read` |
| `GET` | `/api/permissions` | `permissions.read` |
| `GET` | `/api/hierarchy` | `organization.read`; optional `organization_id` is honored only for `super_admin` cross-tenant access |
| `GET`, `POST` | `/api/access-policies` | `policies.manage`; only registered operations and restrictive decisions are accepted |
| `POST` | `/api/demo/reset` | Development-mode `super_admin` only |

Department/team/user/policy reads and writes are tenant-scoped. The platform super administrator may specify an organization where the route supports `organization_id`; all other roles are pinned to their current organization. Manager, team-lead, and user visibility is further limited to the caller's hierarchy and permissions.

## Error behavior

- `401`: missing, invalid, expired, revoked, or inactive session.
- `403`: missing permission, cross-tenant request, out-of-scope reviewer, or forbidden role assignment.
- `404`: missing or out-of-scope object.
- `409`: duplicate organization/user or conflicting approval state.
- `422`: invalid request shape or unsupported policy/role data.

Security denials occur before MCP execution and are recorded. API error details do not include credentials or returned business data.
