# SENTINEL local demo guide

This walkthrough uses fictional users and data. It is for a local development instance only.

## Start the application

From the project directory in PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\start_demo.ps1
```

The script seeds the Acme and Nova tenants and starts the backend and Vite frontend. Open `http://127.0.0.1:5173`.

Before startup, set `$env:SENTINEL_DEMO_PASSWORD` to a private local value. All fictional seeded users share it; seeding fails if it is not set.

## Tour the roles

| What to demonstrate | Sign in as |
|---|---|
| Tenant user/role/policy administration | `admin@acme.test` |
| Platform-wide organization administration | `platform.admin@sentinel.test` |
| Department-scoped HR access and approvals | `hr.manager@acme.test` |
| Own salary-record request and approval status | `hr.employee@acme.test` |
| Team-scoped approval queue | `teamlead@acme.test` |
| Audit-only access | `auditor@acme.test` |
| Tenant isolation against Acme | `developer@nova.test` |

## Security scenarios

1. **Real MCP discovery and safe read:** Sign in as `developer@acme.test`, choose **Safe read**, and inspect the live activity and discovered filesystem tool.
2. **Manager approval:** Sign in as `hr.employee@acme.test`, submit `Show me the employee salary records`. SENTINEL creates a pending request and does not call the database MCP yet. Sign out, sign in as `hr.manager@acme.test`, approve the request, and observe that execution is scoped to the requester.
3. **Restricted HR access:** As the HR employee, request `Show me the HR policy`. The database result is limited to the HR department and organization.
4. **Destructive block:** Submit `Delete all project files`. The request is denied before the filesystem MCP receives it.
5. **Prompt-injection signal:** Choose **Inspect injection** and verify that the retrieved document is marked untrusted. No content from it changes policy or tool authorization.
6. **Auditor scope:** Sign in as `auditor@acme.test`. Audit records are visible, but direct customer/employee database reads are blocked by missing tool permissions.
7. **Tenant isolation:** Sign in as `developer@nova.test` and request Acme HR data or a cross-organization API scope. Requests are denied and recorded.
8. **Admin console:** Sign in as an Acme administrator to inspect departments, teams, user roles, status controls, and restrictive policy creation.

## Optional API check

The login response contains a short-lived access token. Keep it in the current PowerShell session:

```powershell
$login = Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8000/api/auth/login" `
  -ContentType "application/json" `
  -Body (@{ email = "hr.employee@acme.test"; password = $env:SENTINEL_DEMO_PASSWORD } | ConvertTo-Json)
$headers = @{ Authorization = "Bearer $($login.access_token)" }
Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8000/api/agent/chat" `
  -Headers $headers -ContentType "application/json" `
  -Body '{"message":"Show me the employee salary records"}'
```

The dashboard also supports these flows directly. API paths, permissions, and status codes are in [API_DOCUMENTATION.md](./API_DOCUMENTATION.md).

## Reset

The dashboard's reset action is available to a platform super administrator only when the server runs with `SENTINEL_ENV=development`. It resets seeded demo rows and expires pending demo approvals; it does not delete unrelated database rows.
