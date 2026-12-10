# SENTINEL — The Bouncer for AI Agents

SENTINEL is a local MCP security gateway. A deterministic agent sends every tool call through a default-deny policy engine, tenant-aware authorization, and durable audit logging before it can reach one of three independent MCP server processes.

## Architecture

```mermaid
flowchart LR
    U[Authenticated user / dashboard] --> A[FastAPI]
    A --> O[Deterministic agent]
    O --> G[SENTINEL gateway]
    G --> P[Policy and tenant authorization]
    P -->|allow| F[Filesystem MCP process]
    P -->|allow| D[Database MCP process]
    P -->|allow| R[Research MCP process]
    P -->|approval| H[Persistent approval workflow]
    P -->|deny| X[Blocked before MCP]
    G --> L[SQLite audit log]
```

The gateway uses the official MCP Python SDK (`stdio_client` and `ClientSession`) to launch and communicate with separate filesystem, database, and research processes. There are no simulated MCP results or direct agent-to-server calls.

## Run locally on Windows

Requirements: Windows 10/11, Python 3.11+, Node.js 18+, and npm.

```powershell
cd "C:\Users\Sabiha Anjum\Downloads\The Bouncer"
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\start_demo.ps1
```

The startup script installs dependencies if required, creates fictional demo identities, and launches the local API and dashboard. Open `http://127.0.0.1:5173`; FastAPI documentation is available at `http://127.0.0.1:8000/docs`.

### Development-only sign-in

Set `SENTINEL_DEMO_PASSWORD` to a private value in your PowerShell session before running the start script. All fictional seeded users share that password; it is required for local development and is never included in the repository.

| Email | Demo role |
|---|---|
| `platform.admin@sentinel.test` | Platform super administrator |
| `admin@acme.test` | Acme organization administrator |
| `hr.manager@acme.test` | Acme HR department manager |
| `hr.employee@acme.test` | Acme HR employee |
| `it.manager@acme.test` | Acme IT department manager |
| `eng.manager@acme.test` | Acme Engineering department manager |
| `teamlead@acme.test` | Acme Engineering team lead |
| `developer@acme.test` | Acme Engineering employee |
| `auditor@acme.test` | Acme auditor |
| `admin@nova.test` | Nova organization administrator |
| `developer@nova.test` | Nova Engineering employee |
| `auditor@nova.test` | Nova auditor |

Seed demo users explicitly (development only):

```powershell
$env:SENTINEL_ENV = "development"
$root = (Get-Location).Path
$env:PYTHONPATH = "$root\backend;$root"
& ".\.venv\Scripts\python.exe" -m app.auth.seed_demo
```

Set `$env:SENTINEL_DEMO_PASSWORD` before starting or seeding. The frontend keeps the opaque bearer session in memory only; signing out revokes it, and reload requires signing in again.

## Main capabilities

- Independent official-SDK MCP processes with actual tool discovery and execution.
- Password-hashed users, expiring/revocable sessions, seven built-in roles, and database-backed role permissions.
- Organization, department, team, and user scoping enforced server-side. Client-supplied tenant/scope arguments are rejected.
- Persistent, one-time approvals bound to the exact server, tool, arguments, requester, tenant, approver role, and expiry.
- Default-deny tool policies; destructive file and database deletion remain blocked.
- Classification-aware resource authorization, protected HR records, and tenant-scoped database reads.
- Durable audit records and security events; audit arguments and response summaries redact content that could contain sensitive data.
- Role-aware dashboard with live metrics, approvals, security notifications, MCP discovery, hierarchy, user management, policies, and audit exports.
- Development reset is limited to authenticated platform administrators and affects only seeded demo rows.

## API examples

Health is public; application and management routes require a bearer session:

```powershell
$login = Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8000/api/auth/login" `
  -ContentType "application/json" `
  -Body (@{ email = "admin@acme.test"; password = $env:SENTINEL_DEMO_PASSWORD } | ConvertTo-Json)
$headers = @{ Authorization = "Bearer $($login.access_token)" }
Invoke-RestMethod "http://127.0.0.1:8000/api/auth/me" -Headers $headers
Invoke-RestMethod "http://127.0.0.1:8000/api/tools" -Headers $headers
Invoke-RestMethod "http://127.0.0.1:8000/api/dashboard/stats" -Headers $headers
```

See [API_DOCUMENTATION.md](./API_DOCUMENTATION.md) for routes, authorization, and examples.
For a step-by-step role and security walkthrough, see [DEMO_GUIDE.md](./DEMO_GUIDE.md).

## Tests and build

```powershell
& ".\.venv\Scripts\python.exe" -m pytest backend\tests -q
npm --prefix frontend run build
```

## Security and limitations

See [SECURITY_MODEL.md](./SECURITY_MODEL.md) for the authorization model, protected operations, and deployment limitations. Prompt-injection detection is pattern-based and source-aware, not a complete classifier. The included business data and credentials are fictitious and intended only for local demonstrations; do not expose the demo server to an untrusted network.
