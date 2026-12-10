# SENTINEL Phase 2 Implementation Plan

## Existing implementation snapshot

- FastAPI routes and application lifecycle are in `backend/app/main.py`; `backend/app/api/routes.py` is currently empty.
- `SentinelGateway` owns policy checks, official-SDK MCP calls, injection scanning, approval flow, and calls the SQLite `AuditLogger`.
- `MCPProxy` starts the three independent filesystem, database, and research MCP processes over the official Python SDK.
- Audit data is stored in `demo_data/sentinel.db`; the demo MCP database is `demo_data/demo.db`. There is no ORM or migration framework.
- Approval requests are currently in-memory, bound to an argument hash, and authorized by one configured operator bearer token.
- The deterministic agent calls the gateway, while `/api/agent/chat` and `/api/gateway/execute` currently have no user authentication.
- The React dashboard is one `App.tsx` application and uses the existing FastAPI APIs.
- Existing backend tests are under `backend/tests`; run them from `backend/` so `app` imports resolve. The frontend baseline build passes.

## Compatibility and security decisions

- Keep all three MCP servers, the existing tool registry, deterministic agent, dashboard, audit records, and endpoint purposes.
- Additive SQLite initialization will create enterprise tables and add audit columns without dropping existing data.
- Introduce one database-backed identity/session layer. Resolve organization, department, team, status, and roles from that database on every authenticated request; ignore client-supplied identity claims.
- Require authenticated identity for tool execution, agent requests, approvals, audit, and tenant-specific dashboard data. Keep only health and login public.
- Preserve direct gateway method usage for existing isolated unit tests, but all HTTP execution paths must inject a verified identity and enforce centralized authorization.
- Keep hard-blocked tools blocked regardless of role or approval. Keep the existing operator token only as an additional verification factor for the configured highest-risk administrative operation, not as the user identity system.

## Incremental implementation

1. **Baseline and schema**
   - Run the backend suite from `backend/` and the frontend production build.
   - Add idempotent, additive schema initialization for organizations, departments, teams, users, roles, permissions, role assignments, sessions, policies/resource grants, approval requests/steps, and tenant-aware audit metadata.
   - Preserve existing audit rows and existing demo database rows.
2. **Authentication and organization seed**
   - Implement scrypt password hashes, opaque random bearer sessions stored as digests, expiry/revocation, login/logout, and authenticated-user dependencies.
   - Add a development-only seed command with fictional Acme/Nova users, organization structure, explicit roles/permissions, and tenant/classification-labeled records.
   - Do not make seed accounts or credentials production defaults.
3. **Central authorization and tenant enforcement**
   - Add explicit RBAC permission maps and ABAC checks for organization, department, team, user/resource ownership, classification, employment status, action, and risk.
   - Pass trusted identity context from authenticated API dependencies through the deterministic agent into the existing gateway.
   - Enforce default deny and tenant scoping before MCP execution; derive tenant/resource scope server-side rather than trusting request arguments.
   - Protect all sensitive APIs and scope audit, dashboard, and approval queries by organization and permission.
4. **Persistent hierarchical approvals and audit**
   - Persist exact validated arguments, canonical hash, tenant, requester, expiry, state, and approval stages.
   - Enforce authorized non-self approvers, serialize state transitions, expire/reject/consume once, and revalidate current identity, role, ABAC, hard-block, and hash immediately before execution.
   - Add user/role/organization/resource/approval fields to audit records through safe migrations; redact credentials and keep ordinary users/auditors read-only.
5. **Frontend integration**
   - Extend the existing dashboard with login/logout, current-user/org context, permission-aware sections, requests, and management/approval views backed by real APIs.
   - Keep the existing responsive theme and display only server-returned, tenant-scoped data.
6. **Verification and documentation**
   - Add regression coverage for role differences, denial before data return, approval/revalidation/replay/expiry/tampering/self-approval, auditor restrictions, cross-tenant IDs, prompt injection, hard blocks, gateway-only execution, and persistent audit.
   - Run migrations, dev seed, backend tests, frontend build, MCP discovery/execution checks, and safe end-to-end scenarios.
   - Update README and add `DEMO_GUIDE.md`, `SECURITY_MODEL.md`, and `API_DOCUMENTATION.md` with Windows PowerShell commands and development-only credentials.

## Baseline status

- Frontend production build: passed before Phase 2 changes.
- Backend tests: an initial invocation from the repository root failed collection because `app` is imported relative to `backend/`; a corrected invocation from `backend/` is running before implementation.
