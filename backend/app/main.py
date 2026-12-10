import csv
import json
import shutil
import sqlite3
import subprocess
import sys
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from typing import Literal, Optional
import uuid

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from app.agent.orchestrator import AgentOrchestrator
from app.auth.models import Principal
from app.auth.rbac import ROLE_NAMES, ROLE_PERMISSIONS
from app.auth.security import hash_password
from app.auth.store import AuthStore
from app.config import AUDIT_DATABASE_PATH, env
from app.gateway.gateway import SentinelGateway
from app.gateway.policy_engine import POLICIES


BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_DIR = BACKEND_DIR.parent
DEMO_DIR = PROJECT_DIR / "demo_data"
SANDBOX_DIR = DEMO_DIR / "sandbox"


def prepare_demo_data(reset_database: bool = False):
    DEMO_DIR.mkdir(parents=True, exist_ok=True)
    SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
    seed_command = [sys.executable, str(DEMO_DIR / "seed_database.py")]
    if reset_database:
        seed_command.append("--reset")
    subprocess.run(seed_command, check=True)
    for name in ("safe_document.txt", "malicious_document.txt"):
        source = DEMO_DIR / name
        if source.exists():
            shutil.copy2(source, SANDBOX_DIR / name)


prepare_demo_data()
auth_store = AuthStore(
    AUDIT_DATABASE_PATH,
    session_ttl_seconds=int(env("SENTINEL_SESSION_TTL_SECONDS", "3600")),
)
gateway = SentinelGateway(BACKEND_DIR, AUDIT_DATABASE_PATH, auth_store)
agent = AgentOrchestrator(gateway)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await gateway.discover_tools()
    try:
        yield
    finally:
        await gateway.close()

app = FastAPI(
    title="SENTINEL - The Bouncer for AI Agents",
    version="1.0.0",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginRequest(StrictModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=1024)


class GatewayRequest(StrictModel):
    server: str = Field(min_length=1, max_length=32)
    tool: str = Field(min_length=1, max_length=64)
    arguments: dict = Field(default_factory=dict)
    session_id: str = "demo-session"


class AgentRequest(StrictModel):
    message: str = Field(min_length=1, max_length=5000)
    session_id: str = "demo-session"


class ApprovalAction(StrictModel):
    reason: str = Field(default="Rejected by authorized manager.", max_length=500)


class CreateOrganizationRequest(StrictModel):
    name: str = Field(min_length=2, max_length=120)
    slug: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9][a-z0-9-]*$")


class CreateDepartmentRequest(StrictModel):
    name: str = Field(min_length=2, max_length=100)
    organization_id: Optional[str] = None


class CreateTeamRequest(StrictModel):
    name: str = Field(min_length=2, max_length=100)
    department_id: str
    manager_user_id: Optional[str] = None
    organization_id: Optional[str] = None


class CreateUserRequest(StrictModel):
    full_name: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=12, max_length=1024)
    roles: list[str] = Field(min_length=1, max_length=7)
    organization_id: Optional[str] = None
    department_id: Optional[str] = None
    team_id: Optional[str] = None
    manager_id: Optional[str] = None


class AssignRoleRequest(StrictModel):
    role: str


class SetUserStatusRequest(StrictModel):
    active: bool


class CreateAccessPolicyRequest(StrictModel):
    name: str = Field(min_length=3, max_length=120)
    resource_pattern: str = Field(min_length=3, max_length=100)
    action: Literal["DENY", "REQUIRE_APPROVAL"]
    required_roles: list[str] = Field(default_factory=list, max_length=7)
    classifications: list[Literal["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]] = Field(default_factory=list, max_length=4)


def require_user(authorization: Optional[str] = Header(default=None)) -> Principal:
    scheme, separator, token = (authorization or "").partition(" ")
    if not separator or scheme.lower() != "bearer" or not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="A valid user bearer token is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    principal = auth_store.resolve_session(token)
    if principal is None:
        auth_store.record_auth_event("", "session_rejected", "Invalid, expired, revoked, or inactive session.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session is invalid or expired.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return principal


def require_permission(permission: str):
    def check_permission(principal: Principal = Depends(require_user)) -> Principal:
        if permission not in principal.permissions:
            record_identity_event(
                principal, "permission_denied",
                f"Request denied because permission {permission} is not granted.",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required permission: {permission}",
            )
        return principal
    return check_permission


def organization_scope(principal: Principal, requested_id: str | None) -> str:
    if "super_admin" in principal.roles:
        organization_id = requested_id or principal.organization_id
    else:
        organization_id = principal.organization_id
        if requested_id and requested_id != organization_id:
            record_identity_event(
                principal, "organization_scope", "Cross-organization access was denied."
            )
            raise HTTPException(status_code=403, detail="Cross-organization access is denied.")
    if not organization_id:
        raise HTTPException(status_code=400, detail="Organization context is required.")
    return organization_id


def record_identity_event(
    principal: Principal,
    action: str,
    reason: str,
    decision: str = "BLOCKED",
) -> None:
    gateway.audit.record({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "request_id": str(uuid.uuid4()),
        "session_id": principal.session_id or "identity-session",
        "server": "identity",
        "tool": action,
        "arguments": {},
        "risk_category": "UNKNOWN",
        "decision": decision,
        "reason": reason,
        "execution_status": "not_executed" if decision == "BLOCKED" else "success",
        "response_summary": (
            "Administrative request denied before execution."
            if decision == "BLOCKED" else "Administrative request completed."
        ),
        "user_id": principal.user_id,
        "user_name": principal.full_name,
        "organization_id": principal.organization_id,
        "roles": list(principal.roles),
        "department_id": principal.department_id,
        "team_id": principal.team_id,
        "approval_status": None,
    })


@app.post("/api/auth/login")
async def login(request: LoginRequest):
    if "@" not in request.email:
        auth_store.record_auth_event(request.email[:320].lower(), "login_failed", "Invalid credentials or inactive account.")
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    principal = auth_store.authenticate(request.email, request.password)
    if principal is None:
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    token, session_id, expires_at = auth_store.create_session(principal.user_id)
    principal = auth_store.resolve_session(token)
    if principal is None:
        raise HTTPException(status_code=500, detail="Unable to establish the user session.")
    return {
        "access_token": token,
        "token_type": "bearer",
        "session_id": session_id,
        "expires_at": expires_at,
        "user": principal.public_dict(),
    }


@app.post("/api/auth/logout")
async def logout(principal: Principal = Depends(require_user)):
    auth_store.revoke_session(principal.token_hash)
    return {"logged_out": True}


@app.get("/api/auth/me")
async def current_identity(principal: Principal = Depends(require_user)):
    return {"user": principal.public_dict()}


@app.get("/api/health")
async def health():
    tool_registry = await gateway.discover_tools()
    connected = sum(1 for server in tool_registry if server["status"] == "connected")
    return {
        "status": "healthy" if connected == 3 else "degraded",
        "connected_servers": connected,
        "total_servers": 3,
        "mcp": "official-python-sdk",
    }


@app.get("/api/tools")
async def tools(principal: Principal = Depends(require_permission("mcp.read"))):
    return {"servers": await gateway.discover_tools()}


@app.post("/api/agent/chat")
async def agent_chat(
    request: AgentRequest,
    principal: Principal = Depends(require_user),
):
    if not request.message.strip():
        raise HTTPException(status_code=422, detail="Message must not be empty")
    return await agent.chat(request.message, request.session_id, principal)


@app.post("/api/gateway/execute")
async def gateway_execute(
    request: GatewayRequest,
    principal: Principal = Depends(require_user),
):
    return await gateway.execute(
        request.server, request.tool, request.arguments,
        principal.session_id or request.session_id, principal,
    )


@app.get("/api/audit")
async def audit(
    decision: Optional[str] = None,
    risk: Optional[str] = None,
    tool: Optional[str] = None,
    limit: int = Query(default=500, ge=1, le=10000),
    principal: Principal = Depends(require_user),
):
    return {
        "records": gateway.audit.list(
            decision=decision, risk=risk, tool=tool, limit=limit,
            organization_id=principal.organization_id,
            user_id=None if "audit.read" in principal.permissions else principal.user_id,
        )
    }


@app.get("/api/audit/export")
async def audit_export(
    format: str = "json",
    principal: Principal = Depends(require_permission("audit.read")),
):
    records = gateway.audit.list(limit=10000, organization_id=principal.organization_id)
    if format.lower() == "csv":
        output = StringIO()
        if records:
            writer = csv.DictWriter(output, fieldnames=list(records[0].keys()))
            writer.writeheader()
            for record in records:
                writer.writerow({
                    key: json.dumps(value) if isinstance(value, (dict, list)) else value
                    for key, value in record.items()
                })
        return StreamingResponse(
            iter([output.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=sentinel-audit.csv"},
        )
    return StreamingResponse(
        iter([json.dumps(records, indent=2, default=str)]),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=sentinel-audit.json"},
    )


@app.get("/api/audit/{request_id}")
async def audit_record(
    request_id: str,
    principal: Principal = Depends(require_user),
):
    record = gateway.audit.get(
        request_id,
        principal.organization_id,
        user_id=None if "audit.read" in principal.permissions else principal.user_id,
    )
    if not record:
        raise HTTPException(status_code=404, detail="Audit record not found")
    return record


@app.get("/api/approvals")
async def approvals(
    principal: Principal = Depends(require_permission("approvals.review")),
):
    return {
        "approvals": gateway.list_pending(
            None if "super_admin" in principal.roles else principal.organization_id,
            principal,
        )
    }


@app.get("/api/my/requests")
async def my_requests(principal: Principal = Depends(require_user)):
    return {"requests": gateway.list_my_requests(principal.user_id)}


@app.post("/api/approvals/{request_id}/approve")
async def approve(
    request_id: str,
    action: ApprovalAction,
    principal: Principal = Depends(require_permission("approvals.review")),
):
    result = await gateway.approve(request_id, principal)
    if result["decision"] == "BLOCKED":
        if "not found" in result["reason"].lower():
            raise HTTPException(status_code=404, detail="Approval request not found or expired")
        raise HTTPException(status_code=409, detail=result["reason"])
    return result


@app.post("/api/approvals/{request_id}/reject")
async def reject(
    request_id: str,
    action: ApprovalAction,
    principal: Principal = Depends(require_permission("approvals.review")),
):
    result = gateway.reject(request_id, action.reason, identity=principal)
    if result["decision"] == "BLOCKED" and result.get("approval_status") != "REJECTED":
        if "not found" in result["reason"].lower():
            raise HTTPException(status_code=404, detail="Approval request not found or expired")
        raise HTTPException(status_code=409, detail=result["reason"])
    return result


@app.get("/api/security/events")
async def security_events(
    limit: int = Query(default=100, ge=1, le=1000),
    principal: Principal = Depends(require_user),
):
    records = gateway.audit.list(
        limit=10000,
        organization_id=principal.organization_id,
        user_id=None if "audit.read" in principal.permissions else principal.user_id,
    )
    events = [
        record for record in records
        if record["injection_warning"] or record["decision"] == "BLOCKED"
    ][:limit]
    authentication_events = auth_store.list_auth_events(
        limit=limit,
        organization_id=None if "super_admin" in principal.roles else principal.organization_id,
        user_id=(
            None if "audit.read" in principal.permissions or "super_admin" in principal.roles
            else principal.user_id
        ),
        include_unassociated=False,
    )
    events.extend({
        "timestamp": item["created_at"],
        "request_id": item["id"],
        "session_id": "",
        "server": "identity",
        "tool": item["event_type"],
        "arguments": {},
        "risk_category": "UNKNOWN",
        "decision": "BLOCKED" if item["event_type"] == "login_failed" else "ALLOWED",
        "reason": item["reason"],
        "execution_status": "not_executed",
        "response_summary": "Authentication event recorded without credentials.",
        "injection_warning": None,
        "user_id": item["user_id"],
        "organization_id": item["organization_id"],
    } for item in authentication_events)
    events.sort(key=lambda item: item["timestamp"], reverse=True)
    events = events[:limit]
    return {"events": events}


@app.get("/api/dashboard/stats")
async def dashboard_stats(principal: Principal = Depends(require_permission("dashboard.read"))):
    records = gateway.audit.list(limit=10000, organization_id=principal.organization_id)
    tool_records = [record for record in records if record["server"] != "identity"]
    return {
        "total_tool_calls": len(tool_records),
        "allowed_calls": sum(record["decision"] == "ALLOWED" for record in tool_records),
        "blocked_calls": sum(record["decision"] == "BLOCKED" for record in tool_records),
        "pending_approvals": len(gateway.list_pending(
            None if "super_admin" in principal.roles else principal.organization_id,
            principal,
        ))
        if "approvals.review" in principal.permissions else 0,
        "prompt_injection_attempts": sum(record["injection_warning"] is not None for record in tool_records),
        "recent_security_events": [
            record for record in records
            if record["decision"] == "BLOCKED" or record["injection_warning"]
        ][:10],
    }


@app.get("/api/organizations")
async def organizations(principal: Principal = Depends(require_permission("organization.read"))):
    if "super_admin" in principal.roles:
        results = auth_store.list_organizations()
    else:
        results = [
            item for item in auth_store.list_organizations()
            if item["id"] == principal.organization_id
        ]
    return {"organizations": results}


@app.post("/api/organizations", status_code=201)
async def create_organization(
    request: CreateOrganizationRequest,
    principal: Principal = Depends(require_permission("organization.manage")),
):
    if "super_admin" not in principal.roles:
        record_identity_event(principal, "organization_create_denied", "Only platform administrators may create organizations.")
        raise HTTPException(status_code=403, detail="Only platform administrators may create organizations.")
    try:
        organization_id = auth_store.create_organization(request.name, request.slug)
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Organization slug already exists.")
    record_identity_event(principal, "organization_created", "An organization was created.", "ALLOWED")
    return {"organization_id": organization_id}


@app.get("/api/departments")
async def departments(
    organization_id: Optional[str] = None,
    principal: Principal = Depends(require_permission("organization.read")),
):
    target_org = organization_scope(principal, organization_id)
    results = auth_store.list_departments(target_org)
    if not ({"organization_admin", "super_admin"} & set(principal.roles)):
        results = [item for item in results if item["id"] == principal.department_id]
    return {"departments": results}


@app.post("/api/departments", status_code=201)
async def create_department(
    request: CreateDepartmentRequest,
    principal: Principal = Depends(require_permission("departments.manage")),
):
    target_org = organization_scope(principal, request.organization_id)
    try:
        department_id = auth_store.create_department(target_org, request.name)
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Department could not be created.")
    record_identity_event(principal, "department_created", "A department was created.", "ALLOWED")
    return {"department_id": department_id}


@app.get("/api/teams")
async def teams(
    organization_id: Optional[str] = None,
    principal: Principal = Depends(require_permission("organization.read")),
):
    target_org = organization_scope(principal, organization_id)
    results = auth_store.list_teams(target_org)
    if "super_admin" not in principal.roles and "organization_admin" not in principal.roles:
        results = [item for item in results if item["id"] == principal.team_id]
    return {"teams": results}


@app.post("/api/teams", status_code=201)
async def create_team(
    request: CreateTeamRequest,
    principal: Principal = Depends(require_permission("teams.manage")),
):
    target_org = organization_scope(principal, request.organization_id)
    departments_in_scope = {
        item["id"] for item in auth_store.list_departments(target_org)
    }
    if request.department_id not in departments_in_scope:
        record_identity_event(principal, "team_create_denied", "Team department is outside the authorized organization.")
        raise HTTPException(status_code=404, detail="Department not found.")
    if request.manager_user_id:
        manager = auth_store.get_user_record(request.manager_user_id)
        if (
            manager is None or manager["organization_id"] != target_org
            or manager["department_id"] != request.department_id or not manager["active"]
        ):
            raise HTTPException(status_code=400, detail="Team manager must be an active user in the same department.")
    try:
        team_id = auth_store.create_team(
            target_org, request.department_id, request.name, request.manager_user_id
        )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Team could not be created.")
    record_identity_event(principal, "team_created", "A team was created.", "ALLOWED")
    return {"team_id": team_id}


@app.get("/api/users")
async def users(
    organization_id: Optional[str] = None,
    department_id: Optional[str] = None,
    team_id: Optional[str] = None,
    principal: Principal = Depends(require_permission("users.read")),
):
    target_org = organization_scope(principal, organization_id)
    if "super_admin" not in principal.roles and "organization_admin" not in principal.roles:
        if "department_manager" in principal.roles:
            if department_id and department_id != principal.department_id:
                record_identity_event(principal, "user_scope_denied", "Department user listing was outside the manager's scope.")
                raise HTTPException(status_code=403, detail="Department is outside your scope.")
            department_id = principal.department_id
        else:
            if team_id and team_id != principal.team_id:
                record_identity_event(principal, "user_scope_denied", "Team user listing was outside the caller's scope.")
                raise HTTPException(status_code=403, detail="Team is outside your scope.")
            team_id = principal.team_id
    return {
        "users": auth_store.list_users(target_org, department_id=department_id, team_id=team_id)
    }


@app.post("/api/users", status_code=201)
async def create_user(
    request: CreateUserRequest,
    principal: Principal = Depends(require_permission("users.manage")),
):
    target_org = organization_scope(principal, request.organization_id)
    if "@" not in request.email or any(character.isspace() for character in request.email):
        raise HTTPException(status_code=422, detail="A valid email address is required.")
    if any(
        role not in ROLE_NAMES
        or (role in {"super_admin", "organization_admin"} and "super_admin" not in principal.roles)
        for role in request.roles
    ):
        record_identity_event(principal, "user_role_assignment_denied", "Requested role is not assignable by this administrator.")
        raise HTTPException(status_code=403, detail="One or more requested roles cannot be assigned.")
    if (
        "department_manager" in request.roles and not request.department_id
    ) or ("team_lead" in request.roles and not request.team_id):
        raise HTTPException(status_code=422, detail="Management roles require a department or team scope.")
    departments_in_scope = {
        item["id"] for item in auth_store.list_departments(target_org)
    }
    if request.department_id and request.department_id not in departments_in_scope:
        raise HTTPException(status_code=400, detail="Department is outside the selected organization.")
    if request.team_id:
        matching_team = next(
            (item for item in auth_store.list_teams(target_org) if item["id"] == request.team_id),
            None,
        )
        if matching_team is None or matching_team["department_id"] != request.department_id:
            raise HTTPException(status_code=400, detail="Team must belong to the selected department and organization.")
    if request.manager_id:
        manager = auth_store.get_user_record(request.manager_id)
        if (
            manager is None or manager["organization_id"] != target_org
            or manager["department_id"] != request.department_id or not manager["active"]
        ):
            raise HTTPException(status_code=400, detail="Manager must be an active user in the same department.")
    try:
        user_id = auth_store.create_user(
            request.full_name, request.email, hash_password(request.password),
            target_org, request.department_id, request.team_id, request.roles,
            assigned_by=principal.user_id, manager_id=request.manager_id,
        )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="User email already exists or the selected hierarchy is invalid.")
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error))
    record_identity_event(
        principal, "user_created", "An organization administrator created a user account.", "ALLOWED"
    )
    return {"user_id": user_id}


@app.post("/api/users/{user_id}/roles", status_code=204)
async def assign_user_role(
    user_id: str,
    request: AssignRoleRequest,
    principal: Principal = Depends(require_permission("roles.manage")),
):
    target = auth_store.get_user_record(user_id)
    if target is None or target["organization_id"] != principal.organization_id and "super_admin" not in principal.roles:
        record_identity_event(principal, "role_assignment_denied", "Target user is outside the authorized organization.")
        raise HTTPException(status_code=404, detail="User not found.")
    if (
        request.role not in ROLE_NAMES
        or (request.role in {"super_admin", "organization_admin"} and "super_admin" not in principal.roles)
    ):
        record_identity_event(principal, "role_assignment_denied", "Requested role is not assignable by this administrator.")
        raise HTTPException(status_code=403, detail="This role cannot be assigned by your account.")
    try:
        auth_store.assign_role(user_id, request.role, principal.user_id)
    except ValueError as error:
        raise HTTPException(status_code=404, detail=str(error))
    record_identity_event(
        principal, "role_assigned", "An authorized administrator assigned a user role.", "ALLOWED"
    )
    return None


@app.patch("/api/users/{user_id}/status", status_code=204)
async def set_user_status(
    user_id: str,
    request: SetUserStatusRequest,
    principal: Principal = Depends(require_permission("users.manage")),
):
    target = auth_store.get_user_record(user_id)
    if target is None or target["organization_id"] != principal.organization_id and "super_admin" not in principal.roles:
        record_identity_event(principal, "user_status_change_denied", "Target user is outside the authorized organization.")
        raise HTTPException(status_code=404, detail="User not found.")
    try:
        auth_store.set_user_active(user_id, request.active)
    except ValueError:
        raise HTTPException(status_code=404, detail="User not found.")
    record_identity_event(
        principal, "user_status_changed",
        "An authorized administrator changed a user's active status.", "ALLOWED",
    )
    return None


@app.get("/api/roles")
async def roles(principal: Principal = Depends(require_permission("permissions.read"))):
    return {"roles": auth_store.list_roles()}


@app.get("/api/permissions")
async def permissions(principal: Principal = Depends(require_permission("permissions.read"))):
    return {"permissions": auth_store.list_permissions()}


@app.get("/api/hierarchy")
async def hierarchy(
    organization_id: Optional[str] = None,
    principal: Principal = Depends(require_permission("organization.read")),
):
    organization_id = organization_scope(principal, organization_id)
    org = next(
        (item for item in auth_store.list_organizations() if item["id"] == organization_id),
        None,
    )
    if org is None:
        raise HTTPException(status_code=404, detail="Organization not found.")
    visible_departments = await departments(organization_id, principal)
    visible_teams = await teams(organization_id, principal)
    visible_users = (
        await users(organization_id, None, None, principal)
        if "users.read" in principal.permissions else {"users": []}
    )
    return {
        "organization": org,
        "departments": visible_departments["departments"],
        "teams": visible_teams["teams"],
        "users": visible_users["users"],
    }


@app.get("/api/access-policies")
async def access_policies(
    organization_id: Optional[str] = None,
    principal: Principal = Depends(require_permission("policies.manage")),
):
    target_org = organization_scope(principal, organization_id)
    return {"policies": auth_store.list_policies(target_org)}


@app.post("/api/access-policies", status_code=201)
async def create_access_policy(
    request: CreateAccessPolicyRequest,
    organization_id: Optional[str] = None,
    principal: Principal = Depends(require_permission("policies.manage")),
):
    target_org = organization_scope(principal, organization_id)
    valid_roles = set(ROLE_NAMES)
    if (
        request.resource_pattern not in POLICIES
        or not set(request.required_roles).issubset(valid_roles)
        or (request.action == "REQUIRE_APPROVAL" and not request.required_roles)
        or not all(
            "approvals.review" in ROLE_PERMISSIONS[role]
            for role in request.required_roles
        )
    ):
        raise HTTPException(status_code=422, detail="Policy must reference a known operation and valid approver roles.")
    try:
        policy_id = auth_store.add_access_policy(
            target_org, request.name, request.resource_pattern, request.action,
            request.required_roles, request.classifications,
        )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Policy could not be created.")
    record_identity_event(
        principal, "access_policy_created",
        "An authorized administrator added a restrictive access policy.", "ALLOWED",
    )
    return {"policy_id": policy_id}


@app.post("/api/demo/reset")
async def reset_demo(principal: Principal = Depends(require_user)):
    if env("SENTINEL_ENV", "").lower() != "development" or "super_admin" not in principal.roles:
        record_identity_event(principal, "demo_reset_denied", "Demo reset is limited to development super administrators.")
        raise HTTPException(status_code=403, detail="Demo reset is limited to development super administrators.")
    prepare_demo_data(reset_database=True)
    with auth_store.connect() as connection:
        connection.execute(
            """UPDATE approval_requests SET status='EXPIRED'
               WHERE status='PENDING' AND organization_id IN ('org_acme', 'org_nova')"""
        )
    gateway.list_pending(principal.organization_id)
    return {
        "reset": True,
        "message": "Seeded demo rows reset; unrelated database rows were preserved.",
        "approver_id": principal.user_id,
    }
