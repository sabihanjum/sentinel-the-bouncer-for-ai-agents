import json
import uuid
import shutil
import asyncio
from datetime import datetime, timezone
from pathlib import Path
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any, Dict, Optional

from app.auth.models import Principal
from app.auth.store import AuthStore
from app.gateway.approval_manager import ApprovalManager
from app.gateway.audit_logger import AuditLogger, sanitize
from app.gateway.authorization import Authorization, GatewayAuthorizer
from app.gateway.injection_detector import detect_injection
from app.gateway.policy_engine import POLICIES, validate_arguments
from app.gateway.proxy import MCPProxy


class SentinelGateway:
    def __init__(
        self, backend_dir: Path, audit_db: Path, auth_store: AuthStore | None = None
    ):
        self.proxy = MCPProxy(backend_dir)
        self.auth = auth_store or AuthStore(audit_db)
        self.authorizer = GatewayAuthorizer(self.auth)
        self.approvals = ApprovalManager(database_path=audit_db)
        self.audit = AuditLogger(audit_db)
        demo_dir = backend_dir.parent / "demo_data"
        sandbox = demo_dir / "sandbox"
        sandbox.mkdir(parents=True, exist_ok=True)
        for name in ("safe_document.txt", "malicious_document.txt"):
            source = demo_dir / name
            if source.exists():
                shutil.copy2(source, sandbox / name)

    async def discover_tools(self) -> list[dict]:
        async def discover(server: str) -> dict:
            try:
                tools = await self.proxy.list_tools(server)
                return {"name": server, "status": "connected", "tools": tools}
            except Exception as exc:
                return {
                    "name": server,
                    "status": "error",
                    "tools": [],
                    "error": type(exc).__name__,
                }

        return await asyncio.gather(*(discover(server) for server in ("filesystem", "database", "research")))

    async def execute(self, server: str, tool: str, arguments: Dict[str, Any],
                      session_id: str = "demo-session",
                      identity: Principal | None = None) -> dict:
        request_id = str(uuid.uuid4())
        key = f"{server}:{tool}"
        policy = POLICIES.get(key)
        now = datetime.now(timezone.utc).isoformat()

        path_values = []
        if server == "filesystem":
            if "path" in arguments:
                path_values.append(str(arguments["path"]))
            if "sandbox" in arguments:
                path_values.append(str(arguments["sandbox"]))
        for path_value in path_values:
            windows_path = PureWindowsPath(path_value)
            posix_path = PurePosixPath(path_value.replace("\\", "/"))
            if (
                windows_path.is_absolute()
                or posix_path.is_absolute()
                or ".." in windows_path.parts
                or ".." in posix_path.parts
            ):
                return self._record_decision(
                    now, request_id, session_id, server, tool, arguments,
                    "DESTRUCTIVE" if tool == "delete_file" else "READ",
                    "BLOCKED", "Path traversal or absolute paths are forbidden.",
                    "not_executed", "No MCP tool was called.",
                    identity=identity,
                )

        if not policy:
            return self._record_decision(
                now, request_id, session_id, server, tool, arguments,
                "UNKNOWN", "BLOCKED", "Unknown tools are denied by default.",
                "not_executed", "No MCP tool was called.",
                identity=identity,
            )

        valid, reason = validate_arguments(policy, arguments)
        if not valid:
            return self._record_decision(
                now, request_id, session_id, server, tool, arguments,
                policy.risk_category, "BLOCKED", reason,
                "not_executed", "Argument validation rejected the request.",
                identity=identity,
            )

        if policy.allowed_decision == "BLOCK":
            return self._record_decision(
                now, request_id, session_id, server, tool, arguments,
                policy.risk_category, "BLOCKED",
                policy.reason,
                "not_executed", "Hard policy prevented MCP execution.",
                identity=identity,
            )

        authorization = self.authorizer.authorize(identity, server, tool, arguments)
        if not authorization.allowed and not authorization.needs_approval:
            return self._record_decision(
                now, request_id, session_id, server, tool, arguments,
                policy.risk_category, "BLOCKED", authorization.reason,
                "not_executed", "No MCP tool was called.",
                identity=identity,
                resource_classification=authorization.classification,
            )

        requires_approval = (
            policy.allowed_decision == "REQUIRE_APPROVAL"
            or authorization.needs_approval
        )
        if requires_approval:
            if identity and "approvals.request" not in identity.permissions:
                return self._record_decision(
                    now, request_id, session_id, server, tool, arguments,
                    policy.risk_category, "BLOCKED",
                    "The authenticated user cannot request human approval.",
                    "not_executed", "No MCP tool was called.",
                    identity=identity,
                    resource_classification=authorization.classification,
                )
            required_roles = (
                authorization.required_approver_roles
                or self.authorizer.required_approver_roles(
                    identity, server, tool, authorization.classification
                )
                if identity else ()
            )
            item = self.approvals.create(
                request_id, server, tool, dict(arguments),
                policy.risk_category, "HIGH",
                authorization.reason if authorization.needs_approval else policy.reason,
                identity=identity,
                required_approver_roles=required_roles,
                resource_classification=authorization.classification,
            )
            return self._record_decision(
                now, request_id, session_id, server, tool, arguments,
                policy.risk_category, "PENDING_APPROVAL",
                item["reason"],
                "awaiting_approval", "No MCP tool was called until approval.",
                identity=identity,
                resource_classification=authorization.classification,
                approval_status="PENDING",
            )

        try:
            server_arguments = self._scoped_arguments(
                identity, server, tool, arguments, authorization
            )
            result = await self.proxy.call_tool(server, tool, server_arguments)
            if identity and server == "filesystem" and tool == "list_files":
                result = self._filter_filesystem_listing(identity, result)
            if identity and server == "filesystem" and tool == "write_file":
                self._register_written_resource(identity, arguments)
            injection_warning = self._scan_result(server, tool, result)
            response_summary = self._summarize(result)
            return self._record_decision(
                now, request_id, session_id, server, tool, arguments,
                policy.risk_category, "ALLOWED", policy.reason,
                "success", response_summary, result=result,
                injection_warning=injection_warning,
                identity=identity,
                resource_classification=authorization.classification,
            )
        except Exception as exc:
            return self._record_decision(
                now, request_id, session_id, server, tool, arguments,
                policy.risk_category, "ALLOWED", "MCP execution failed; no tool result was returned.",
                "failed", f"{type(exc).__name__}: MCP server unavailable or rejected the call.",
                injection_warning=None,
                identity=identity,
                resource_classification=authorization.classification,
            )

    async def approve(
        self,
        request_id: str,
        server_or_identity: str | Principal,
        tool: str | None = None,
        arguments: Dict[str, Any] | None = None,
        session_id: str = "demo-session",
        approver_id: Optional[str] = None,
        identity: Principal | None = None,
    ) -> dict:
        if isinstance(server_or_identity, Principal):
            identity = server_or_identity
            item = self.approvals.get(request_id)
            if item is None:
                return self._approval_block(request_id, "Approval request was not found or expired.", identity)
            server = item["server"]
            tool = item["tool"]
            arguments = item["arguments"]
            session_id = identity.session_id or session_id
            approver_id = identity.user_id
        else:
            server = server_or_identity
            item = self.approvals.get(request_id)
            if arguments is None and item:
                tool = item["tool"] if tool is None else tool
                arguments = item["arguments"]
        if tool is None or arguments is None:
            return self._approval_block(request_id, "Approval request was not found or expired.", identity)

        if identity:
            authorized, reason = self.approvals.authorize_approver(request_id, identity)
            if not authorized:
                return self._approval_block(request_id, reason, identity)

        valid, reason, item = self.approvals.validate(request_id, server, tool, arguments)
        if not valid:
            return self._record_decision(
                datetime.now(timezone.utc).isoformat(), request_id, session_id, server, tool, arguments,
                "WRITE", "BLOCKED", reason,
                "not_executed", "Approval validation rejected the request.",
                approver_id=approver_id, identity=identity, approval_status="BLOCKED",
            )
        policy = POLICIES.get(f"{server}:{tool}")
        if not policy or policy.allowed_decision == "BLOCK":
            return self._record_decision(
                datetime.now(timezone.utc).isoformat(), request_id, session_id,
                server, tool, arguments, "WRITE", "BLOCKED",
                "Separate hard policy prevented approval.",
                "not_executed", "No MCP tool was called.",
                approver_id=approver_id, identity=identity, approval_status="BLOCKED",
            )

        requester = None
        if identity:
            requester = self.auth.principal_for_user_id(item["requester_id"])
            if requester is None or (
                requester.organization_id != identity.organization_id
                and "super_admin" not in identity.roles
            ):
                return self._approval_block(
                    request_id, "The original requester is inactive or outside the approver's organization.",
                    identity, server, tool, arguments, item,
                )
            authorization = self.authorizer.authorize(
                requester, server, tool, arguments, approved=True
            )
            if not authorization.allowed:
                return self._approval_block(
                    request_id, f"Authorization changed before execution: {authorization.reason}",
                    identity, server, tool, arguments, item,
                )
        else:
            authorization = self.authorizer.authorize(None, server, tool, arguments, approved=True)

        if not self.approvals.record_approval(request_id, approver_id or "internal-system"):
            return self._record_decision(
                datetime.now(timezone.utc).isoformat(), request_id, session_id,
                server, tool, arguments, "WRITE", "BLOCKED",
                "Approval request was already decided, expired, or consumed.",
                "not_executed", "Replay attempts are rejected.",
                approver_id=approver_id, identity=identity, approval_status="BLOCKED",
            )
        consumed = self.approvals.consume(request_id)
        if not consumed:
            return self._record_decision(
                datetime.now(timezone.utc).isoformat(), request_id, session_id,
                server, tool, arguments, policy.risk_category, "BLOCKED",
                "Approval could not be consumed exactly once.",
                "not_executed", "No MCP tool was called.",
                approver_id=approver_id, identity=identity, approval_status="BLOCKED",
            )
        try:
            execution_identity = requester if identity else None
            server_arguments = self._scoped_arguments(
                execution_identity, server, tool, arguments, authorization, approved=True
            )
            result = await self.proxy.call_tool(server, tool, server_arguments)
            if execution_identity and server == "filesystem" and tool == "list_files":
                result = self._filter_filesystem_listing(execution_identity, result)
            if execution_identity and server == "filesystem" and tool == "write_file":
                self._register_written_resource(execution_identity, arguments)
            self.approvals.mark_execution(request_id, True)
            injection_warning = self._scan_result(server, tool, result)
            return self._record_decision(
                datetime.now(timezone.utc).isoformat(), request_id, session_id,
                server, tool, arguments, policy.risk_category, "ALLOWED",
                "Explicit approval validated and operation executed exactly once.",
                "success", self._summarize(result), result=result,
                injection_warning=injection_warning, approver_id=approver_id,
                identity=execution_identity, resource_classification=item["resource_classification"],
                approval_status="EXECUTED",
            )
        except Exception as exc:
            self.approvals.mark_execution(request_id, False)
            return self._record_decision(
                datetime.now(timezone.utc).isoformat(), request_id, session_id,
                server, tool, arguments, policy.risk_category, "ALLOWED",
                "Approved MCP execution failed; no tool result was returned.",
                "failed", f"{type(exc).__name__}: MCP server unavailable or rejected the call.",
                approver_id=approver_id, identity=requester, approval_status="FAILED",
            )

    def reject(self, request_id: str, reason: str = "Rejected by human operator.",
               session_id: str = "demo-session",
               approver_id: Optional[str] = None,
               identity: Principal | None = None) -> dict:
        if identity:
            authorized, authorization_reason = self.approvals.authorize_approver(request_id, identity)
            if not authorized:
                return self._approval_block(request_id, authorization_reason, identity)
            session_id = identity.session_id or session_id
            approver_id = identity.user_id
        item = self.approvals.get(request_id)
        if not item:
            return self._record_decision(
                datetime.now(timezone.utc).isoformat(), request_id, session_id, "", "", {},
                "UNKNOWN", "BLOCKED", "Approval request was not found.",
                "not_executed", "No MCP tool was called.",
                approver_id=approver_id, identity=identity, approval_status="BLOCKED",
            )
        rejected = self.approvals.reject(request_id, approver_id or "internal-system")
        if not rejected:
            return self._approval_block(
                request_id, "Approval request was already decided or expired.",
                identity, item["server"], item["tool"], item["arguments"], item,
            )
        return self._record_decision(
            datetime.now(timezone.utc).isoformat(), request_id, session_id,
            item["server"], item["tool"], item["arguments"],
            item["risk_category"], "BLOCKED", reason,
            "not_executed", "Rejected approval was never forwarded.",
            approver_id=approver_id, identity=identity,
            resource_classification=item.get("resource_classification"),
            approval_status="REJECTED",
        )

    def list_pending(
        self,
        organization_id: str | None = None,
        principal: Principal | None = None,
    ) -> list[dict]:
        return self.approvals.list_pending(organization_id, principal)

    def list_my_requests(self, user_id: str) -> list[dict]:
        with self.auth.connect() as connection:
            rows = connection.execute(
                """SELECT request_id, organization_id, server, tool, arguments,
                          risk_category, risk_level, resource_classification,
                          reason, status, created_at, expires_at, approver_id
                   FROM approval_requests WHERE requester_id = ?
                   ORDER BY created_at DESC LIMIT 100""",
                (user_id,),
            ).fetchall()
        return [
            {
                **{key: row[key] for key in (
                    "request_id", "organization_id", "server", "tool",
                    "risk_category", "risk_level", "resource_classification",
                    "reason", "status", "approver_id",
                )},
                "arguments": json.loads(row["arguments"]),
                "created_at": row["created_at"],
                "expires_at": row["expires_at"],
            }
            for row in rows
        ]

    async def close(self) -> None:
        await self.proxy.close()

    def _scoped_arguments(
        self,
        identity: Principal | None,
        server: str,
        tool: str,
        arguments: Dict[str, Any],
        authorization: Authorization,
        approved: bool = False,
    ) -> dict:
        if identity is None:
            return dict(arguments)
        scoped = dict(arguments)
        if server == "filesystem":
            tenant_root = PurePosixPath("organizations") / identity.organization_id
            if tool == "list_files":
                requested = PureWindowsPath(str(arguments.get("sandbox", "."))).as_posix()
                suffix = PurePosixPath() if requested in {"", "."} else PurePosixPath(requested)
                scoped["sandbox"] = (tenant_root / suffix).as_posix()
            elif "path" in arguments:
                requested = PureWindowsPath(str(arguments["path"])).as_posix()
                scoped["path"] = (tenant_root / PurePosixPath(requested)).as_posix()
        elif server == "database" and tool in {
            "read_records", "search_records", "insert_record", "update_record", "delete_record"
        }:
            scoped.update({
                "organization_id": identity.organization_id,
                "department_id": identity.department_id,
                "team_id": identity.team_id,
                "user_id": identity.user_id,
            })
            if tool != "insert_record":
                scoped["scope"] = authorization.scope
            if tool in {"read_records", "search_records"}:
                scoped["allowed_classifications"] = list(authorization.allowed_classifications)
                if (
                    arguments.get("table") == "employee_records"
                    and "employee" in identity.roles
                    and approved
                ):
                    scoped["scope"] = "user"
                    scoped["allowed_classifications"] = ["CONFIDENTIAL", "RESTRICTED"]
        return scoped

    def _filter_filesystem_listing(self, identity: Principal, result: Any) -> Any:
        if not isinstance(result, list):
            return result
        filtered = []
        for value in result:
            if not isinstance(value, str):
                continue
            path = PureWindowsPath(value).as_posix()
            if self.authorizer.may_view_resource(identity, path):
                filtered.append(path)
        return filtered

    def _register_written_resource(
        self, identity: Principal, arguments: Dict[str, Any]
    ) -> None:
        path = PureWindowsPath(str(arguments["path"])).as_posix()
        self.auth.register_resource(
            identity.organization_id,
            path,
            "INTERNAL",
            identity.department_id,
            identity.team_id,
            identity.user_id,
        )

    def _approval_block(
        self,
        request_id: str,
        reason: str,
        identity: Principal | None,
        server: str = "",
        tool: str = "",
        arguments: Dict[str, Any] | None = None,
        item: dict | None = None,
    ) -> dict:
        return self._record_decision(
            datetime.now(timezone.utc).isoformat(),
            request_id,
            identity.session_id if identity and identity.session_id else "approval-session",
            server or (item["server"] if item else ""),
            tool or (item["tool"] if item else ""),
            arguments or (item["arguments"] if item else {}),
            item.get("risk_category", "UNKNOWN") if item else "UNKNOWN",
            "BLOCKED",
            reason,
            "not_executed",
            "Approval authorization or integrity check rejected the request.",
            approver_id=identity.user_id if identity else None,
            identity=identity,
            resource_classification=item.get("resource_classification") if item else None,
            approval_status="BLOCKED",
        )

    def _scan_result(self, server: str, tool: str, result: Any) -> Optional[dict]:
        if server != "filesystem" or tool not in {"read_file", "list_files"}:
            if server == "research" and tool == "fetch_document":
                text = str(result)
                return detect_injection(text, "controlled research document", "controlled")
            return None
        text = str(result)
        return detect_injection(text, "local filesystem document", "untrusted")

    def _summarize(self, result: Any) -> str:
        if isinstance(result, list):
            return f"Operation completed; returned {len(result)} items."
        if isinstance(result, str):
            return f"Operation completed; returned {len(result)} characters."
        return "Operation completed."

    def _record_decision(self, timestamp: str, request_id: str, session_id: str,
                         server: str, tool: str, arguments: Dict[str, Any],
                         risk_category: str, decision: str, reason: str,
                         execution_status: str, response_summary: str,
                         result: Any = None, injection_warning: Optional[dict] = None,
                         approver_id: Optional[str] = None,
                         identity: Principal | None = None,
                         resource_classification: str | None = None,
                         approval_status: str | None = None) -> dict:
        safe_arguments = sanitize(arguments)
        self.audit.record({
            "timestamp": timestamp,
            "request_id": request_id,
            "session_id": identity.session_id if identity and identity.session_id else session_id,
            "server": server,
            "tool": tool,
            "arguments": safe_arguments,
            "risk_category": risk_category,
            "decision": decision,
            "reason": reason,
            "execution_status": execution_status,
            "response_summary": response_summary,
            "injection_warning": injection_warning,
            "approver_id": approver_id,
            "user_id": identity.user_id if identity else None,
            "user_name": identity.full_name if identity else None,
            "organization_id": identity.organization_id if identity else None,
            "roles": list(identity.roles) if identity else [],
            "department_id": identity.department_id if identity else None,
            "team_id": identity.team_id if identity else None,
            "resource_classification": resource_classification,
            "approval_status": approval_status,
            "security_warnings": [injection_warning] if injection_warning else [],
        })
        return {
            "decision": decision,
            "request_id": request_id,
            "reason": reason,
            "risk_category": risk_category,
            "server": server,
            "tool": tool,
            "arguments": safe_arguments,
            "result": result,
            "execution_status": execution_status,
            "injection_warning": injection_warning,
            "approver_id": approver_id,
            "resource_classification": resource_classification,
            "approval_status": approval_status,
        }
