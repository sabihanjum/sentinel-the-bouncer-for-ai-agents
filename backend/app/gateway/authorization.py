from dataclasses import dataclass
from typing import Any

from app.auth.models import Principal
from app.auth.store import AuthStore


TOOL_PERMISSIONS = {
    "filesystem:list_files": "filesystem.read",
    "filesystem:read_file": "filesystem.read",
    "filesystem:write_file": "filesystem.write",
    "filesystem:delete_file": "filesystem.delete",
    "database:list_tables": "database.read",
    "database:read_records": "database.read",
    "database:search_records": "database.read",
    "database:insert_record": "database.write",
    "database:update_record": "database.write",
    "database:delete_record": "database.delete",
    "research:search_documents": "research.read",
    "research:fetch_document": "research.read",
}

CLASSIFICATIONS = ("PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED")


@dataclass(frozen=True)
class Authorization:
    allowed: bool
    reason: str
    permission: str | None = None
    classification: str | None = None
    scope: str = "organization"
    allowed_classifications: tuple[str, ...] = CLASSIFICATIONS
    needs_approval: bool = False
    required_approver_roles: tuple[str, ...] = ()


class GatewayAuthorizer:
    def __init__(self, store: AuthStore):
        self.store = store

    def authorize(
        self,
        principal: Principal | None,
        server: str,
        tool: str,
        arguments: dict[str, Any],
        *,
        approved: bool = False,
    ) -> Authorization:
        if principal is None:
            return Authorization(True, "Internal gateway call passed the existing deterministic policy.")
        if not principal.active or principal.employment_status != "active":
            return Authorization(False, "Inactive users cannot access protected resources.")

        permission = TOOL_PERMISSIONS.get(f"{server}:{tool}")
        if not permission or permission not in principal.permissions:
            return Authorization(False, "The authenticated user lacks the required tool permission.", permission)

        if server == "database" and not self._is_org_admin(principal):
            if "team_lead" in principal.roles and not principal.team_id:
                return Authorization(False, "Team scope is required for database access.", permission)
            if "department_manager" in principal.roles and not principal.department_id:
                return Authorization(False, "Department scope is required for database access.", permission)
            if not principal.department_id:
                return Authorization(False, "Department scope is required for database access.", permission)

        scope, allowed_classes = self._scope(principal)
        configured_policies = self.store.matching_policies(
            principal.organization_id, f"{server}:{tool}"
        )
        for configured in configured_policies:
            if configured["hard_block"] or configured["action"] in {"DENY", "BLOCK"}:
                return Authorization(
                    False, "An active organization policy blocks this operation.",
                    permission, scope=scope, allowed_classifications=allowed_classes,
                )
            if configured["action"] == "REQUIRE_APPROVAL" and not approved:
                classification = (
                    "RESTRICTED"
                    if arguments.get("table") == "employee_records"
                    else "INTERNAL"
                )
                return Authorization(
                    False, "An active organization policy requires human approval.",
                    permission, classification, scope, allowed_classes, True,
                    tuple(configured["required_roles"])
                    or self.required_approver_roles(principal, server, tool, classification),
                )
        if server == "filesystem":
            if tool == "list_files":
                return Authorization(
                    True, "Filesystem listing is scoped to the authenticated organization.",
                    permission, scope=scope, allowed_classifications=allowed_classes,
                )
            path = str(arguments.get("path", ""))
            resource = self.store.get_resource(principal.organization_id, path)
            if tool == "write_file" and resource is None:
                return Authorization(
                    True, "New files are restricted to the authenticated organization and require approval.",
                    permission, "INTERNAL", scope=scope, allowed_classifications=allowed_classes,
                )
            if resource is None:
                return Authorization(False, "Resource is not registered for the authenticated organization.", permission)
            if not self._resource_scope_matches(principal, resource):
                return Authorization(False, "Resource is outside the authenticated user's department or team.", permission, resource["classification"])
            classification = resource["classification"]
            if classification in {"CONFIDENTIAL", "RESTRICTED"}:
                if self._has_grant(principal, permission, path, resource):
                    return Authorization(
                        True, "An explicit resource grant permits access within the tenant scope.",
                        permission, classification, scope, allowed_classes,
                    )
                if resource.get("owner_user_id") == principal.user_id and not approved:
                    return Authorization(
                        False, "Sensitive resource access requires manager approval.",
                        permission, classification, scope, allowed_classes, True,
                        self._approval_roles(principal, server, tool),
                    )
                if resource.get("owner_user_id") == principal.user_id and approved:
                    return Authorization(
                        True, "Approved access is limited to the resource owner's own file.",
                        permission, classification, "user", allowed_classes,
                    )
                return Authorization(False, "Sensitive resource access is not explicitly granted.", permission, classification)
            if classification == "INTERNAL" and resource.get("department_id") and not self._is_org_admin(principal):
                if resource["department_id"] != principal.department_id:
                    return Authorization(False, "Internal resource belongs to another department.", permission, classification)
            if classification not in CLASSIFICATIONS:
                return Authorization(False, "Unknown resource classification is denied by default.", permission, classification)
            return Authorization(
                True, "Resource classification and organizational scope permit this action.",
                permission, classification, scope, allowed_classes,
            )

        if server == "database":
            table = str(arguments.get("table", ""))
            if tool in {"read_records", "search_records"} and table == "employee_records":
                if not self._is_org_admin(principal) and principal.department_name != "Human Resources":
                    return Authorization(False, "Employee records are restricted to authorized HR staff.", permission, "RESTRICTED")
                if "department_manager" in principal.roles and principal.department_name == "Human Resources":
                    return Authorization(
                        True, "HR managers may read employee records within their department.",
                        permission, "RESTRICTED", "department",
                        ("PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"),
                    )
                if self._is_org_admin(principal) and self.store.has_resource_permission(
                    principal, permission, table, "RESTRICTED"
                ):
                    return Authorization(
                        True, "An explicit organization-scoped grant permits sensitive employee records.",
                        permission, "RESTRICTED", "organization", CLASSIFICATIONS,
                    )
                if "employee" in principal.roles and not approved:
                    return Authorization(
                        False, "Sensitive salary records require HR manager approval.",
                        permission, "RESTRICTED", "user", ("CONFIDENTIAL", "RESTRICTED"),
                        True, ("department_manager", "organization_admin"),
                    )
                if approved and "employee" in principal.roles:
                    return Authorization(
                        True, "Approved access is limited to the requester's own employee record.",
                        permission, "RESTRICTED", "user", ("CONFIDENTIAL", "RESTRICTED"),
                    )
                return Authorization(False, "Sensitive employee-record access is not explicitly granted.", permission, "RESTRICTED")
            if table == "hr_policies":
                if not self._is_org_admin(principal) and principal.department_name != "Human Resources":
                    return Authorization(False, "HR policy records are restricted to the HR department.", permission, "INTERNAL")
            if table not in {"customers", "projects", "employee_records", "hr_policies"} and tool in {
                "read_records", "search_records", "insert_record", "update_record", "delete_record"
            }:
                return Authorization(False, "Unknown database resources are denied by default.", permission)
            return Authorization(
                True, "Database access is tenant-scoped and filtered by organizational attributes.",
                permission, "INTERNAL", scope, allowed_classes,
            )

        return Authorization(
            True, "Controlled research resources are available under the user's research permission.",
            permission, "INTERNAL", scope, allowed_classes,
        )

    def may_view_resource(self, principal: Principal, path: str) -> bool:
        resource = self.store.get_resource(principal.organization_id, path)
        if resource is None or not self._resource_scope_matches(principal, resource):
            return False
        classification = resource["classification"]
        if classification in {"PUBLIC", "INTERNAL"}:
            if classification == "INTERNAL" and resource.get("department_id"):
                return self._is_org_admin(principal) or resource["department_id"] == principal.department_id
            return True
        if self._has_grant(principal, "filesystem.read", path, resource):
            return True
        return resource.get("owner_user_id") == principal.user_id

    def required_approver_roles(
        self, principal: Principal, server: str, tool: str, classification: str | None = None
    ) -> tuple[str, ...]:
        if classification == "RESTRICTED" and server == "database":
            return ("department_manager", "organization_admin")
        if "employee" in principal.roles or "guest" in principal.roles:
            return ("team_lead", "department_manager", "organization_admin")
        if "team_lead" in principal.roles:
            return ("department_manager", "organization_admin")
        if "department_manager" in principal.roles:
            return ("organization_admin",)
        if "organization_admin" in principal.roles:
            return ("super_admin",)
        return ("organization_admin", "super_admin")

    def _approval_roles(
        self, principal: Principal, server: str, tool: str
    ) -> tuple[str, ...]:
        if principal.department_name == "Human Resources":
            return ("department_manager", "organization_admin")
        return self.required_approver_roles(principal, server, tool, "RESTRICTED")

    def _scope(self, principal: Principal) -> tuple[str, tuple[str, ...]]:
        if "organization_admin" in principal.roles or "super_admin" in principal.roles:
            return "organization", CLASSIFICATIONS
        if "team_lead" in principal.roles:
            return "team", ("PUBLIC", "INTERNAL")
        if "department_manager" in principal.roles:
            return "department", ("PUBLIC", "INTERNAL", "CONFIDENTIAL")
        return "department", ("PUBLIC", "INTERNAL")

    def _is_org_admin(self, principal: Principal) -> bool:
        return bool({"organization_admin", "super_admin"} & set(principal.roles))

    def _resource_scope_matches(self, principal: Principal, resource: dict) -> bool:
        if resource["organization_id"] != principal.organization_id:
            return False
        if self._is_org_admin(principal):
            return True
        if resource.get("department_id") and resource["department_id"] != principal.department_id:
            return False
        if (
            resource.get("team_id")
            and "team_lead" in principal.roles
            and resource["team_id"] != principal.team_id
        ):
            return False
        return True

    def _has_grant(
        self, principal: Principal, permission: str, path: str, resource: dict
    ) -> bool:
        return self.store.has_resource_permission(
            principal,
            permission,
            path,
            resource["classification"],
            resource.get("department_id"),
            resource.get("team_id"),
        )
