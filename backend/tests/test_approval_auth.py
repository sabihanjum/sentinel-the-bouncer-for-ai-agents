import secrets
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app.main as main_module
from app.auth.security import hash_password
from app.auth.store import AuthStore
from app.gateway.approval_manager import ApprovalManager
from app.gateway.audit_logger import AuditLogger


PROJECT_DIR = Path(__file__).resolve().parents[2]
SANDBOX_DIR = PROJECT_DIR / "demo_data" / "sandbox"


@pytest.fixture
def auth_environment(tmp_path, monkeypatch):
    database_path = tmp_path / "sentinel-test.db"
    store = AuthStore(database_path)
    organization_id = store.create_organization("Approval Test Org", f"approval-{secrets.token_hex(4)}")
    other_organization_id = store.create_organization(
        "Other Test Org", f"other-{secrets.token_hex(4)}"
    )
    department_id = store.create_department(organization_id, "Human Resources")
    team_id = store.create_team(organization_id, department_id, "People Operations", None)
    finance_department_id = store.create_department(organization_id, "Finance")
    finance_team_id = store.create_team(
        organization_id, finance_department_id, "Accounting", None
    )
    requester_id = store.create_user(
        "Requester", f"requester-{secrets.token_hex(4)}@test.invalid",
        hash_password("RequesterTestPassword!2026"), organization_id,
        None, None, ["organization_admin"],
    )
    approver_id = store.create_user(
        "Approver", f"approver-{secrets.token_hex(4)}@test.invalid",
        hash_password("ApproverTestPassword!2026"), organization_id,
        None, None, ["super_admin"],
    )
    manager_id = store.create_user(
        "HR Manager", f"manager-{secrets.token_hex(4)}@test.invalid",
        hash_password("ManagerTestPassword!2026"), organization_id,
        department_id, team_id, ["department_manager"],
    )
    finance_manager_id = store.create_user(
        "Finance Manager", f"finance-{secrets.token_hex(4)}@test.invalid",
        hash_password("FinanceManagerTestPassword!2026"), organization_id,
        finance_department_id, finance_team_id, ["department_manager"],
    )
    employee_id = store.create_user(
        "HR Employee", f"employee-{secrets.token_hex(4)}@test.invalid",
        hash_password("EmployeeTestPassword!2026"), organization_id,
        department_id, team_id, ["employee"], manager_id=manager_id,
    )
    auditor_id = store.create_user(
        "Auditor", f"auditor-{secrets.token_hex(4)}@test.invalid",
        hash_password("AuditorTestPassword!2026"), organization_id,
        None, None, ["auditor"],
    )
    requester_token, _, _ = store.create_session(requester_id)
    approver_token, _, _ = store.create_session(approver_id)
    manager_token, _, _ = store.create_session(manager_id)
    finance_manager_token, _, _ = store.create_session(finance_manager_id)
    employee_token, _, _ = store.create_session(employee_id)
    auditor_token, _, _ = store.create_session(auditor_id)

    gateway = main_module.gateway
    monkeypatch.setattr(main_module, "auth_store", store)
    monkeypatch.setattr(gateway, "auth", store)
    monkeypatch.setattr(gateway.authorizer, "store", store)
    monkeypatch.setattr(gateway, "approvals", ApprovalManager(database_path=database_path))
    monkeypatch.setattr(gateway, "audit", AuditLogger(database_path))

    yield {
        "requester": {"Authorization": f"Bearer {requester_token}"},
        "approver": {"Authorization": f"Bearer {approver_token}"},
        "manager": {"Authorization": f"Bearer {manager_token}"},
        "finance_manager": {"Authorization": f"Bearer {finance_manager_token}"},
        "employee": {"Authorization": f"Bearer {employee_token}"},
        "auditor": {"Authorization": f"Bearer {auditor_token}"},
        "requester_id": requester_id,
        "approver_id": approver_id,
        "organization_id": organization_id,
        "other_organization_id": other_organization_id,
        "employee_id": employee_id,
        "employee_email": store.principal_for_user_id(employee_id).email,
        "store": store,
    }


def create_pending_write(client: TestClient, headers: dict[str, str], path: str) -> str:
    response = client.post(
        "/api/gateway/execute",
        headers=headers,
        json={
            "server": "filesystem",
            "tool": "write_file",
            "arguments": {"path": path, "content": "operator-approved content"},
            "session_id": "approval-auth-test",
        },
    )
    assert response.status_code == 200
    result = response.json()
    assert result["decision"] == "PENDING_APPROVAL"
    return result["request_id"]


def test_approval_api_requires_scoped_user_sessions(auth_environment):
    path = f"auth-check-{secrets.token_hex(8)}.txt"
    organization_path = SANDBOX_DIR / "organizations" / auth_environment["organization_id"] / path
    try:
        with TestClient(main_module.app) as client:
            assert client.get("/api/approvals").status_code == 401
            assert client.get(
                "/api/approvals", headers={"Authorization": "Bearer incorrect-token"}
            ).status_code == 401

            request_id = create_pending_write(client, auth_environment["requester"], path)
            self_approval = client.post(
                f"/api/approvals/{request_id}/approve",
                headers=auth_environment["requester"],
                json={},
            )
            assert self_approval.status_code == 409
            assert client.get(
                "/api/approvals", headers=auth_environment["requester"]
            ).json()["approvals"] == []

            listing = client.get(
                "/api/approvals", headers=auth_environment["approver"]
            )
            assert listing.status_code == 200
            assert any(item["request_id"] == request_id for item in listing.json()["approvals"])

            rejected = client.post(
                f"/api/approvals/{request_id}/reject",
                headers=auth_environment["approver"],
                json={"reason": "Denied by test reviewer."},
            )
            assert rejected.status_code == 200, rejected.text
            assert rejected.json()["approver_id"] == auth_environment["approver_id"]
            assert not organization_path.exists()
    finally:
        organization_path.unlink(missing_ok=True)


def test_approved_action_executes_once_and_audits_identity(auth_environment):
    path = f"auth-approved-{secrets.token_hex(8)}.txt"
    organization_path = SANDBOX_DIR / "organizations" / auth_environment["organization_id"] / path
    try:
        with TestClient(main_module.app) as client:
            request_id = create_pending_write(client, auth_environment["requester"], path)
            response = client.post(
                f"/api/approvals/{request_id}/approve",
                headers=auth_environment["approver"],
                json={},
            )
            assert response.status_code == 200
            result = response.json()
            assert result["execution_status"] == "success"
            assert result["approver_id"] == auth_environment["approver_id"]
            assert organization_path.read_text(encoding="utf-8") == "operator-approved content"

            audit = client.get(
                f"/api/audit/{request_id}", headers=auth_environment["requester"]
            ).json()
            assert audit["approver_id"] == auth_environment["approver_id"]
            assert "operator-approved content" not in str(audit)

            replay = client.post(
                f"/api/approvals/{request_id}/approve",
                headers=auth_environment["approver"],
                json={},
            )
            assert replay.status_code == 404
            assert organization_path.read_text(encoding="utf-8") == "operator-approved content"
    finally:
        organization_path.unlink(missing_ok=True)


def test_employee_sensitive_read_waits_for_in_scope_manager(auth_environment):
    with TestClient(main_module.app) as client:
        requested = client.post(
            "/api/gateway/execute",
            headers=auth_environment["employee"],
            json={
                "server": "database",
                "tool": "read_records",
                "arguments": {"table": "employee_records", "limit": 10},
            },
        )
        assert requested.status_code == 200
        pending = requested.json()
        assert pending["decision"] == "PENDING_APPROVAL"
        assert pending["execution_status"] == "awaiting_approval"

        out_of_scope_queue = client.get(
            "/api/approvals", headers=auth_environment["finance_manager"]
        ).json()["approvals"]
        assert all(item["request_id"] != pending["request_id"] for item in out_of_scope_queue)
        out_of_scope_approval = client.post(
            f"/api/approvals/{pending['request_id']}/approve",
            headers=auth_environment["finance_manager"],
            json={},
        )
        assert out_of_scope_approval.status_code == 409

        manager_queue = client.get(
            "/api/approvals", headers=auth_environment["manager"]
        ).json()["approvals"]
        assert any(item["request_id"] == pending["request_id"] for item in manager_queue)
        approved = client.post(
            f"/api/approvals/{pending['request_id']}/approve",
            headers=auth_environment["manager"],
            json={},
        )
        assert approved.status_code == 200
        assert approved.json()["execution_status"] == "success"
        assert approved.json()["result"] == []


def test_auditor_and_tenant_scope_cannot_bypass_gateway(auth_environment):
    with TestClient(main_module.app) as client:
        auditor_result = client.post(
            "/api/gateway/execute",
            headers=auth_environment["auditor"],
            json={
                "server": "database",
                "tool": "read_records",
                "arguments": {"table": "customers", "limit": 10},
            },
        )
        assert auditor_result.status_code == 200
        assert auditor_result.json()["decision"] == "BLOCKED"
        assert auditor_result.json()["execution_status"] == "not_executed"

        tampered_scope = client.post(
            "/api/gateway/execute",
            headers=auth_environment["requester"],
            json={
                "server": "database",
                "tool": "read_records",
                "arguments": {
                    "table": "customers",
                    "limit": 10,
                    "organization_id": auth_environment["other_organization_id"],
                },
            },
        )
        assert tampered_scope.json()["decision"] == "BLOCKED"
        assert tampered_scope.json()["execution_status"] == "not_executed"

        cross_tenant = client.get(
            f"/api/departments?organization_id={auth_environment['other_organization_id']}",
            headers=auth_environment["requester"],
        )
        assert cross_tenant.status_code == 403

        escalation = client.post(
            f"/api/users/{auth_environment['employee_id']}/roles",
            headers=auth_environment["requester"],
            json={"role": "super_admin"},
        )
        assert escalation.status_code == 403
        own_call = client.post(
            "/api/gateway/execute",
            headers=auth_environment["employee"],
            json={
                "server": "database",
                "tool": "read_records",
                "arguments": {"table": "customers", "limit": 10},
            },
        )
        assert own_call.json()["decision"] == "ALLOWED"

        own_audit = client.get(
            "/api/audit?limit=100", headers=auth_environment["employee"]
        ).json()["records"]
        assert own_audit
        assert all(record["user_id"] == auth_environment["employee_id"] for record in own_audit)


def test_login_failures_are_scoped_and_do_not_store_email(auth_environment):
    with TestClient(main_module.app) as client:
        response = client.post(
            "/api/auth/login",
            json={
                "email": auth_environment["employee_email"],
                "password": "DefinitelyWrongPassword!2026",
            },
        )
        assert response.status_code == 401
        events = client.get(
            "/api/security/events", headers=auth_environment["employee"]
        ).json()["events"]
        failed_login = next(event for event in events if event["tool"] == "login_failed")
        assert failed_login["user_id"] == auth_environment["employee_id"]

        with sqlite3.connect(auth_environment["store"].database_path) as connection:
            stored_values = str(connection.execute("SELECT email FROM auth_events").fetchall())
        assert auth_environment["employee_email"] not in stored_values


def test_organization_policy_can_only_add_restrictions(auth_environment):
    with TestClient(main_module.app) as client:
        created = client.post(
            "/api/access-policies",
            headers=auth_environment["requester"],
            json={
                "name": "Require safe document review",
                "resource_pattern": "filesystem:read_file",
                "action": "DENY",
                "required_roles": [],
                "classifications": [],
            },
        )
        assert created.status_code == 201

        denied = client.post(
            "/api/gateway/execute",
            headers=auth_environment["requester"],
            json={
                "server": "filesystem",
                "tool": "read_file",
                "arguments": {"path": "safe_document.txt"},
            },
        )
        assert denied.json()["decision"] == "BLOCKED"
        assert denied.json()["execution_status"] == "not_executed"
