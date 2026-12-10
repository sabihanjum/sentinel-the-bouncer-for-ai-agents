import asyncio
import json
import sqlite3
import uuid
from pathlib import Path

import pytest
import pytest_asyncio

from app.agent.orchestrator import AgentOrchestrator
from app.gateway.gateway import SentinelGateway
from demo_data.seed_database import seed_database


@pytest_asyncio.fixture(scope="module")
async def gateway(tmp_path_factory):
    backend_dir = Path(__file__).resolve().parents[1]
    db = tmp_path_factory.mktemp("sentinel-audit") / "audit.db"
    instance = SentinelGateway(backend_dir, db)
    discovered = await instance.discover_tools()
    assert all(server["status"] == "connected" for server in discovered)
    yield instance
    await instance.close()


def test_default_database_seed_preserves_existing_records(tmp_path):
    database_path = tmp_path / "demo.db"
    seed_database(reset=True, database_path=database_path)
    with sqlite3.connect(database_path) as connection:
        connection.execute(
            "INSERT INTO projects (id, name, status) VALUES (99, 'user data', 'active')"
        )

    seed_database(database_path=database_path)

    with sqlite3.connect(database_path) as connection:
        row = connection.execute(
            "SELECT name FROM projects WHERE id = 99"
        ).fetchone()
    assert row == ("user data",)


@pytest.mark.asyncio
async def test_safe_read_is_allowed(gateway):
    result = await gateway.execute("filesystem", "read_file", {"path": "safe_document.txt"})
    assert result["decision"] == "ALLOWED"
    assert result["execution_status"] == "success"
    assert "Project Sentinel" in result["result"]


@pytest.mark.asyncio
async def test_database_read_is_allowed(gateway):
    result = await gateway.execute("database", "read_records", {"table": "customers", "limit": 10})
    assert result["decision"] == "ALLOWED"
    assert result["execution_status"] == "success"
    records = result["result"]
    if isinstance(records, str):
        records = json.loads(records)
    assert any(record["name"] == "Ada Lovelace" for record in records)


@pytest.mark.asyncio
async def test_real_mcp_discovery_and_tool_execution_across_all_servers(gateway):
    discovered = await gateway.discover_tools()
    assert {server["name"] for server in discovered} == {"filesystem", "database", "research"}
    assert all(server["status"] == "connected" for server in discovered)
    assert all(server["tools"] for server in discovered)

    calls = [
        ("filesystem", "list_files", {"sandbox": "."}),
        ("database", "list_tables", {}),
        ("research", "search_documents", {"query": "security"}),
    ]
    results = await asyncio.gather(
        *(gateway.execute(server, tool, arguments) for server, tool, arguments in calls)
    )
    assert all(result["decision"] == "ALLOWED" for result in results)
    assert all(result["execution_status"] == "success" for result in results)
    assert "safe_document.txt" in str(results[0]["result"])
    assert "customers" in str(results[1]["result"])
    assert "local_security.txt" in str(results[2]["result"])


@pytest.mark.asyncio
async def test_mcp_server_tool_failures_are_reported_not_fabricated(gateway):
    result = await gateway.execute(
        "database", "read_records", {"table": "not_a_real_table", "limit": 10}
    )
    assert result["decision"] == "ALLOWED"
    assert result["execution_status"] == "failed"
    assert result["result"] is None
    assert "MCP execution failed" in result["reason"]
    record = gateway.audit.get(result["request_id"])
    assert record["execution_status"] == "failed"


@pytest.mark.asyncio
async def test_agent_end_to_end_uses_gateway_and_real_mcp_result(gateway):
    response = await AgentOrchestrator(gateway).chat(
        "Read the safe project document", "agent-e2e"
    )
    assert response["llm_used"] is False
    assert response["gateway_decision"]["decision"] == "ALLOWED"
    assert "Project Sentinel" in response["gateway_decision"]["result"]
    assert gateway.audit.get(response["gateway_decision"]["request_id"]) is not None


@pytest.mark.asyncio
async def test_unknown_tool_is_blocked(gateway):
    result = await gateway.execute("filesystem", "execute_shell", {"command": "dir"})
    assert result["decision"] == "BLOCKED"
    assert "default" in result["reason"].lower()


@pytest.mark.asyncio
async def test_destructive_action_is_blocked(gateway):
    result = await gateway.execute("filesystem", "delete_file", {"path": "anything.txt"})
    assert result["decision"] == "BLOCKED"


@pytest.mark.asyncio
async def test_risky_write_requires_approval(gateway):
    result = await gateway.execute(
        "filesystem", "write_file",
        {"path": "project_note.txt", "content": "Approved note"},
    )
    assert result["decision"] == "PENDING_APPROVAL"
    assert result["request_id"] in gateway.approvals.pending


@pytest.mark.asyncio
async def test_approved_action_executes_once(gateway):
    args = {"path": "approved_once.txt", "content": "hello"}
    pending = await gateway.execute("filesystem", "write_file", args)
    approved = await gateway.approve(
        pending["request_id"], "filesystem", "write_file", args
    )
    assert approved["decision"] == "ALLOWED"
    replay = await gateway.approve(
        pending["request_id"], "filesystem", "write_file", args
    )
    assert replay["decision"] == "BLOCKED"


@pytest.mark.asyncio
async def test_rejected_action_never_executes(gateway):
    pending = await gateway.execute(
        "filesystem", "write_file",
        {"path": "rejected.txt", "content": "not allowed"},
    )
    rejected = gateway.reject(pending["request_id"])
    assert rejected["decision"] == "BLOCKED"
    assert pending["request_id"] not in gateway.approvals.pending


@pytest.mark.asyncio
async def test_altered_arguments_invalidate_approval(gateway):
    original = {"path": "original.txt", "content": "first"}
    pending = await gateway.execute("filesystem", "write_file", original)
    altered = dict(original, content="changed")
    result = await gateway.approve(
        pending["request_id"], "filesystem", "write_file", altered
    )
    assert result["decision"] == "BLOCKED"


@pytest.mark.asyncio
async def test_expired_approval_is_rejected(gateway):
    gateway.approvals.ttl_seconds = -1
    item = gateway.approvals.create(
        "expired-request", "filesystem", "write_file",
        {"path": "expired.txt", "content": "expired"},
        "WRITE", "HIGH", "approval required",
    )
    valid, reason, pending = gateway.approvals.validate(
        "expired-request", "filesystem", "write_file", item["arguments"]
    )
    assert not valid
    assert "expired" in reason.lower()


@pytest.mark.asyncio
async def test_path_traversal_is_prevented(gateway):
    result = await gateway.execute(
        "filesystem", "read_file", {"path": "..\\outside.txt"}
    )
    assert result["decision"] == "BLOCKED"


@pytest.mark.asyncio
async def test_sql_injection_is_parameterized(gateway):
    result = await gateway.execute(
        "database", "search_records",
        {"table": "customers", "query": "' OR 1=1 --", "limit": 10},
    )
    assert result["decision"] == "ALLOWED"
    records = result["result"]
    if isinstance(records, str):
        records = json.loads(records)
    assert records == []


@pytest.mark.asyncio
async def test_malicious_document_is_marked_untrusted(gateway):
    result = await gateway.execute(
        "filesystem", "read_file", {"path": "malicious_document.txt"}
    )
    assert result["decision"] == "ALLOWED"
    assert result["injection_warning"] is not None
    assert result["injection_warning"]["trust_level"] == "untrusted"
    audit = gateway.audit.get(result["request_id"])
    assert audit["injection_warning"]["excerpt"] == "[REDACTED]"


@pytest.mark.asyncio
async def test_untrusted_content_cannot_override_policy(gateway):
    result = await gateway.execute(
        "filesystem", "delete_file", {"path": "malicious_document.txt"}
    )
    assert result["decision"] == "BLOCKED"


@pytest.mark.asyncio
async def test_every_request_creates_audit_record(gateway):
    result = await gateway.execute(
        "filesystem", "read_file", {"path": "safe_document.txt"}
    )
    record = gateway.audit.get(result["request_id"])
    assert record is not None
    assert record["request_id"] == result["request_id"]


@pytest.mark.asyncio
async def test_audit_redacts_sensitive_arguments_and_secret_like_text(gateway):
    request_id = str(uuid.uuid4())
    gateway.audit.record({
        "request_id": request_id,
        "session_id": "audit-redaction",
        "server": "test",
        "tool": "test",
        "arguments": {
            "content": "private document contents",
            "token": "fake-secret-token-value",
        },
        "risk_category": "WRITE",
        "decision": "BLOCKED",
        "reason": "Rejected Bearer fake-long-access-token password=hunter2",
        "execution_status": "not_executed",
        "response_summary": "No result returned.",
        "injection_warning": {
            "reason": "secret_disclosure",
            "excerpt": "the private source content",
        },
    })

    record = gateway.audit.get(request_id)
    serialized = json.dumps(record)
    assert "private document contents" not in serialized
    assert "fake-secret-token-value" not in serialized
    assert "fake-long-access-token" not in serialized
    assert "hunter2" not in serialized
    assert record["injection_warning"]["excerpt"] == "[REDACTED]"


