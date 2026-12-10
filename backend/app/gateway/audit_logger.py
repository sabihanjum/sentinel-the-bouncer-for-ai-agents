import csv
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Optional


SENSITIVE_KEYS = {
    "password", "password_hash", "token", "access_token", "refresh_token",
    "api_key", "apikey", "secret", "authorization", "cookie", "private_key",
    "content", "values", "query",
}
SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(password|passphrase|token|api[_ -]?key|secret|authorization)"
    r"(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
BEARER_VALUE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}")


def sanitize_text(value: str) -> str:
    value = BEARER_VALUE.sub("Bearer [REDACTED]", value)
    value = SECRET_ASSIGNMENT.sub(r"\1\2[REDACTED]", value)
    return value


def sanitize(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): "[REDACTED]" if str(key).lower() in SENSITIVE_KEYS else sanitize(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [sanitize(item) for item in value]
    return value


class AuditLogger:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _initialize(self):
        with self._connect() as conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS audit_log (
                    timestamp TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    server TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    arguments TEXT NOT NULL,
                    risk_category TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    execution_status TEXT NOT NULL,
                    response_summary TEXT NOT NULL,
                    injection_warning TEXT,
                    approver_id TEXT,
                    user_id TEXT,
                    user_name TEXT,
                    organization_id TEXT,
                    roles TEXT NOT NULL DEFAULT '[]',
                    department_id TEXT,
                    team_id TEXT,
                    resource_classification TEXT,
                    approval_status TEXT,
                    security_warnings TEXT
                )"""
            )
            columns = {
                row["name"] for row in conn.execute("PRAGMA table_info(audit_log)")
            }
            if "approver_id" not in columns:
                conn.execute("ALTER TABLE audit_log ADD COLUMN approver_id TEXT")
            migrations = {
                "user_id": "TEXT",
                "user_name": "TEXT",
                "organization_id": "TEXT",
                "roles": "TEXT NOT NULL DEFAULT '[]'",
                "department_id": "TEXT",
                "team_id": "TEXT",
                "resource_classification": "TEXT",
                "approval_status": "TEXT",
                "security_warnings": "TEXT",
            }
            for name, definition in migrations.items():
                if name not in columns:
                    conn.execute(f'ALTER TABLE audit_log ADD COLUMN "{name}" {definition}')
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit_log(decision)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_tool ON audit_log(tool)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_org ON audit_log(organization_id, timestamp)")

    def record(self, record: Dict[str, Any]) -> None:
        injection_warning = sanitize(record.get("injection_warning"))
        if isinstance(injection_warning, dict) and injection_warning.get("excerpt"):
            injection_warning["excerpt"] = "[REDACTED]"
        security_warnings = sanitize(record.get("security_warnings"))
        if isinstance(security_warnings, list):
            for warning in security_warnings:
                if isinstance(warning, dict) and warning.get("excerpt"):
                    warning["excerpt"] = "[REDACTED]"
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO audit_log (
                    timestamp, request_id, session_id, server, tool, arguments,
                    risk_category, decision, reason, execution_status,
                    response_summary, injection_warning, approver_id, user_id,
                    user_name, organization_id, roles, department_id, team_id,
                    resource_classification, approval_status, security_warnings
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    record.get("timestamp", datetime.now(timezone.utc).isoformat()),
                    record["request_id"],
                    record["session_id"],
                    record["server"],
                    record["tool"],
                    json.dumps(sanitize(record.get("arguments", {}))),
                    record["risk_category"],
                    record["decision"],
                    sanitize_text(str(record["reason"])),
                    record["execution_status"],
                    sanitize_text(str(record["response_summary"])),
                    json.dumps(injection_warning) if injection_warning else None,
                    record.get("approver_id"),
                    record.get("user_id"),
                    record.get("user_name"),
                    record.get("organization_id"),
                    json.dumps(record.get("roles", [])),
                    record.get("department_id"),
                    record.get("team_id"),
                    record.get("resource_classification"),
                    record.get("approval_status"),
                    json.dumps(security_warnings) if security_warnings else None,
                ),
            )

    def list(self, decision: Optional[str] = None, risk: Optional[str] = None, tool: Optional[str] = None,
             limit: int = 500, organization_id: Optional[str] = None,
             user_id: Optional[str] = None) -> list[Dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if decision:
            clauses.append("decision = ?")
            params.append(decision)
        if risk:
            clauses.append("risk_category = ?")
            params.append(risk)
        if tool:
            clauses.append("tool = ?")
            params.append(tool)
        if organization_id is not None:
            clauses.append("organization_id = ?")
            params.append(organization_id)
        if user_id is not None:
            clauses.append("user_id = ?")
            params.append(user_id)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log" + where + " ORDER BY rowid DESC LIMIT ?", params
            ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def get(
        self,
        request_id: str,
        organization_id: Optional[str] = None,
        user_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        clauses = ["request_id = ?"]
        params: list[Any] = [request_id]
        if organization_id is not None:
            clauses.append("organization_id = ?")
            params.append(organization_id)
        if user_id is not None:
            clauses.append("user_id = ?")
            params.append(user_id)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM audit_log WHERE " + " AND ".join(clauses) + " ORDER BY rowid DESC LIMIT 1",
                params,
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def _row_to_dict(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "timestamp": row["timestamp"],
            "request_id": row["request_id"],
            "session_id": row["session_id"],
            "server": row["server"],
            "tool": row["tool"],
            "arguments": json.loads(row["arguments"]),
            "risk_category": row["risk_category"],
            "decision": row["decision"],
            "reason": row["reason"],
            "execution_status": row["execution_status"],
            "response_summary": row["response_summary"],
            "injection_warning": json.loads(row["injection_warning"]) if row["injection_warning"] else None,
            "approver_id": row["approver_id"],
            "user_id": row["user_id"],
            "user_name": row["user_name"],
            "organization_id": row["organization_id"],
            "roles": json.loads(row["roles"] or "[]"),
            "department_id": row["department_id"],
            "team_id": row["team_id"],
            "resource_classification": row["resource_classification"],
            "approval_status": row["approval_status"],
            "security_warnings": json.loads(row["security_warnings"]) if row["security_warnings"] else [],
        }

    def export_csv(self, path: Path) -> None:
        rows = self.list(limit=10000)
        if not rows:
            path.write_text("", encoding="utf-8")
            return
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            for row in rows:
                writer.writerow({key: json.dumps(value) if isinstance(value, (dict, list)) else value for key, value in row.items()})
