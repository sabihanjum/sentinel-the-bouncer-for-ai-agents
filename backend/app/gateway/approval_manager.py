import hashlib
import hmac
import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import RLock
from contextlib import contextmanager
from typing import Dict, Iterator, Optional

from app.auth.models import Principal


class ApprovalManager:
    def __init__(self, ttl_seconds: int = 300, database_path: Path | None = None):
        self.ttl_seconds = ttl_seconds
        self.database_path = Path(database_path) if database_path else None
        self.pending: Dict[str, dict] = {}
        self.lock = RLock()
        if self.database_path:
            self._load_pending()

    @staticmethod
    def argument_hash(server: str, tool: str, arguments: dict) -> str:
        payload = json.dumps(
            {"server": server, "tool": tool, "arguments": arguments},
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def create(
        self,
        request_id: str,
        server: str,
        tool: str,
        arguments: dict,
        risk_category: str,
        risk_level: str,
        reason: str,
        identity: Principal | None = None,
        required_approver_roles: tuple[str, ...] = (),
        resource_classification: str | None = None,
    ) -> dict:
        now = datetime.now(timezone.utc)
        item = {
            "request_id": request_id,
            "organization_id": identity.organization_id if identity else None,
            "requester_id": identity.user_id if identity else None,
            "requester_roles": list(identity.roles) if identity else [],
            "department_id": identity.department_id if identity else None,
            "team_id": identity.team_id if identity else None,
            "session_id": identity.session_id if identity else None,
            "server": server,
            "tool": tool,
            "arguments": json.loads(json.dumps(arguments)),
            "risk_category": risk_category,
            "risk_level": risk_level,
            "resource_classification": resource_classification,
            "reason": reason,
            "required_approver_roles": list(required_approver_roles),
            "status": "PENDING",
            "created_at": now,
            "expires_at": now + timedelta(seconds=self.ttl_seconds),
            "approver_id": None,
            "argument_hash": self.argument_hash(server, tool, arguments),
        }
        with self.lock:
            if self.database_path:
                with self._connect() as connection:
                    connection.execute(
                        """INSERT INTO approval_requests (
                               request_id, organization_id, requester_id, requester_roles,
                               department_id, team_id, session_id, server, tool, arguments,
                               argument_hash, risk_category, risk_level, resource_classification,
                               reason, required_approver_roles, status, created_at, expires_at
                           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)""",
                        (
                            item["request_id"],
                            item["organization_id"],
                            item["requester_id"],
                            json.dumps(item["requester_roles"]),
                            item["department_id"],
                            item["team_id"],
                            item["session_id"],
                            item["server"],
                            item["tool"],
                            json.dumps(item["arguments"], sort_keys=True),
                            item["argument_hash"],
                            item["risk_category"],
                            item["risk_level"],
                            item["resource_classification"],
                            item["reason"],
                            json.dumps(item["required_approver_roles"]),
                            item["created_at"].isoformat(),
                            item["expires_at"].isoformat(),
                        ),
                    )
                    connection.execute(
                        """INSERT INTO approval_steps (
                               id, request_id, step_order, required_roles
                           ) VALUES (?, ?, 1, ?)""",
                        (
                            str(uuid.uuid4()),
                            request_id,
                            json.dumps(item["required_approver_roles"]),
                        ),
                    )
            self.pending[request_id] = item
        return dict(item)

    def list_pending(
        self,
        organization_id: str | None = None,
        principal: Principal | None = None,
    ) -> list[dict]:
        now = datetime.now(timezone.utc)
        if not self.database_path:
            with self.lock:
                expired = [
                    key for key, item in self.pending.items()
                    if item["expires_at"] <= now
                ]
                for key in expired:
                    self.pending.pop(key, None)
                items = list(self.pending.values())
        else:
            with self._connect() as connection:
                connection.execute(
                    """UPDATE approval_requests SET status='EXPIRED'
                       WHERE status='PENDING' AND expires_at <= ?""",
                    (now.isoformat(),),
                )
                query = "SELECT * FROM approval_requests WHERE status='PENDING'"
                params: tuple[object, ...] = ()
                if organization_id is not None:
                    query += " AND organization_id = ?"
                    params = (organization_id,)
                rows = connection.execute(
                    query + " ORDER BY created_at", params
                ).fetchall()
                items = [self._row_to_item(row) for row in rows]
            with self.lock:
                self.pending = {item["request_id"]: item for item in items}
        if principal is not None:
            items = [
                item for item in items
                if self._can_review_item(principal, item)
            ]
        return [self._public_item(item) for item in items]

    @staticmethod
    def _can_review_item(principal: Principal, item: dict) -> bool:
        if (
            (
                principal.organization_id != item["organization_id"]
                and "super_admin" not in principal.roles
            )
            or principal.user_id == item["requester_id"]
            or "approvals.review" not in principal.permissions
        ):
            return False
        required_roles = set(item["required_approver_roles"])
        if required_roles and not required_roles.intersection(principal.roles):
            return False
        if "super_admin" in principal.roles or "organization_admin" in principal.roles:
            return True
        if "department_manager" in principal.roles:
            return principal.department_id == item["department_id"]
        if "team_lead" in principal.roles:
            return principal.team_id == item["team_id"]
        return False

    def get(self, request_id: str, include_approved: bool = False) -> dict | None:
        if not self.database_path:
            with self.lock:
                item = self.pending.get(request_id)
                if item and (include_approved or item.get("status") == "PENDING"):
                    return dict(item)
                return None
        statuses = "('PENDING', 'APPROVED')" if include_approved else "('PENDING')"
        with self._connect() as connection:
            row = connection.execute(
                f"""SELECT * FROM approval_requests
                    WHERE request_id = ? AND status IN {statuses}""",
                (request_id,),
            ).fetchone()
        if row is None:
            return None
        item = self._row_to_item(row)
        with self.lock:
            self.pending[request_id] = item
        return item

    def validate(
        self, request_id: str, server: str, tool: str, arguments: dict
    ) -> tuple[bool, str, Optional[dict]]:
        item = self.get(request_id)
        now = datetime.now(timezone.utc)
        if not item:
            return False, "Approval request was not found or is no longer pending.", None
        if item["expires_at"] <= now:
            self._set_status(request_id, "EXPIRED")
            return False, "Approval request has expired.", None
        stored_hash = self.argument_hash(item["server"], item["tool"], item["arguments"])
        if not hmac.compare_digest(item["argument_hash"], stored_hash):
            return False, "Stored approval arguments were modified.", None
        if item["server"] != server or item["tool"] != tool:
            return False, "Approval was rejected because the server or tool changed.", None
        actual_hash = self.argument_hash(server, tool, arguments)
        if not hmac.compare_digest(item["argument_hash"], actual_hash):
            return False, "Approval was rejected because the operation arguments changed.", None
        return True, "Approval validation succeeded.", item

    def authorize_approver(self, request_id: str, principal: Principal) -> tuple[bool, str]:
        item = self.get(request_id)
        if item is None:
            return False, "Approval request was not found or is no longer pending."
        if not principal.permissions.intersection({"approvals.review"}):
            return False, "Approver lacks the approvals.review permission."
        if principal.user_id == item["requester_id"]:
            return False, "Requesters cannot approve their own operations."
        if (
            principal.organization_id != item["organization_id"]
            and "super_admin" not in principal.roles
        ):
            return False, "Approver and request must belong to the same organization."
        required = set(item["required_approver_roles"])
        if required and not required.intersection(principal.roles):
            return False, "Approver role is not authorized for this approval stage."
        if "department_manager" in principal.roles:
            if not principal.department_id or principal.department_id != item["department_id"]:
                return False, "Department manager is outside the requester's department."
        elif "team_lead" in principal.roles:
            if not principal.team_id or principal.team_id != item["team_id"]:
                return False, "Team lead is outside the requester's team."
        elif "organization_admin" in principal.roles:
            pass
        elif "super_admin" in principal.roles:
            pass
        elif required:
            return False, "Approver is not in the required management hierarchy."
        return True, "Approver is authorized for this request."

    def record_approval(self, request_id: str, approver_id: str) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self.lock:
            if self.database_path:
                with self._connect() as connection:
                    connection.execute("BEGIN IMMEDIATE")
                    cursor = connection.execute(
                        """UPDATE approval_requests
                           SET status='APPROVED', approver_id=?, decision_at=?
                           WHERE request_id=? AND status='PENDING' AND expires_at > ?""",
                        (approver_id, now, request_id, now),
                    )
                    if cursor.rowcount != 1:
                        return False
                    connection.execute(
                        """UPDATE approval_steps SET approver_id=?, decision='APPROVED', decision_at=?
                           WHERE request_id=? AND step_order=1 AND decision IS NULL""",
                        (approver_id, now, request_id),
                    )
            else:
                item = self.pending.get(request_id)
                if item is None or item["expires_at"] <= datetime.now(timezone.utc):
                    return False
                item["status"] = "APPROVED"
                item["approver_id"] = approver_id
            if self.database_path:
                self.pending.pop(request_id, None)
            return True

    def consume(self, request_id: str) -> Optional[dict]:
        item = self.get(request_id, include_approved=True)
        if item is None:
            return None
        with self.lock:
            now = datetime.now(timezone.utc)
            if item["expires_at"] <= now:
                self._set_status(request_id, "EXPIRED")
                return None
            if self.database_path:
                with self._connect() as connection:
                    connection.execute("BEGIN IMMEDIATE")
                    cursor = connection.execute(
                        """UPDATE approval_requests SET status='EXECUTING'
                           WHERE request_id=? AND status='APPROVED' AND expires_at > ?""",
                        (request_id, now.isoformat()),
                    )
                    if cursor.rowcount != 1:
                        return None
            elif item["status"] != "APPROVED":
                return None
            item["status"] = "EXECUTING"
            self.pending.pop(request_id, None)
            return item

    def mark_execution(self, request_id: str, succeeded: bool) -> None:
        status = "EXECUTED" if succeeded else "FAILED"
        self._set_status(request_id, status)

    def reject(self, request_id: str, approver_id: str) -> dict | None:
        item = self.get(request_id)
        if item is None:
            return None
        now = datetime.now(timezone.utc).isoformat()
        with self.lock:
            if self.database_path:
                with self._connect() as connection:
                    connection.execute("BEGIN IMMEDIATE")
                    cursor = connection.execute(
                        """UPDATE approval_requests
                           SET status='REJECTED', approver_id=?, decision_at=?
                           WHERE request_id=? AND status='PENDING' AND expires_at > ?""",
                        (approver_id, now, request_id, now),
                    )
                    if cursor.rowcount != 1:
                        return None
                    connection.execute(
                        """UPDATE approval_steps SET approver_id=?, decision='REJECTED', decision_at=?
                           WHERE request_id=? AND step_order=1 AND decision IS NULL""",
                        (approver_id, now, request_id),
                    )
            else:
                if item["expires_at"] <= datetime.now(timezone.utc):
                    self.pending.pop(request_id, None)
                    return None
                item["status"] = "REJECTED"
                item["approver_id"] = approver_id
            self.pending.pop(request_id, None)
        item["status"] = "REJECTED"
        item["approver_id"] = approver_id
        return item

    def _set_status(self, request_id: str, status: str) -> None:
        with self.lock:
            if self.database_path:
                with self._connect() as connection:
                    connection.execute(
                        "UPDATE approval_requests SET status=? WHERE request_id=? AND status IN ('PENDING','APPROVED','EXECUTING')",
                        (status, request_id),
                    )
            item = self.pending.get(request_id)
            if item:
                item["status"] = status
                if status != "PENDING":
                    self.pending.pop(request_id, None)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.database_path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 10000")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _load_pending(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """UPDATE approval_requests SET status='EXPIRED'
                   WHERE status='PENDING' AND expires_at <= ?""",
                (datetime.now(timezone.utc).isoformat(),),
            )
            rows = connection.execute(
                "SELECT * FROM approval_requests WHERE status='PENDING'"
            ).fetchall()
        self.pending = {row["request_id"]: self._row_to_item(row) for row in rows}

    def _row_to_item(self, row: sqlite3.Row) -> dict:
        return {
            "request_id": row["request_id"],
            "organization_id": row["organization_id"],
            "requester_id": row["requester_id"],
            "requester_roles": json.loads(row["requester_roles"]),
            "department_id": row["department_id"],
            "team_id": row["team_id"],
            "session_id": row["session_id"],
            "server": row["server"],
            "tool": row["tool"],
            "arguments": json.loads(row["arguments"]),
            "argument_hash": row["argument_hash"],
            "risk_category": row["risk_category"],
            "risk_level": row["risk_level"],
            "resource_classification": row["resource_classification"],
            "reason": row["reason"],
            "required_approver_roles": json.loads(row["required_approver_roles"]),
            "status": row["status"],
            "created_at": datetime.fromisoformat(row["created_at"]),
            "expires_at": datetime.fromisoformat(row["expires_at"]),
            "approver_id": row["approver_id"],
        }

    def _public_item(self, item: dict) -> dict:
        return {
            key: value.isoformat() if isinstance(value, datetime) else value
            for key, value in item.items()
        }
