import hashlib
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Iterator

from app.auth.models import Principal
from app.auth.rbac import PERMISSIONS, ROLE_NAMES, ROLE_PERMISSIONS
from app.auth.security import digest_session_token, new_session_token, verify_password


SCHEMA = """
CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS departments (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    UNIQUE (organization_id, name),
    UNIQUE (id, organization_id)
);
CREATE TABLE IF NOT EXISTS teams (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    department_id TEXT NOT NULL,
    name TEXT NOT NULL,
    manager_user_id TEXT,
    UNIQUE (organization_id, department_id, name),
    UNIQUE (id, organization_id),
    FOREIGN KEY (department_id, organization_id)
        REFERENCES departments(id, organization_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    organization_id TEXT NOT NULL REFERENCES organizations(id),
    department_id TEXT,
    team_id TEXT,
    manager_id TEXT REFERENCES users(id),
    employment_status TEXT NOT NULL DEFAULT 'active',
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at TEXT NOT NULL,
    FOREIGN KEY (department_id, organization_id)
        REFERENCES departments(id, organization_id),
    FOREIGN KEY (team_id, organization_id)
        REFERENCES teams(id, organization_id)
);
CREATE TABLE IF NOT EXISTS roles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS permissions (
    slug TEXT PRIMARY KEY,
    description TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS role_permissions (
    role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_slug TEXT NOT NULL REFERENCES permissions(slug) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_slug)
);
CREATE TABLE IF NOT EXISTS user_roles (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    assigned_by TEXT,
    assigned_at TEXT NOT NULL,
    PRIMARY KEY (user_id, role_id)
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS access_policies (
    id TEXT PRIMARY KEY,
    organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    resource_pattern TEXT NOT NULL,
    action TEXT NOT NULL,
    required_roles TEXT NOT NULL DEFAULT '[]',
    classifications TEXT NOT NULL DEFAULT '[]',
    hard_block INTEGER NOT NULL DEFAULT 0 CHECK (hard_block IN (0, 1)),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1))
);
CREATE TABLE IF NOT EXISTS resource_permissions (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    subject_type TEXT NOT NULL CHECK (subject_type IN ('user', 'role')),
    subject_id TEXT NOT NULL,
    permission TEXT NOT NULL,
    resource_pattern TEXT NOT NULL,
    department_id TEXT,
    team_id TEXT,
    classification TEXT,
    UNIQUE (organization_id, subject_type, subject_id, permission, resource_pattern)
);
CREATE TABLE IF NOT EXISTS resource_catalog (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    classification TEXT NOT NULL CHECK (
        classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED')
    ),
    department_id TEXT,
    team_id TEXT,
    owner_user_id TEXT,
    project_id TEXT,
    UNIQUE (organization_id, path)
);
CREATE TABLE IF NOT EXISTS approval_requests (
    request_id TEXT PRIMARY KEY,
    organization_id TEXT,
    requester_id TEXT,
    requester_roles TEXT NOT NULL DEFAULT '[]',
    department_id TEXT,
    team_id TEXT,
    session_id TEXT,
    server TEXT NOT NULL,
    tool TEXT NOT NULL,
    arguments TEXT NOT NULL,
    argument_hash TEXT NOT NULL,
    risk_category TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    resource_classification TEXT,
    reason TEXT NOT NULL,
    required_approver_roles TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (
        status IN ('PENDING', 'REJECTED', 'APPROVED', 'EXECUTING', 'EXECUTED', 'EXPIRED', 'FAILED')
    ),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    approver_id TEXT,
    decision_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_approval_org_status
    ON approval_requests(organization_id, status, expires_at);
CREATE TABLE IF NOT EXISTS approval_steps (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL REFERENCES approval_requests(request_id) ON DELETE CASCADE,
    step_order INTEGER NOT NULL,
    required_roles TEXT NOT NULL DEFAULT '[]',
    approver_id TEXT,
    decision TEXT,
    decision_at TEXT,
    UNIQUE (request_id, step_order)
);
CREATE TABLE IF NOT EXISTS auth_events (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    event_type TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    organization_id TEXT,
    user_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_auth_events_created ON auth_events(created_at);
CREATE INDEX IF NOT EXISTS idx_users_org ON users(organization_id, active);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, expires_at);
"""


class AuthStore:
    def __init__(self, database_path: Path, session_ttl_seconds: int = 3600):
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.session_ttl_seconds = max(60, session_ttl_seconds)
        self.initialize()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.database_path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        with self.connect() as connection:
            connection.executescript(SCHEMA)
            auth_event_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(auth_events)")
            }
            for name in ("organization_id", "user_id"):
                if name not in auth_event_columns:
                    connection.execute(f"ALTER TABLE auth_events ADD COLUMN {name} TEXT")
            for slug, description in PERMISSIONS.items():
                connection.execute(
                    "INSERT OR IGNORE INTO permissions (slug, description) VALUES (?, ?)",
                    (slug, description),
                )
            for role_slug, role_name in ROLE_NAMES.items():
                connection.execute(
                    "INSERT OR IGNORE INTO roles (id, name, slug) VALUES (?, ?, ?)",
                    (role_slug, role_name, role_slug),
                )
                connection.execute(
                    "DELETE FROM role_permissions WHERE role_id = ?", (role_slug,)
                )
                for permission in ROLE_PERMISSIONS[role_slug]:
                    connection.execute(
                        "INSERT OR IGNORE INTO role_permissions (role_id, permission_slug) VALUES (?, ?)",
                        (role_slug, permission),
                    )

    def authenticate(self, email: str, password: str) -> Principal | None:
        normalized_email = email.strip().lower()
        with self.connect() as connection:
            row = connection.execute(
                "SELECT id, password_hash, active, employment_status FROM users WHERE email = ?",
                (normalized_email,),
            ).fetchone()
        if (
            row is None
            or not row["active"]
            or row["employment_status"] != "active"
            or not verify_password(password, row["password_hash"])
        ):
            self.record_auth_event(normalized_email, "login_failed", "Invalid credentials or inactive account.")
            return None
        self.record_auth_event(normalized_email, "login_succeeded", "A user session was authenticated.")
        return self.principal_for_user_id(row["id"])

    def record_auth_event(self, email: str, event_type: str, reason: str) -> None:
        normalized_email = email.strip().lower()[:320]
        email_hash = hashlib.sha256(normalized_email.encode("utf-8")).hexdigest()
        with self.connect() as connection:
            user = connection.execute(
                "SELECT id, organization_id FROM users WHERE email = ? COLLATE NOCASE",
                (normalized_email,),
            ).fetchone()
            connection.execute(
                """INSERT INTO auth_events (
                       id, email, event_type, reason, created_at, organization_id, user_id
                   ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    str(uuid.uuid4()), email_hash, event_type, reason, self._now(),
                    user["organization_id"] if user else None,
                    user["id"] if user else None,
                ),
            )

    def create_session(self, user_id: str) -> tuple[str, str, str]:
        token = new_session_token()
        session_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=self.session_ttl_seconds)
        with self.connect() as connection:
            connection.execute(
                """INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (
                    session_id,
                    user_id,
                    digest_session_token(token),
                    now.isoformat(),
                    expires.isoformat(),
                ),
            )
        return token, session_id, expires.isoformat()

    def resolve_session(self, token: str) -> Principal | None:
        token_hash = digest_session_token(token)
        now = self._now()
        with self.connect() as connection:
            session = connection.execute(
                """SELECT id, user_id FROM sessions
                   WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?""",
                (token_hash, now),
            ).fetchone()
        if session is None:
            return None
        return self.principal_for_user_id(
            session["user_id"], session_id=session["id"], token_hash=token_hash
        )

    def revoke_session(self, token_hash: str | None) -> None:
        if not token_hash:
            return
        with self.connect() as connection:
            connection.execute(
                "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
                (self._now(), token_hash),
            )

    def principal_for_user_id(
        self,
        user_id: str,
        session_id: str | None = None,
        token_hash: str | None = None,
    ) -> Principal | None:
        with self.connect() as connection:
            row = connection.execute(
                """SELECT u.*, o.name AS organization_name,
                          d.name AS department_name, t.name AS team_name
                   FROM users u
                   JOIN organizations o ON o.id = u.organization_id AND o.active = 1
                   LEFT JOIN departments d ON d.id = u.department_id
                   LEFT JOIN teams t ON t.id = u.team_id
                   WHERE u.id = ?""",
                (user_id,),
            ).fetchone()
            if row is None or not row["active"] or row["employment_status"] != "active":
                return None
            role_rows = connection.execute(
                """SELECT r.slug
                   FROM user_roles ur JOIN roles r ON r.id = ur.role_id
                   WHERE ur.user_id = ? ORDER BY r.slug""",
                (user_id,),
            ).fetchall()
            roles = tuple(item["slug"] for item in role_rows)
            if not roles:
                return None
            permission_rows = connection.execute(
                """SELECT DISTINCT rp.permission_slug
                   FROM user_roles ur
                   JOIN role_permissions rp ON rp.role_id = ur.role_id
                   WHERE ur.user_id = ?""",
                (user_id,),
            ).fetchall()
        return Principal(
            user_id=row["id"],
            full_name=row["full_name"],
            email=row["email"],
            organization_id=row["organization_id"],
            organization_name=row["organization_name"],
            department_id=row["department_id"],
            department_name=row["department_name"],
            team_id=row["team_id"],
            team_name=row["team_name"],
            manager_id=row["manager_id"],
            employment_status=row["employment_status"],
            active=bool(row["active"]),
            roles=roles,
            permissions=frozenset(item["permission_slug"] for item in permission_rows),
            session_id=session_id,
            token_hash=token_hash,
        )

    def create_user(
        self,
        full_name: str,
        email: str,
        password_hash: str,
        organization_id: str,
        department_id: str | None,
        team_id: str | None,
        role_slugs: list[str],
        assigned_by: str | None = None,
        manager_id: str | None = None,
    ) -> str:
        user_id = str(uuid.uuid4())
        normalized_email = email.strip().lower()
        now = self._now()
        with self.connect() as connection:
            connection.execute(
                """INSERT INTO users (
                       id, full_name, email, password_hash, organization_id,
                       department_id, team_id, manager_id, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    user_id,
                    full_name.strip(),
                    normalized_email,
                    password_hash,
                    organization_id,
                    department_id,
                    team_id,
                    manager_id,
                    now,
                ),
            )
            for role_slug in sorted(set(role_slugs)):
                if not connection.execute(
                    "SELECT 1 FROM roles WHERE id = ?", (role_slug,)
                ).fetchone():
                    raise ValueError(f"Unknown role: {role_slug}")
                connection.execute(
                    "INSERT INTO user_roles (user_id, role_id, assigned_by, assigned_at) VALUES (?, ?, ?, ?)",
                    (user_id, role_slug, assigned_by, now),
                )
        return user_id

    def assign_role(self, user_id: str, role_slug: str, assigned_by: str | None) -> None:
        with self.connect() as connection:
            if not connection.execute("SELECT 1 FROM users WHERE id = ?", (user_id,)).fetchone():
                raise ValueError("User not found.")
            if not connection.execute("SELECT 1 FROM roles WHERE id = ?", (role_slug,)).fetchone():
                raise ValueError("Role not found.")
            connection.execute(
                """INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_by, assigned_at)
                   VALUES (?, ?, ?, ?)""",
                (user_id, role_slug, assigned_by, self._now()),
            )

    def set_user_active(self, user_id: str, active: bool) -> None:
        with self.connect() as connection:
            cursor = connection.execute(
                "UPDATE users SET active = ? WHERE id = ?", (int(active), user_id)
            )
            if cursor.rowcount == 0:
                raise ValueError("User not found.")
            if not active:
                connection.execute(
                    "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                    (self._now(), user_id),
                )

    def list_organizations(self) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT id, slug, name, active, created_at FROM organizations ORDER BY name"
            ).fetchall()
        return [dict(row) for row in rows]

    def list_departments(self, organization_id: str) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT id, organization_id, name FROM departments WHERE organization_id = ? ORDER BY name",
                (organization_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_teams(self, organization_id: str) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute(
                """SELECT id, organization_id, department_id, name, manager_user_id
                   FROM teams WHERE organization_id = ? ORDER BY department_id, name""",
                (organization_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_users(
        self,
        organization_id: str,
        department_id: str | None = None,
        team_id: str | None = None,
    ) -> list[dict]:
        clauses = ["u.organization_id = ?"]
        params: list[str] = [organization_id]
        if department_id is not None:
            clauses.append("u.department_id = ?")
            params.append(department_id)
        if team_id is not None:
            clauses.append("u.team_id = ?")
            params.append(team_id)
        with self.connect() as connection:
            rows = connection.execute(
                """SELECT u.id, u.full_name, u.email, u.organization_id,
                          u.department_id, u.team_id, u.manager_id,
                          u.employment_status, u.active,
                          d.name AS department_name, t.name AS team_name
                   FROM users u
                   LEFT JOIN departments d ON d.id = u.department_id
                   LEFT JOIN teams t ON t.id = u.team_id
                   WHERE """ + " AND ".join(clauses) + " ORDER BY u.full_name",
                params,
            ).fetchall()
            output = []
            for row in rows:
                item = dict(row)
                item["roles"] = [
                    role["slug"]
                    for role in connection.execute(
                        """SELECT r.slug FROM user_roles ur
                           JOIN roles r ON r.id = ur.role_id
                           WHERE ur.user_id = ? ORDER BY r.slug""",
                        (row["id"],),
                    ).fetchall()
                ]
                output.append(item)
        return output

    def get_user_record(self, user_id: str) -> dict | None:
        with self.connect() as connection:
            row = connection.execute(
                """SELECT id, organization_id, department_id, team_id, active
                   FROM users WHERE id = ?""",
                (user_id,),
            ).fetchone()
        return dict(row) if row else None

    def list_roles(self) -> list[dict]:
        with self.connect() as connection:
            roles = connection.execute(
                "SELECT id, name, slug FROM roles ORDER BY name"
            ).fetchall()
            return [
                {
                    **dict(role),
                    "permissions": [
                        row["permission_slug"]
                        for row in connection.execute(
                            "SELECT permission_slug FROM role_permissions WHERE role_id = ? ORDER BY permission_slug",
                            (role["id"],),
                        ).fetchall()
                    ],
                }
                for role in roles
            ]

    def list_permissions(self) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT slug, description FROM permissions ORDER BY slug"
            ).fetchall()
        return [dict(row) for row in rows]

    def list_policies(self, organization_id: str) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute(
                """SELECT id, organization_id, name, resource_pattern, action,
                          required_roles, classifications, hard_block, active
                   FROM access_policies
                   WHERE organization_id = ? OR organization_id IS NULL
                   ORDER BY name""",
                (organization_id,),
            ).fetchall()
        return [
            {
                **{key: row[key] for key in ("id", "organization_id", "name", "resource_pattern", "action")},
                "required_roles": json.loads(row["required_roles"]),
                "classifications": json.loads(row["classifications"]),
                "hard_block": bool(row["hard_block"]),
                "active": bool(row["active"]),
            }
            for row in rows
        ]

    def matching_policies(self, organization_id: str, resource_pattern: str) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute(
                """SELECT action, resource_pattern, required_roles, classifications, hard_block
                   FROM access_policies
                   WHERE active = 1 AND (organization_id = ? OR organization_id IS NULL)""",
                (organization_id,),
            ).fetchall()
        return [
            {
                "action": row["action"].upper(),
                "required_roles": json.loads(row["required_roles"]),
                "classifications": json.loads(row["classifications"]),
                "hard_block": bool(row["hard_block"]),
            }
            for row in rows
            if fnmatchcase(resource_pattern, row["resource_pattern"])
        ]

    def add_access_policy(
        self,
        organization_id: str,
        name: str,
        resource_pattern: str,
        action: str,
        required_roles: list[str],
        classifications: list[str],
    ) -> str:
        policy_id = str(uuid.uuid4())
        with self.connect() as connection:
            connection.execute(
                """INSERT INTO access_policies (
                       id, organization_id, name, resource_pattern, action,
                       required_roles, classifications, hard_block, active
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 1)""",
                (
                    policy_id,
                    organization_id,
                    name.strip(),
                    resource_pattern,
                    action,
                    json.dumps(sorted(set(required_roles))),
                    json.dumps(sorted(set(classifications))),
                ),
            )
        return policy_id

    def get_resource(self, organization_id: str, path: str) -> dict | None:
        with self.connect() as connection:
            row = connection.execute(
                """SELECT organization_id, path, classification, department_id,
                          team_id, owner_user_id, project_id
                   FROM resource_catalog WHERE organization_id = ? AND path = ?""",
                (organization_id, path),
            ).fetchone()
        return dict(row) if row else None

    def register_resource(
        self,
        organization_id: str,
        path: str,
        classification: str,
        department_id: str | None,
        team_id: str | None,
        owner_user_id: str | None,
    ) -> None:
        resource_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"sentinel:{organization_id}:{path}"))
        with self.connect() as connection:
            connection.execute(
                """INSERT INTO resource_catalog (
                       id, organization_id, path, classification,
                       department_id, team_id, owner_user_id
                   ) VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(organization_id, path) DO UPDATE SET
                       classification=excluded.classification,
                       department_id=excluded.department_id,
                       team_id=excluded.team_id,
                       owner_user_id=excluded.owner_user_id""",
                (
                    resource_id, organization_id, path, classification,
                    department_id, team_id, owner_user_id,
                ),
            )

    def has_resource_permission(
        self,
        principal: Principal,
        permission: str,
        resource_pattern: str,
        classification: str | None = None,
        department_id: str | None = None,
        team_id: str | None = None,
    ) -> bool:
        with self.connect() as connection:
            grants = connection.execute(
                """SELECT subject_type, subject_id, resource_pattern,
                          department_id, team_id, classification
                   FROM resource_permissions
                   WHERE organization_id = ? AND permission = ?""",
                (principal.organization_id, permission),
            ).fetchall()
        for grant in grants:
            subject_matches = (
                grant["subject_type"] == "user" and grant["subject_id"] == principal.user_id
            ) or (
                grant["subject_type"] == "role" and grant["subject_id"] in principal.roles
            )
            if not subject_matches or not fnmatchcase(resource_pattern, grant["resource_pattern"]):
                continue
            if grant["department_id"] and grant["department_id"] != department_id:
                continue
            if grant["team_id"] and grant["team_id"] != team_id:
                continue
            if grant["classification"] and grant["classification"] != classification:
                continue
            return True
        return False

    def create_organization(self, name: str, slug: str) -> str:
        organization_id = str(uuid.uuid4())
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO organizations (id, slug, name, created_at) VALUES (?, ?, ?, ?)",
                (organization_id, slug, name.strip(), self._now()),
            )
        return organization_id

    def create_department(self, organization_id: str, name: str) -> str:
        department_id = str(uuid.uuid4())
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO departments (id, organization_id, name) VALUES (?, ?, ?)",
                (department_id, organization_id, name.strip()),
            )
        return department_id

    def create_team(
        self, organization_id: str, department_id: str, name: str, manager_user_id: str | None
    ) -> str:
        team_id = str(uuid.uuid4())
        with self.connect() as connection:
            connection.execute(
                """INSERT INTO teams (id, organization_id, department_id, name, manager_user_id)
                   VALUES (?, ?, ?, ?, ?)""",
                (team_id, organization_id, department_id, name.strip(), manager_user_id),
            )
        return team_id

    def list_auth_events(
        self,
        limit: int = 100,
        organization_id: str | None = None,
        user_id: str | None = None,
        include_unassociated: bool = False,
    ) -> list[dict]:
        clauses = []
        params: list[object] = []
        if organization_id is not None:
            clauses.append("organization_id = ?")
            params.append(organization_id)
        if user_id is not None:
            clauses.append("user_id = ?")
            params.append(user_id)
        if include_unassociated:
            clauses.append("organization_id IS NULL")
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        params.append(limit)
        with self.connect() as connection:
            rows = connection.execute(
                """SELECT id, event_type, reason, created_at, organization_id, user_id
                   FROM auth_events""" + where + " ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
        return [dict(row) for row in rows]

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()
