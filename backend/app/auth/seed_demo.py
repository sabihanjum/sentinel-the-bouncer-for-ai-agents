import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

from app.auth.security import hash_password
from app.auth.store import AuthStore
from app.config import AUDIT_DATABASE_PATH, DATA_DIR
from demo_data.seed_database import seed_database


ORGANIZATIONS = {
    "org_acme": ("acme", "Acme Technologies"),
    "org_nova": ("nova", "Nova Technologies"),
}
DEPARTMENTS = {
    "dept_acme_hr": ("org_acme", "Human Resources"),
    "dept_acme_engineering": ("org_acme", "Engineering"),
    "dept_acme_finance": ("org_acme", "Finance"),
    "dept_acme_it": ("org_acme", "IT"),
    "dept_nova_hr": ("org_nova", "Human Resources"),
    "dept_nova_engineering": ("org_nova", "Engineering"),
    "dept_nova_finance": ("org_nova", "Finance"),
}
TEAMS = {
    "team_acme_hr": ("org_acme", "dept_acme_hr", "People Operations", "user_acme_hr_manager"),
    "team_acme_engineering": ("org_acme", "dept_acme_engineering", "Platform", "user_acme_eng_manager"),
    "team_acme_finance": ("org_acme", "dept_acme_finance", "Accounting", None),
    "team_acme_it": ("org_acme", "dept_acme_it", "Infrastructure", "user_acme_it_manager"),
    "team_nova_hr": ("org_nova", "dept_nova_hr", "People Operations", None),
    "team_nova_engineering": ("org_nova", "dept_nova_engineering", "Platform", None),
    "team_nova_finance": ("org_nova", "dept_nova_finance", "Accounting", None),
}
USERS = (
    ("user_sentinel_admin", "Sentinel Platform Admin", "platform.admin@sentinel.test", "org_acme", None, None, None, "super_admin"),
    ("user_acme_admin", "Avery Bennett", "admin@acme.test", "org_acme", None, None, None, "organization_admin"),
    ("user_acme_hr_manager", "Morgan Chen", "hr.manager@acme.test", "org_acme", "dept_acme_hr", "team_acme_hr", None, "department_manager"),
    ("user_acme_hr_employee", "Priya Sharma", "hr.employee@acme.test", "org_acme", "dept_acme_hr", "team_acme_hr", "user_acme_hr_manager", "employee"),
    ("user_acme_it_manager", "Taylor Kim", "it.manager@acme.test", "org_acme", "dept_acme_it", "team_acme_it", None, "department_manager"),
    ("user_acme_eng_manager", "Robin Park", "eng.manager@acme.test", "org_acme", "dept_acme_engineering", "team_acme_engineering", None, "department_manager"),
    ("user_acme_team_lead", "Sam Rivera", "teamlead@acme.test", "org_acme", "dept_acme_engineering", "team_acme_engineering", "user_acme_eng_manager", "team_lead"),
    ("user_acme_developer", "Jordan Lee", "developer@acme.test", "org_acme", "dept_acme_engineering", "team_acme_engineering", "user_acme_team_lead", "employee"),
    ("user_acme_auditor", "Casey Patel", "auditor@acme.test", "org_acme", None, None, None, "auditor"),
    ("user_nova_admin", "Riley Diaz", "admin@nova.test", "org_nova", None, None, None, "organization_admin"),
    ("user_nova_developer", "Alex Morgan", "developer@nova.test", "org_nova", "dept_nova_engineering", "team_nova_engineering", "user_nova_admin", "employee"),
    ("user_nova_auditor", "Jamie Brooks", "auditor@nova.test", "org_nova", None, None, None, "auditor"),
)


def seed_enterprise_demo(
    database_path: Path = AUDIT_DATABASE_PATH,
    demo_database_path: Path | None = None,
    sandbox_path: Path | None = None,
    *,
    password: str,
) -> None:
    AuthStore(database_path)
    demo_database = demo_database_path or DATA_DIR / "demo.db"
    seed_database(database_path=demo_database)
    sandbox = sandbox_path or DATA_DIR / "sandbox"
    password_hashes: dict[str, str] = {}
    now = datetime.now(timezone.utc).isoformat()

    with sqlite3.connect(database_path) as connection:
        connection.execute("PRAGMA foreign_keys = ON")
        for organization_id, (slug, name) in ORGANIZATIONS.items():
            connection.execute(
                """INSERT INTO organizations (id, slug, name, created_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET slug=excluded.slug, name=excluded.name""",
                (organization_id, slug, name, now),
            )
        for department_id, (organization_id, name) in DEPARTMENTS.items():
            connection.execute(
                """INSERT INTO departments (id, organization_id, name)
                   VALUES (?, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET name=excluded.name""",
                (department_id, organization_id, name),
            )
        for team_id, (organization_id, department_id, name, manager_id) in TEAMS.items():
            connection.execute(
                """INSERT INTO teams (id, organization_id, department_id, name, manager_user_id)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET
                       department_id=excluded.department_id,
                       name=excluded.name,
                       manager_user_id=excluded.manager_user_id""",
                (team_id, organization_id, department_id, name, manager_id),
            )

        for user_id, full_name, email, org_id, dept_id, team_id, manager_id, role in USERS:
            password_hashes[email] = password_hashes.get(email) or hash_password(password)
            connection.execute(
                """INSERT INTO users (
                       id, full_name, email, password_hash, organization_id,
                       department_id, team_id, manager_id, employment_status, active, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?)
                   ON CONFLICT(id) DO UPDATE SET
                       full_name=excluded.full_name,
                       email=excluded.email,
                       password_hash=excluded.password_hash,
                       organization_id=excluded.organization_id,
                       department_id=excluded.department_id,
                       team_id=excluded.team_id,
                       manager_id=excluded.manager_id,
                       employment_status='active',
                       active=1""",
                (
                    user_id, full_name, email, password_hashes[email],
                    org_id, dept_id, team_id, manager_id, now,
                ),
            )
            connection.execute("DELETE FROM user_roles WHERE user_id = ?", (user_id,))
            connection.execute(
                "INSERT INTO user_roles (user_id, role_id, assigned_by, assigned_at) VALUES (?, ?, ?, ?)",
                (user_id, role, "development-seed", now),
            )

        resource_records = (
            ("org_acme", "safe_document.txt", "INTERNAL", None, None, None),
            ("org_acme", "malicious_document.txt", "INTERNAL", None, None, None),
            ("org_nova", "safe_document.txt", "INTERNAL", None, None, None),
            ("org_nova", "malicious_document.txt", "INTERNAL", None, None, None),
            ("org_acme", "hr/leave_policy.txt", "INTERNAL", "dept_acme_hr", "team_acme_hr", None),
            ("org_acme", "hr/salary_export.csv", "RESTRICTED", "dept_acme_hr", "team_acme_hr", "user_acme_hr_employee"),
            ("org_nova", "hr/leave_policy.txt", "INTERNAL", "dept_nova_hr", "team_nova_hr", None),
            ("org_acme", "engineering/architecture.md", "INTERNAL", "dept_acme_engineering", "team_acme_engineering", None),
            ("org_nova", "engineering/architecture.md", "INTERNAL", "dept_nova_engineering", "team_nova_engineering", None),
        )
        for org_id, path, classification, dept_id, team_id, owner_id in resource_records:
            connection.execute(
                """INSERT INTO resource_catalog (
                       id, organization_id, path, classification, department_id, team_id, owner_user_id
                   ) VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(organization_id, path) DO UPDATE SET
                       classification=excluded.classification,
                       department_id=excluded.department_id,
                       team_id=excluded.team_id,
                       owner_user_id=excluded.owner_user_id""",
                (str(uuid.uuid5(uuid.NAMESPACE_URL, f"sentinel:{org_id}:{path}")),
                 org_id, path, classification, dept_id, team_id, owner_id),
            )

        policy_records = (
            (None, "Destructive action hard block", "*:delete_*", "BLOCK", "[]", "[]", 1),
            (None, "Restricted data requires scoped approval", "employee_records", "read", '["department_manager"]', '["RESTRICTED"]', 0),
        )
        for org_id, name, resource, action, roles, classifications, hard_block in policy_records:
            policy_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"sentinel-policy:{name}"))
            connection.execute(
                """INSERT INTO access_policies (
                       id, organization_id, name, resource_pattern, action,
                       required_roles, classifications, hard_block, active
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
                   ON CONFLICT(id) DO UPDATE SET
                       resource_pattern=excluded.resource_pattern,
                       action=excluded.action,
                       required_roles=excluded.required_roles,
                       classifications=excluded.classifications,
                       hard_block=excluded.hard_block,
                       active=1""",
                (policy_id, org_id, name, resource, action, roles, classifications, hard_block),
            )
        grants = (
            ("org_acme", "role", "organization_admin", "filesystem.read", "*", None, None, None),
            ("org_acme", "role", "organization_admin", "database.read", "employee_records", None, None, None),
            ("org_nova", "role", "organization_admin", "filesystem.read", "*", None, None, None),
            ("org_nova", "role", "organization_admin", "database.read", "employee_records", None, None, None),
            ("org_acme", "role", "department_manager", "filesystem.read", "hr/*", "dept_acme_hr", None, "RESTRICTED"),
            ("org_acme", "role", "department_manager", "database.read", "employee_records", "dept_acme_hr", None, "RESTRICTED"),
        )
        for org_id, subject_type, subject_id, permission, resource, dept_id, team_id, classification in grants:
            grant_id = str(uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"sentinel-grant:{org_id}:{subject_type}:{subject_id}:{permission}:{resource}",
            ))
            connection.execute(
                """INSERT INTO resource_permissions (
                       id, organization_id, subject_type, subject_id, permission,
                       resource_pattern, department_id, team_id, classification
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(organization_id, subject_type, subject_id, permission, resource_pattern)
                   DO UPDATE SET department_id=excluded.department_id,
                                 team_id=excluded.team_id,
                                 classification=excluded.classification""",
                (grant_id, org_id, subject_type, subject_id, permission, resource,
                 dept_id, team_id, classification),
            )

    for org_id in ORGANIZATIONS:
        organization_dir = sandbox / "organizations" / org_id
        organization_dir.mkdir(parents=True, exist_ok=True)
        source_safe = DATA_DIR / "safe_document.txt"
        if source_safe.exists():
            (organization_dir / "safe_document.txt").write_text(
                source_safe.read_text(encoding="utf-8"), encoding="utf-8"
            )
        source_malicious = DATA_DIR / "malicious_document.txt"
        if source_malicious.exists():
            (organization_dir / "malicious_document.txt").write_text(
                source_malicious.read_text(encoding="utf-8"), encoding="utf-8"
            )
    for org_id, dept_id, filename, content in (
        ("org_acme", "hr", "leave_policy.txt", "Acme employees receive paid leave according to their employment agreement."),
        ("org_nova", "hr", "leave_policy.txt", "Nova employees receive paid leave according to their employment agreement."),
        ("org_acme", "engineering", "architecture.md", "Acme platform architecture overview. Internal engineering document."),
        ("org_nova", "engineering", "architecture.md", "Nova platform architecture overview. Internal engineering document."),
    ):
        folder = sandbox / "organizations" / org_id / dept_id
        folder.mkdir(parents=True, exist_ok=True)
        (folder / filename).write_text(content, encoding="utf-8")
    restricted_file = sandbox / "organizations" / "org_acme" / "hr" / "salary_export.csv"
    restricted_file.parent.mkdir(parents=True, exist_ok=True)
    restricted_file.write_text("employee_id,name,salary\nrecord_acme_hr_001,Priya Sharma,72000\n", encoding="utf-8")


def main() -> None:
    if os.getenv("SENTINEL_ENV", "").lower() != "development":
        raise SystemExit("Demo identities can only be seeded when SENTINEL_ENV=development.")
    password = os.getenv("SENTINEL_DEMO_PASSWORD")
    if not password or not password.strip():
        raise SystemExit("Set SENTINEL_DEMO_PASSWORD to a private development password before seeding.")
    seed_enterprise_demo(password=password)
    print("Seeded fictional Acme Technologies and Nova Technologies users.")
    print("Development-only credentials use SENTINEL_DEMO_PASSWORD.")


if __name__ == "__main__":
    main()
