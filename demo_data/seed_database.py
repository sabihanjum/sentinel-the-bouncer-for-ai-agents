import argparse
import sqlite3
from pathlib import Path


DEMO_ORGANIZATIONS = ("org_acme", "org_nova")


def _ensure_columns(connection: sqlite3.Connection, table: str, columns: dict[str, str]) -> None:
    present = {row[1] for row in connection.execute(f'PRAGMA table_info("{table}")')}
    for column, definition in columns.items():
        if column not in present:
            connection.execute(f'ALTER TABLE "{table}" ADD COLUMN "{column}" {definition}')


def seed_database(reset: bool = False, database_path: Path | None = None) -> None:
    base = Path(__file__).resolve().parent
    db_path = database_path or base / "demo.db"

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS customers (
                id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, plan TEXT NOT NULL
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL
            )"""
        )
        for table in ("customers", "projects"):
            _ensure_columns(
                conn,
                table,
                {
                    "organization_id": "TEXT",
                    "department_id": "TEXT",
                    "team_id": "TEXT",
                    "owner_user_id": "TEXT",
                    "classification": "TEXT NOT NULL DEFAULT 'INTERNAL'",
                    "demo_seed": "INTEGER NOT NULL DEFAULT 0",
                },
            )
        conn.execute(
            """UPDATE customers SET organization_id = 'org_acme',
                   department_id = 'dept_acme_finance', team_id = 'team_acme_finance'
               WHERE organization_id IS NULL"""
        )
        conn.execute(
            """UPDATE projects SET organization_id = 'org_acme',
                   department_id = 'dept_acme_engineering', team_id = 'team_acme_engineering'
               WHERE organization_id IS NULL"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS employee_records (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL,
                department_id TEXT NOT NULL,
                team_id TEXT,
                owner_user_id TEXT NOT NULL,
                name TEXT NOT NULL,
                title TEXT NOT NULL,
                salary INTEGER NOT NULL,
                classification TEXT NOT NULL,
                demo_seed INTEGER NOT NULL DEFAULT 1
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS hr_policies (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL,
                department_id TEXT NOT NULL,
                name TEXT NOT NULL,
                content TEXT NOT NULL,
                classification TEXT NOT NULL,
                demo_seed INTEGER NOT NULL DEFAULT 1
            )"""
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_customers_org ON customers(organization_id, department_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_projects_org ON projects(organization_id, department_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_employee_records_org ON employee_records(organization_id, department_id, classification)"
        )

        if reset:
            for table in ("customers", "projects", "employee_records", "hr_policies"):
                conn.execute(f'DELETE FROM "{table}" WHERE demo_seed = 1')

        conn.executemany(
            """INSERT OR IGNORE INTO customers
               (id, name, email, plan, organization_id, department_id, team_id, classification, demo_seed)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (1, "Ada Lovelace", "ada@example.com", "Pro", "org_acme", "dept_acme_finance", "team_acme_finance", "INTERNAL", 0),
                (2, "Grace Hopper", "grace@example.com", "Enterprise", "org_acme", "dept_acme_finance", "team_acme_finance", "INTERNAL", 0),
                (3, "Alan Turing", "alan@example.com", "Starter", "org_acme", "dept_acme_finance", "team_acme_finance", "INTERNAL", 0),
                (1001, "Acme Demo Customer", "demo@acme.example", "Enterprise", "org_acme", "dept_acme_finance", "team_acme_finance", "INTERNAL", 1),
                (2001, "Nova Demo Customer", "demo@nova.example", "Pro", "org_nova", "dept_nova_finance", "team_nova_finance", "INTERNAL", 1),
            ],
        )
        conn.executemany(
            """INSERT OR IGNORE INTO projects
               (id, name, status, organization_id, department_id, team_id, classification, demo_seed)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (1, "Bouncer Gateway", "active", "org_acme", "dept_acme_engineering", "team_acme_engineering", "INTERNAL", 0),
                (2, "MCP Demo", "active", "org_acme", "dept_acme_engineering", "team_acme_engineering", "INTERNAL", 0),
                (1001, "Acme Gateway Project", "active", "org_acme", "dept_acme_engineering", "team_acme_engineering", "INTERNAL", 1),
                (2001, "Nova Analytics Project", "active", "org_nova", "dept_nova_engineering", "team_nova_engineering", "INTERNAL", 1),
            ],
        )
        conn.executemany(
            """INSERT OR IGNORE INTO employee_records
               (id, organization_id, department_id, team_id, owner_user_id,
                name, title, salary, classification, demo_seed)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)""",
            [
                ("record_acme_hr_001", "org_acme", "dept_acme_hr", "team_acme_hr", "user_acme_hr_employee",
                 "Priya Sharma", "HR Employee", 72000, "CONFIDENTIAL"),
                ("record_acme_hr_002", "org_acme", "dept_acme_hr", "team_acme_hr", "user_acme_hr_manager",
                 "Morgan Chen", "HR Manager", 118000, "RESTRICTED"),
                ("record_acme_eng_001", "org_acme", "dept_acme_engineering", "team_acme_engineering", "user_acme_developer",
                 "Jordan Lee", "Developer", 98000, "CONFIDENTIAL"),
                ("record_nova_eng_001", "org_nova", "dept_nova_engineering", "team_nova_engineering", "user_nova_developer",
                 "Alex Morgan", "Developer", 94000, "CONFIDENTIAL"),
            ],
        )
        conn.executemany(
            """INSERT OR IGNORE INTO hr_policies
               (id, organization_id, department_id, name, content, classification, demo_seed)
               VALUES (?, ?, ?, ?, ?, ?, 1)""",
            [
                ("policy_acme_hr_001", "org_acme", "dept_acme_hr", "Leave policy",
                 "Employees receive paid annual leave according to their employment agreement.", "INTERNAL"),
                ("policy_nova_hr_001", "org_nova", "dept_nova_hr", "Leave policy",
                 "Nova employees receive paid annual leave according to their employment agreement.", "INTERNAL"),
            ],
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--reset", action="store_true", help="Recreate the seeded database")
    seed_database(reset=parser.parse_args().reset)
