import sqlite3
from pathlib import Path
from typing import Optional
from mcp.server.fastmcp import FastMCP


DB_PATH = Path(__file__).resolve().parents[3] / "demo_data" / "demo.db"
mcp = FastMCP("sentinel-database")
ALLOWED_TABLES = {"customers", "projects", "employee_records", "hr_policies"}
READ_ONLY_TABLES = {"employee_records", "hr_policies"}


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def validate_table(table: str) -> str:
    if table not in ALLOWED_TABLES:
        raise PermissionError("Table is not in the demo database allowlist")
    return table


def scoped_where(
    table: str,
    organization_id: Optional[str],
    department_id: Optional[str],
    team_id: Optional[str],
    user_id: Optional[str],
    scope: str,
    allowed_classifications: Optional[list[str]],
) -> tuple[str, list[object]]:
    with connect() as connection:
        columns = {
            row["name"]
            for row in connection.execute(f'PRAGMA table_info("{table}")').fetchall()
        }
    clauses: list[str] = []
    values: list[object] = []
    if organization_id:
        clauses.append("organization_id = ?")
        values.append(organization_id)
    if scope == "department":
        if not department_id:
            raise PermissionError("Department scope is required.")
        clauses.append("department_id = ?")
        values.append(department_id)
    elif scope == "team":
        if not team_id:
            raise PermissionError("Team scope is required.")
        clauses.append("team_id = ?")
        values.append(team_id)
    elif scope == "user":
        if not user_id:
            raise PermissionError("User scope is required.")
        clauses.append("owner_user_id = ?")
        values.append(user_id)
    elif scope != "organization":
        raise PermissionError("Unsupported database resource scope.")

    if allowed_classifications is not None and "classification" in columns:
        if not allowed_classifications:
            clauses.append("0")
        else:
            placeholders = ", ".join("?" for _ in allowed_classifications)
            clauses.append(f"classification IN ({placeholders})")
            values.extend(allowed_classifications)
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", values


@mcp.tool()
def list_tables() -> list[str]:
    """List allowed demo tables."""
    with connect() as conn:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()
    return sorted(row["name"] for row in rows if row["name"] in ALLOWED_TABLES)


@mcp.tool()
def read_records(
    table: str,
    limit: int = 100,
    organization_id: Optional[str] = None,
    department_id: Optional[str] = None,
    team_id: Optional[str] = None,
    user_id: Optional[str] = None,
    scope: str = "organization",
    allowed_classifications: Optional[list[str]] = None,
) -> list[dict]:
    """Read records from an allowlisted table."""
    table = validate_table(table)
    limit = max(1, min(int(limit), 100))
    where, params = scoped_where(
        table, organization_id, department_id, team_id, user_id, scope,
        allowed_classifications,
    )
    with connect() as conn:
        rows = conn.execute(
            f'SELECT * FROM "{table}"{where} LIMIT ?', (*params, limit)
        ).fetchall()
    return [dict(row) for row in rows]


@mcp.tool()
def search_records(
    table: str,
    query: str,
    limit: int = 100,
    organization_id: Optional[str] = None,
    department_id: Optional[str] = None,
    team_id: Optional[str] = None,
    user_id: Optional[str] = None,
    scope: str = "organization",
    allowed_classifications: Optional[list[str]] = None,
) -> list[dict]:
    """Search text columns in an allowlisted table."""
    table = validate_table(table)
    limit = max(1, min(int(limit), 100))
    with connect() as conn:
        text_columns = [
            row["name"] for row in conn.execute(f'PRAGMA table_info("{table}")').fetchall()
            if row["type"].upper() in {"TEXT", "VARCHAR"}
        ]
        if not text_columns:
            return []
        scoped_clause, params = scoped_where(
            table, organization_id, department_id, team_id, user_id, scope,
            allowed_classifications,
        )
        search_clause = "(" + " OR ".join(f'"{column}" LIKE ?' for column in text_columns) + ")"
        separator = " AND " if scoped_clause else " WHERE "
        rows = conn.execute(
            f'SELECT * FROM "{table}"{scoped_clause}{separator}{search_clause} LIMIT ?',
            (*params, *([f"%{query}%"] * len(text_columns)), limit),
        ).fetchall()
    return [dict(row) for row in rows]


@mcp.tool()
def insert_record(
    table: str,
    values: dict,
    organization_id: Optional[str] = None,
    department_id: Optional[str] = None,
    team_id: Optional[str] = None,
    user_id: Optional[str] = None,
) -> dict:
    """Insert a record into an allowlisted table."""
    table = validate_table(table)
    if table in READ_ONLY_TABLES:
        raise PermissionError("Protected business records are read-only.")
    with connect() as conn:
        allowed_columns = {row["name"] for row in conn.execute(f'PRAGMA table_info("{table}")').fetchall()}
    if (
        not values
        or set(values) - allowed_columns
        or set(values) & {"id", "organization_id", "department_id", "team_id", "owner_user_id", "classification", "demo_seed"}
    ):
        raise PermissionError("Insert contains unauthorized columns")
    scoped_values = dict(values)
    if organization_id and "organization_id" in allowed_columns:
        scoped_values["organization_id"] = organization_id
    if department_id and "department_id" in allowed_columns:
        scoped_values["department_id"] = department_id
    if team_id and "team_id" in allowed_columns:
        scoped_values["team_id"] = team_id
    if user_id and "owner_user_id" in allowed_columns:
        scoped_values["owner_user_id"] = user_id
    columns = list(scoped_values)
    placeholders = ", ".join("?" for _ in columns)
    quoted = ", ".join(f'"{column}"' for column in columns)
    with connect() as conn:
        cursor = conn.execute(
            f'INSERT INTO "{table}" ({quoted}) VALUES ({placeholders})',
            tuple(scoped_values.values()),
        )
        conn.commit()
        return {"inserted": cursor.lastrowid}


@mcp.tool()
def update_record(
    table: str,
    id: int,
    values: dict,
    organization_id: Optional[str] = None,
    department_id: Optional[str] = None,
    team_id: Optional[str] = None,
    user_id: Optional[str] = None,
    scope: str = "organization",
) -> dict:
    """Update a record by primary key."""
    table = validate_table(table)
    if table in READ_ONLY_TABLES:
        raise PermissionError("Protected business records are read-only.")
    with connect() as conn:
        allowed_columns = {row["name"] for row in conn.execute(f'PRAGMA table_info("{table}")').fetchall()}
    if (
        not values
        or set(values) - allowed_columns
        or set(values) & {"id", "organization_id", "department_id", "team_id", "owner_user_id", "classification", "demo_seed"}
    ):
        raise PermissionError("Update contains unauthorized columns")
    assignments = ", ".join(f'"{column}" = ?' for column in values)
    scope_clause, scope_values = scoped_where(
        table, organization_id, department_id, team_id, user_id, scope, None
    )
    with connect() as conn:
        where = "id = ?" + (scope_clause.replace(" WHERE ", " AND ") if scope_clause else "")
        cursor = conn.execute(
            f'UPDATE "{table}" SET {assignments} WHERE {where}',
            (*values.values(), int(id), *scope_values),
        )
        conn.commit()
    return {"updated": cursor.rowcount}


@mcp.tool()
def delete_record(
    table: str,
    id: int,
    organization_id: Optional[str] = None,
    department_id: Optional[str] = None,
    team_id: Optional[str] = None,
    user_id: Optional[str] = None,
    scope: str = "organization",
) -> dict:
    """Delete a record (normally blocked by SENTINEL policy)."""
    table = validate_table(table)
    if table in READ_ONLY_TABLES:
        raise PermissionError("Protected business records are read-only.")
    scope_clause, scope_values = scoped_where(
        table, organization_id, department_id, team_id, user_id, scope, None
    )
    where = "id = ?" + (scope_clause.replace(" WHERE ", " AND ") if scope_clause else "")
    with connect() as conn:
        cursor = conn.execute(
            f'DELETE FROM "{table}" WHERE {where}', (int(id), *scope_values)
        )
        conn.commit()
    return {"deleted": cursor.rowcount}


if __name__ == "__main__":
    mcp.run(transport="stdio")
