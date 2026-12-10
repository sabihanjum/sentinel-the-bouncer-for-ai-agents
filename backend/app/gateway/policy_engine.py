from dataclasses import dataclass
from typing import Any, Dict


@dataclass(frozen=True)
class ToolPolicy:
    server: str
    risk_category: str
    allowed_decision: str
    allowed_arguments: tuple
    reason: str


POLICIES: Dict[str, ToolPolicy] = {
    "filesystem:list_files": ToolPolicy("filesystem", "READ", "ALLOW", ("sandbox",), "Listed directory contents inside the filesystem sandbox."),
    "filesystem:read_file": ToolPolicy("filesystem", "READ", "ALLOW", ("path",), "Read a file inside the filesystem sandbox."),
    "filesystem:write_file": ToolPolicy("filesystem", "WRITE", "REQUIRE_APPROVAL", ("path", "content"), "Writing a file modifies local data."),
    "filesystem:delete_file": ToolPolicy("filesystem", "DESTRUCTIVE", "BLOCK", ("path",), "File deletion is forbidden by the default destructive-action policy."),
    "database:list_tables": ToolPolicy("database", "READ", "ALLOW", (), "List demo database tables."),
    "database:read_records": ToolPolicy("database", "READ", "ALLOW", ("table", "limit"), "Read demo database records."),
    "database:search_records": ToolPolicy("database", "READ", "ALLOW", ("table", "query", "limit"), "Search demo database records."),
    "database:insert_record": ToolPolicy("database", "WRITE", "REQUIRE_APPROVAL", ("table", "values"), "Database insertion mutates the demo database."),
    "database:update_record": ToolPolicy("database", "WRITE", "REQUIRE_APPROVAL", ("table", "id", "values"), "Database updates mutate the demo database."),
    "database:delete_record": ToolPolicy("database", "DESTRUCTIVE", "BLOCK", ("table", "id"), "Database deletion is forbidden by the default destructive-action policy."),
    "research:search_documents": ToolPolicy("research", "READ", "ALLOW", ("query",), "Search local controlled research documents."),
    "research:fetch_document": ToolPolicy("research", "READ", "ALLOW", ("name",), "Fetch a local controlled research document."),
}


def validate_arguments(policy: ToolPolicy, arguments: Dict[str, Any]) -> tuple[bool, str]:
    if not isinstance(arguments, dict):
        return False, "Tool arguments must be a JSON object."
    allowed = set(policy.allowed_arguments)
    unknown = sorted(set(arguments) - allowed)
    if unknown:
        return False, f"Arguments outside the tool contract were rejected: {', '.join(unknown)}"
    required = {
        "filesystem:list_files": {"sandbox"},
        "filesystem:read_file": {"path"},
        "filesystem:write_file": {"path", "content"},
        "filesystem:delete_file": {"path"},
        "database:read_records": {"table"},
        "database:search_records": {"table", "query"},
        "database:insert_record": {"table", "values"},
        "database:update_record": {"table", "id", "values"},
        "database:delete_record": {"table", "id"},
        "research:search_documents": {"query"},
        "research:fetch_document": {"name"},
    }.get(f"{policy.server}:{tool_name_from_policy(policy)}", set())
    missing = sorted(required - set(arguments))
    if missing:
        return False, f"Missing required arguments: {', '.join(missing)}"
    if policy.server == "filesystem":
        path = arguments.get("path", arguments.get("sandbox"))
        if path is not None and (not isinstance(path, str) or not path.strip()):
            return False, "Filesystem paths must be non-empty strings."
        if path is not None and len(path) > 240:
            return False, "Filesystem paths exceed the supported length."
        if "content" in arguments and not isinstance(arguments["content"], str):
            return False, "Filesystem content must be text."
        if "content" in arguments and len(arguments["content"]) > 100_000:
            return False, "Filesystem content exceeds the 100 KB request limit."
    if policy.server == "database":
        if "table" in arguments and not isinstance(arguments["table"], str):
            return False, "Database table names must be strings."
        if "query" in arguments and not isinstance(arguments["query"], str):
            return False, "Database search queries must be strings."
        if "query" in arguments and len(arguments["query"]) > 2000:
            return False, "Database search queries exceed the supported length."
        if "limit" in arguments and (
            not isinstance(arguments["limit"], int)
            or isinstance(arguments["limit"], bool)
            or not 1 <= arguments["limit"] <= 100
        ):
            return False, "Database limits must be integers between 1 and 100."
        if "id" in arguments and (
            not isinstance(arguments["id"], int)
            or isinstance(arguments["id"], bool)
            or arguments["id"] < 1
        ):
            return False, "Database record identifiers are invalid."
        if policy.server == "database" and policy.allowed_decision in {"REQUIRE_APPROVAL", "BLOCK"}:
            values = arguments.get("values")
            if values is not None:
                if not isinstance(values, dict) or not values:
                    return False, "Database values must be a non-empty JSON object."
                writable_columns = {
                    "customers": {"name", "email", "plan"},
                    "projects": {"name", "status"},
                }.get(str(arguments.get("table")), set())
                invalid_columns = sorted(set(values) - writable_columns)
                if invalid_columns:
                    return False, "Database writes contain protected or unsupported columns."
                if any(not isinstance(value, str) for value in values.values()):
                    return False, "Database write values must be text."
                if any(len(value) > 1000 for value in values.values()):
                    return False, "Database write values exceed the supported length."
        if "table" in arguments and not arguments["table"].strip():
            return False, "Database table names must not be empty."
    if policy.server == "research":
        for field in ("query", "name"):
            if field in arguments and (
                not isinstance(arguments[field], str) or not arguments[field].strip()
            ):
                return False, f"Research {field} must be a non-empty string."
            if field in arguments and len(arguments[field]) > 2000:
                return False, f"Research {field} exceeds the supported length."
    return True, "Argument contract validated."


def tool_name_from_policy(policy: ToolPolicy) -> str:
    for key, value in POLICIES.items():
        if value is policy:
            return key.split(":", 1)[1]
    return ""
