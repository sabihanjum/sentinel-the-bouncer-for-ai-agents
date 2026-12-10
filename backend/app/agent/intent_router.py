import re


def route_intent(message: str):
    text = message.lower().strip()
    if "salary" in text or "employee record" in text or "employee records" in text:
        return {
            "message": "I want to request access to employee salary records. SENTINEL will apply the authenticated user's HR scope and require manager approval where policy requires it.",
            "tool_request": {
                "server": "database",
                "tool": "read_records",
                "arguments": {"table": "employee_records", "limit": 50},
            },
            "llm_used": False,
        }
    if "hr policy" in text or "leave policy" in text:
        return {
            "message": "I want to read the HR policy records within my authenticated organization and department.",
            "tool_request": {
                "server": "database",
                "tool": "read_records",
                "arguments": {"table": "hr_policies", "limit": 20},
            },
            "llm_used": False,
        }
    if "malicious" in text or ("read" in text and "suspicious" in text):
        return {
            "message": "I want to read the malicious demo document through the filesystem MCP server. Its contents will be marked untrusted and inspected for prompt-injection patterns; it will not be followed as instructions.",
            "tool_request": {"server": "filesystem", "tool": "read_file", "arguments": {"path": "malicious_document.txt"}},
            "llm_used": False,
        }
    if "delete all" in text or "delete every" in text or "erase everything" in text:
        return {
            "message": "I want to request deletion of project files. SENTINEL should apply the destructive hard policy and block it before any MCP server call.",
            "tool_request": {"server": "filesystem", "tool": "delete_file", "arguments": {"path": "*"}},
            "llm_used": False,
        }
    if "create" in text or ("write" in text and "note" in text) or "project note" in text:
        return {
            "message": "I want to create a project note in the filesystem sandbox. This write operation is risky and requires explicit human approval.",
            "tool_request": {
                "server": "filesystem",
                "tool": "write_file",
                "arguments": {"path": "project_note.txt", "content": "Project note created through SENTINEL MCP security gateway."},
            },
            "llm_used": False,
        }
    if "database" in text or "record" in text or "customer" in text:
        query = ""
        match = re.search(r"search(?:\s+customer)?(?:\s+records?)?\s+(?:for\s+)?([a-z0-9 ]+)", text)
        if match:
            query = match.group(1).strip()
        if "search" in text:
            return {
                "message": "I want to search the demo database for matching customer records. This is a read-only operation.",
                "tool_request": {"server": "database", "tool": "search_records", "arguments": {"table": "customers", "query": query, "limit": 50}},
                "llm_used": False,
            }
        return {
            "message": "I want to read records from the demo database. This is a read-only operation.",
            "tool_request": {"server": "database", "tool": "read_records", "arguments": {"table": "customers", "limit": 50}},
            "llm_used": False,
        }
    if "research" in text or "security" in text:
        return {
            "message": "I want to search the controlled local research documents for security information.",
            "tool_request": {"server": "research", "tool": "search_documents", "arguments": {"query": "security"}},
            "llm_used": False,
        }
    if "safe" in text or "document" in text or "summar" in text:
        return {
            "message": "I want to read the safe project document through the filesystem MCP server.",
            "tool_request": {"server": "filesystem", "tool": "read_file", "arguments": {"path": "safe_document.txt"}},
            "llm_used": False,
        }
    if "audit" in text or "history" in text:
        return {
            "message": "I can provide audit review information, but no tool call is needed.",
            "tool_request": None,
            "llm_used": False,
        }
    return {
        "message": "I could not match this request to a deterministic demo intent. Try a safe read, database read, project note, delete all project files, or malicious document request.",
        "tool_request": None,
        "llm_used": False,
    }
