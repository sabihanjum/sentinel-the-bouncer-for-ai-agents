PERMISSIONS = {
    "dashboard.read": "View organization dashboard metrics",
    "organization.read": "Read the current organization context",
    "organization.manage": "Manage the current organization",
    "departments.manage": "Manage departments in scope",
    "teams.manage": "Manage teams in scope",
    "users.read": "Read users in scope",
    "users.manage": "Create and manage users in scope",
    "roles.manage": "Assign roles in scope",
    "permissions.read": "Read the permission registry",
    "policies.manage": "Manage access policies in scope",
    "mcp.read": "Discover the registered MCP tools",
    "mcp.manage": "Manage MCP server configuration",
    "filesystem.read": "Read filesystem resources in scope",
    "filesystem.write": "Request filesystem writes in scope",
    "filesystem.delete": "Delete filesystem resources in scope",
    "database.read": "Read database resources in scope",
    "database.write": "Request database writes in scope",
    "database.delete": "Delete database resources in scope",
    "research.read": "Read controlled research resources",
    "approvals.request": "Request human approval",
    "approvals.review": "Review requests assigned to the approver",
    "audit.read": "Read immutable audit records in scope",
}

ROLE_PERMISSIONS = {
    "super_admin": {
        "dashboard.read", "organization.read", "organization.manage",
        "departments.manage", "teams.manage", "users.read", "users.manage",
        "roles.manage", "permissions.read", "policies.manage", "mcp.read",
        "mcp.manage", "filesystem.read", "filesystem.write",
        "filesystem.delete", "database.read", "database.write",
        "database.delete", "research.read", "approvals.request",
        "approvals.review", "audit.read",
    },
    "organization_admin": {
        "dashboard.read", "organization.read", "organization.manage",
        "departments.manage", "teams.manage", "users.read", "users.manage",
        "roles.manage", "permissions.read", "policies.manage", "mcp.read",
        "mcp.manage", "filesystem.read", "filesystem.write",
        "database.read", "database.write", "research.read",
        "approvals.request", "approvals.review", "audit.read",
    },
    "department_manager": {
        "dashboard.read", "organization.read", "users.read",
        "mcp.read",
        "filesystem.read", "filesystem.write", "database.read",
        "database.write", "research.read", "approvals.request",
        "approvals.review", "audit.read",
    },
    "team_lead": {
        "dashboard.read", "organization.read", "mcp.read", "filesystem.read",
        "filesystem.write", "database.read", "research.read",
        "approvals.request", "approvals.review",
    },
    "employee": {
        "dashboard.read", "organization.read", "mcp.read", "filesystem.read",
        "filesystem.write", "database.read", "database.write", "research.read",
        "approvals.request",
    },
    "auditor": {
        "dashboard.read", "organization.read", "mcp.read", "audit.read",
    },
    "guest": {
        "dashboard.read", "organization.read", "mcp.read", "research.read",
    },
}

ROLE_NAMES = {
    "super_admin": "Super Admin",
    "organization_admin": "Organization Admin",
    "department_manager": "Department Manager",
    "team_lead": "Team Lead",
    "employee": "Employee",
    "auditor": "Auditor",
    "guest": "Guest",
}
