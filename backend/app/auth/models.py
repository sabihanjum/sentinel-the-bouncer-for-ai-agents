from dataclasses import dataclass


@dataclass(frozen=True)
class Principal:
    user_id: str
    full_name: str
    email: str
    organization_id: str
    organization_name: str
    department_id: str | None
    department_name: str | None
    team_id: str | None
    team_name: str | None
    manager_id: str | None
    employment_status: str
    active: bool
    roles: tuple[str, ...]
    permissions: frozenset[str]
    session_id: str | None = None
    token_hash: str | None = None

    def public_dict(self) -> dict:
        return {
            "user_id": self.user_id,
            "full_name": self.full_name,
            "email": self.email,
            "organization_id": self.organization_id,
            "organization_name": self.organization_name,
            "department_id": self.department_id,
            "department_name": self.department_name,
            "team_id": self.team_id,
            "team_name": self.team_name,
            "manager_id": self.manager_id,
            "employment_status": self.employment_status,
            "active": self.active,
            "roles": list(self.roles),
            "permissions": sorted(self.permissions),
        }
