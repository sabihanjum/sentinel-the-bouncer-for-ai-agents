from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


class GatewayExecuteRequest(BaseModel):
    server: str
    tool: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    session_id: str = "demo-session"


class GatewayDecision(BaseModel):
    decision: Literal["ALLOWED", "BLOCKED", "PENDING_APPROVAL"]
    request_id: str
    reason: str
    risk_category: str
    server: str
    tool: str
    arguments: Dict[str, Any]
    result: Any = None
    injection_warning: Optional[Dict[str, Any]] = None


class AgentChatRequest(BaseModel):
    message: str
    session_id: str = "demo-session"


class AgentChatResponse(BaseModel):
    message: str
    llm_used: bool
    tool_request: Optional[GatewayExecuteRequest] = None
    gateway_decision: Optional[GatewayDecision] = None


class ApprovalResponse(BaseModel):
    request_id: str
    server: str
    tool: str
    arguments: Dict[str, Any]
    risk_category: str
    risk_level: str
    reason: str
    created_at: datetime
    expires_at: datetime
    argument_hash: str


class AuditRecord(BaseModel):
    timestamp: datetime
    request_id: str
    session_id: str
    server: str
    tool: str
    arguments: Dict[str, Any]
    risk_category: str
    decision: str
    reason: str
    execution_status: str
    response_summary: str
    injection_warning: Optional[Dict[str, Any]] = None
