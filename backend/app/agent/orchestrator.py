from app.auth.models import Principal
from app.agent.intent_router import route_intent
from app.gateway.gateway import SentinelGateway


class AgentOrchestrator:
    def __init__(self, gateway: SentinelGateway):
        self.gateway = gateway

    async def chat(
        self,
        message: str,
        session_id: str = "demo-session",
        identity: Principal | None = None,
    ):
        routed = route_intent(message)
        tool_request = routed["tool_request"]
        gateway_decision = None
        if tool_request:
            gateway_decision = await self.gateway.execute(
                tool_request["server"],
                tool_request["tool"],
                tool_request["arguments"],
                session_id,
                identity,
            )
        return {
            "message": routed["message"],
            "llm_used": routed["llm_used"],
            "tool_request": tool_request,
            "gateway_decision": gateway_decision,
        }
