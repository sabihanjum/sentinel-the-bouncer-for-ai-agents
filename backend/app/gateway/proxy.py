import asyncio
import logging
import sys
from pathlib import Path
from typing import Any, Dict

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


logger = logging.getLogger(__name__)
_STOP = object()


class MCPProxy:
    def __init__(self, backend_dir: Path):
        app_dir = backend_dir / "app"
        self.servers = {
            "filesystem": StdioServerParameters(
                command=sys.executable,
                args=[str(app_dir / "mcp_servers" / "filesystem_server.py")],
                cwd=str(backend_dir),
            ),
            "database": StdioServerParameters(
                command=sys.executable,
                args=[str(app_dir / "mcp_servers" / "database_server.py")],
                cwd=str(backend_dir),
            ),
            "research": StdioServerParameters(
                command=sys.executable,
                args=[str(app_dir / "mcp_servers" / "research_server.py")],
                cwd=str(backend_dir),
            ),
        }
        self._queues: dict[str, asyncio.Queue] = {}
        self._ready: dict[str, asyncio.Future] = {}
        self._tasks: dict[str, asyncio.Task] = {}
        self._locks = {server: asyncio.Lock() for server in self.servers}

    async def _ensure_server(self, server: str) -> asyncio.Queue:
        params = self.servers.get(server)
        if not params:
            raise KeyError(f"Unknown MCP server: {server}")

        async with self._locks[server]:
            task = self._tasks.get(server)
            if task is None or task.done():
                queue = asyncio.Queue()
                ready = asyncio.get_running_loop().create_future()
                task = asyncio.create_task(
                    self._serve(server, params, queue, ready),
                    name=f"sentinel-mcp-{server}",
                )
                task.add_done_callback(self._log_task_failure)
                self._queues[server] = queue
                self._ready[server] = ready
                self._tasks[server] = task
            else:
                queue = self._queues[server]
                ready = self._ready[server]

        await asyncio.wait_for(asyncio.shield(ready), timeout=15)
        return queue

    async def _serve(
        self,
        server: str,
        params: StdioServerParameters,
        queue: asyncio.Queue,
        ready: asyncio.Future,
    ) -> None:
        try:
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    if not ready.done():
                        ready.set_result(None)
                    while True:
                        operation, arguments, response = await queue.get()
                        if operation is _STOP:
                            if response and not response.done():
                                response.set_result(None)
                            return
                        if response.cancelled():
                            continue
                        try:
                            if operation == "list_tools":
                                result = await session.list_tools()
                            else:
                                result = await session.call_tool(
                                    arguments["tool"], arguments["arguments"]
                                )
                            response.set_result(result)
                        except Exception as exc:
                            response.set_exception(exc)
        except BaseException as exc:
            if not ready.done():
                ready.set_exception(exc)
            while not queue.empty():
                _, _, response = queue.get_nowait()
                if not response.done():
                    response.set_exception(
                        RuntimeError(f"MCP server process for {server} stopped.")
                    )
            raise

    @staticmethod
    def _log_task_failure(task: asyncio.Task) -> None:
        if task.cancelled():
            return
        error = task.exception()
        if error:
            logger.error(
                "MCP server process ended unexpectedly",
                exc_info=(type(error), error, error.__traceback__),
            )

    async def _request(self, server: str, operation: str, arguments: dict | None = None):
        queue = await self._ensure_server(server)
        response = asyncio.get_running_loop().create_future()
        await queue.put((operation, arguments or {}, response))
        return await asyncio.wait_for(response, timeout=15)

    async def list_tools(self, server: str) -> list[dict]:
        result = await self._request(server, "list_tools")
        return [
            {
                "name": tool.name,
                "description": tool.description or "",
                "inputSchema": getattr(tool, "inputSchema", {}),
            }
            for tool in result.tools
        ]

    async def call_tool(self, server: str, tool: str, arguments: Dict[str, Any]) -> Any:
        result = await self._request(
            server,
            "call_tool",
            {"tool": tool, "arguments": arguments},
        )
        if getattr(result, "isError", False):
            raise RuntimeError("MCP server reported a tool execution error")
        structured = getattr(result, "structuredContent", None)
        if structured is not None:
            if isinstance(structured, dict) and set(structured) == {"result"}:
                return structured["result"]
            return structured
        content = getattr(result, "content", [])
        output = []
        for item in content:
            text = getattr(item, "text", None)
            if text is not None:
                output.append(text)
            elif hasattr(item, "model_dump"):
                output.append(item.model_dump())
            else:
                output.append(str(item))
        if len(output) == 1:
            return output[0]
        return output

    async def close(self) -> None:
        tasks = list(self._tasks.items())
        self._tasks.clear()
        for server, task in tasks:
            if task.done():
                continue
            response = asyncio.get_running_loop().create_future()
            await self._queues[server].put((_STOP, {}, response))
            await asyncio.wait_for(task, timeout=15)
        self._queues.clear()
        self._ready.clear()
