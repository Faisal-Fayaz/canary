from __future__ import annotations

import shlex
from typing import Any

import anyio
from mcp.client.session import ClientSession
from mcp.client.sse import sse_client
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamablehttp_client

from .models import ServerInfo, ToolInfo


async def connect_and_list(target: str, transport: str | None = None) -> tuple[ServerInfo, list[ToolInfo], list[dict], list[dict], str]:
    """Connect to an MCP server, initialize, and list tools/resources/prompts.

    Returns (server_info, tools, resources, prompts, resolved_transport).
    """
    t = (transport or _guess_transport(target)).lower()
    if t == "stdio":
        parts = shlex.split(target)
        # allow "stdio: cmd ..." prefix
        if parts and parts[0].lower() == "stdio:":
            parts = parts[1:]
        if not parts:
            raise ValueError("stdio target requires a command")
        params = StdioServerParameters(command=parts[0], args=parts[1:])
        async with stdio_client(params) as streams:
            return await _session(streams, "stdio", target)
    if t == "sse":
        async with sse_client(target) as streams:
            return await _session(streams, "sse", target)
    if t in ("http", "streamable", "streamable_http", "streamable-http"):
        async with streamablehttp_client(target) as streams:
            return await _session(streams, "http", target)
    raise ValueError(f"unknown transport: {t}")


def _guess_transport(target: str) -> str:
    low = target.lower()
    if low.startswith("http://") or low.startswith("https://"):
        # heuristic: streamable http if path ends with /mcp, else sse
        if low.rstrip("/").endswith("/mcp") or "streamable" in low:
            return "http"
        return "sse"
    return "stdio"


async def _session(streams, transport: str, target: str):
    read, write = streams[0], streams[1]
    async with ClientSession(read, write) as session:
        init = await session.initialize()
        server_info = ServerInfo(
            name=getattr(init.serverInfo, "name", "") if init.serverInfo else "",
            version=getattr(init.serverInfo, "version", "") if init.serverInfo else "",
            protocol_version=init.protocolVersion or "",
            capabilities=init.capabilities.model_dump() if hasattr(init.capabilities, "model_dump") else {},
        )
        tools_resp = await session.list_tools()
        tools = []
        for t in (tools_resp.tools or []):
            tools.append(ToolInfo(
                name=t.name,
                description=t.description or "",
                input_schema=t.inputSchema if isinstance(t.inputSchema, dict) else (t.inputSchema.model_dump() if hasattr(t.inputSchema, "model_dump") else {}),
                annotations=t.annotations.model_dump() if (t.annotations and hasattr(t.annotations, "model_dump")) else (t.annotations if isinstance(t.annotations, dict) else {}),
            ))
        resources = []
        try:
            r = await session.list_resources()
            for rr in (r.resources or []):
                resources.append(rr.model_dump() if hasattr(rr, "model_dump") else {"uri": str(rr.uri), "name": rr.name})
        except Exception:
            pass
        prompts = []
        try:
            p = await session.list_prompts()
            for pp in (p.prompts or []):
                prompts.append(pp.model_dump() if hasattr(pp, "model_dump") else {"name": pp.name})
        except Exception:
            pass
        return server_info, tools, resources, prompts, transport