"""
MOSS MCP Integration - Protocol-Level Governance for Model Context Protocol

This package provides MOSS signing at the MCP transport layer, enabling
governance of ALL tool calls regardless of the agent framework.

MCP (Model Context Protocol) is Anthropic's standard for agent-to-tool
communication. By intercepting at this layer, MOSS governs every tool
invocation with cryptographic signatures and policy enforcement.

Quick Start:
    from moss_mcp import MOSSMCPServer, wrap_mcp_client
    
    # Server-side: Wrap your MCP server
    server = MOSSMCPServer(
        agent_id="my-agent",
        wrapped_server=your_mcp_server,
    )
    
    # Client-side: Wrap MCP client calls
    client = wrap_mcp_client(your_mcp_client, agent_id="my-agent")
    result = await client.call_tool("weather", {"city": "SF"})
    # Tool call is signed before execution, result signed after

Why MCP-Level Governance:
    - Framework-agnostic: Works with LangChain, LangGraph, AutoGen, any MCP client
    - Protocol-level: Governs ALL tools, not just the ones you remember to wrap
    - Non-bypassable: Agents can't skip signing without losing tool access
    - Future-proof: As MCP becomes standard, MOSS is already there

Architecture:
    Agent -> MCP Client -> MOSS Signing -> MCP Server -> Tool
                                |
                                v
                          MOSS API (policies, audit, evidence)
"""

__version__ = "0.1.0"

from .server import MOSSMCPServer
from .client import wrap_mcp_client, MOSSMCPClient
from .signing import (
    sign_tool_request,
    sign_tool_response,
    sign_resource_access,
    verify_signed_request,
)
from .middleware import MOSSMCPMiddleware

__all__ = [
    "MOSSMCPServer",
    "MOSSMCPClient",
    "wrap_mcp_client",
    "sign_tool_request",
    "sign_tool_response",
    "sign_resource_access",
    "verify_signed_request",
    "MOSSMCPMiddleware",
]
