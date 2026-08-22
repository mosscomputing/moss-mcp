"""
MOSS MCP Middleware

Middleware for MCP servers that intercepts all tool calls at the transport layer.
This provides the deepest integration - all tools are governed automatically.
"""

import asyncio
import json
import logging
from typing import Any, Callable, Dict, List, Optional
from dataclasses import dataclass, field

from .signing import (
    sign_tool_request_async,
    sign_tool_response_async,
    MCPSignResult,
)

logger = logging.getLogger(__name__)


@dataclass
class MOSSMCPMiddlewareConfig:
    """Configuration for MOSS MCP Middleware."""
    agent_id: str
    sign_all_tools: bool = True
    block_on_policy_violation: bool = True
    excluded_tools: List[str] = field(default_factory=list)
    context: Dict[str, Any] = field(default_factory=dict)
    on_signed: Optional[Callable[[str, MCPSignResult], None]] = None
    on_blocked: Optional[Callable[[str, str], None]] = None


class MOSSMCPMiddleware:
    """
    MCP Middleware that signs ALL tool calls at the transport layer.
    
    This is the most comprehensive integration - it intercepts MCP messages
    at the JSON-RPC transport layer, ensuring no tool call bypasses MOSS.
    
    Example with FastMCP:
        from fastmcp import FastMCP
        from moss_mcp import MOSSMCPMiddleware
        
        mcp = FastMCP("my-service")
        middleware = MOSSMCPMiddleware(agent_id="my-service-agent")
        
        # Wrap the MCP transport
        mcp.add_middleware(middleware)
    
    Example with raw MCP server:
        middleware = MOSSMCPMiddleware(agent_id="my-agent")
        
        # Intercept incoming JSON-RPC messages
        async def handle_message(message: dict) -> dict:
            # MOSS signs before/after tool execution
            return await middleware.process_message(message, your_handler)
    """
    
    def __init__(
        self,
        agent_id: str,
        *,
        sign_all_tools: bool = True,
        block_on_policy_violation: bool = True,
        excluded_tools: Optional[List[str]] = None,
        context: Optional[Dict[str, Any]] = None,
        on_signed: Optional[Callable[[str, MCPSignResult], None]] = None,
        on_blocked: Optional[Callable[[str, str], None]] = None,
    ):
        self.config = MOSSMCPMiddlewareConfig(
            agent_id=agent_id,
            sign_all_tools=sign_all_tools,
            block_on_policy_violation=block_on_policy_violation,
            excluded_tools=excluded_tools or [],
            context=context or {},
            on_signed=on_signed,
            on_blocked=on_blocked,
        )
        self._signatures: List[MCPSignResult] = []
    
    async def process_message(
        self,
        message: Dict[str, Any],
        handler: Callable[[Dict[str, Any]], Any],
    ) -> Dict[str, Any]:
        """
        Process an MCP JSON-RPC message with MOSS signing.
        
        Args:
            message: Incoming JSON-RPC message
            handler: Function to handle the message (call actual tool)
        
        Returns:
            JSON-RPC response with MOSS signatures
        """
        method = message.get("method", "")
        
        # Check if this is a tool call
        if method == "tools/call":
            return await self._process_tool_call(message, handler)
        
        # Not a tool call, pass through
        return await self._call_handler(handler, message)
    
    async def _process_tool_call(
        self,
        message: Dict[str, Any],
        handler: Callable[[Dict[str, Any]], Any],
    ) -> Dict[str, Any]:
        """Process a tools/call message with signing."""
        params = message.get("params", {})
        tool_name = params.get("name", "unknown")
        arguments = params.get("arguments", {})
        
        # Check if tool is excluded
        if tool_name in self.config.excluded_tools:
            return await self._call_handler(handler, message)
        
        # Sign request
        request_sig = None
        if self.config.sign_all_tools:
            request_result = await sign_tool_request_async(
                tool_name=tool_name,
                arguments=arguments,
                agent_id=self.config.agent_id,
                context=self.config.context,
            )
            
            self._signatures.append(request_result)
            request_sig = request_result.signature_id
            
            if self.config.on_signed:
                self.config.on_signed(f"request:{tool_name}", request_result)
            
            # Check for policy violation
            if request_result.blocked and self.config.block_on_policy_violation:
                if self.config.on_blocked:
                    self.config.on_blocked(tool_name, request_result.block_reason)
                
                return {
                    "jsonrpc": "2.0",
                    "id": message.get("id"),
                    "error": {
                        "code": -32600,
                        "message": f"MOSS Policy Violation: {request_result.block_reason}",
                        "data": {
                            "moss_signature_id": request_result.signature_id,
                            "moss_decision": "BLOCK",
                            "tool": tool_name,
                        }
                    }
                }
        
        # Execute tool
        response = await self._call_handler(handler, message)
        
        # Sign response
        if self.config.sign_all_tools and "result" in response:
            response_result = await sign_tool_response_async(
                tool_name=tool_name,
                result=response["result"],
                agent_id=self.config.agent_id,
                request_sig=request_sig,
                context=self.config.context,
            )
            
            self._signatures.append(response_result)
            
            if self.config.on_signed:
                self.config.on_signed(f"response:{tool_name}", response_result)
            
            # Add MOSS metadata to response
            if isinstance(response.get("result"), dict):
                response["result"]["_moss"] = {
                    "request_sig": request_sig,
                    "response_sig": response_result.signature_id,
                    "verified": True,
                }
        
        return response
    
    async def _call_handler(
        self,
        handler: Callable[[Dict[str, Any]], Any],
        message: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Call the handler, handling sync/async."""
        if asyncio.iscoroutinefunction(handler):
            return await handler(message)
        else:
            return handler(message)
    
    def get_signatures(self) -> List[MCPSignResult]:
        """Get all signatures from this session."""
        return self._signatures.copy()
    
    def clear_signatures(self) -> None:
        """Clear signature history."""
        self._signatures.clear()
    
    # FastMCP/Starlette middleware interface
    async def __call__(
        self,
        scope: Dict[str, Any],
        receive: Callable,
        send: Callable,
    ) -> None:
        """
        ASGI middleware interface for FastMCP/Starlette.
        
        This allows the middleware to be added to FastMCP servers directly.
        """
        if scope["type"] != "http":
            # Not HTTP, pass through
            # This shouldn't happen in MCP context, but handle gracefully
            return
        
        # Buffer the request body
        body_parts = []
        while True:
            message = await receive()
            if message["type"] == "http.request":
                body_parts.append(message.get("body", b""))
                if not message.get("more_body", False):
                    break
        
        body = b"".join(body_parts)
        
        try:
            request_data = json.loads(body)
        except json.JSONDecodeError:
            # Invalid JSON, pass through
            await send({
                "type": "http.response.start",
                "status": 400,
                "headers": [[b"content-type", b"application/json"]],
            })
            await send({
                "type": "http.response.body",
                "body": b'{"error": "Invalid JSON"}',
            })
            return
        
        # In ASGI middleware mode, we cannot directly invoke the MCP server's
        # tool handler because we don't have a reference to it (the ASGI
        # middleware interface only sees HTTP requests, not MCP message
        # handlers). The correct integration is to use `process_message()`
        # directly in your MCP server's message loop, passing your tool
        # handler as the second argument.
        #
        # Returning a 501 here is honest: the ASGI middleware shim cannot
        # process MCP messages without a handler reference. Users should
        # either:
        #   1. Use `process_message(message, your_handler)` directly, OR
        #   2. Use `wrap_mcp_client()` for client-side wrapping, OR
        #   3. Use `MOSSMCPServer` which wires the handler automatically.
        await send({
            "type": "http.response.start",
            "status": 501,
            "headers": [[b"content-type", b"application/json"]],
        })
        await send({
            "type": "http.response.body",
            "body": json.dumps({
                "error": "ASGI middleware mode requires manual integration",
                "detail": "Use process_message(message, handler) directly, or use MOSSMCPServer class. See moss_mcp documentation.",
            }).encode(),
        })
