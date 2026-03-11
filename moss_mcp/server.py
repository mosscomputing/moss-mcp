"""
MOSS MCP Server Wrapper

Wraps any MCP server to add MOSS signing to all tool calls.
This is the server-side integration point.
"""

from typing import Any, Callable, Dict, List, Optional
from dataclasses import dataclass, field
import logging

from .signing import (
    sign_tool_request_async,
    sign_tool_response_async,
    sign_resource_access,
    MCPSignResult,
)

logger = logging.getLogger(__name__)


@dataclass
class MOSSMCPServerConfig:
    """Configuration for MOSS MCP Server."""
    agent_id: str
    sign_requests: bool = True
    sign_responses: bool = True
    sign_resources: bool = True
    block_on_policy_violation: bool = True
    context: Dict[str, Any] = field(default_factory=dict)


class MOSSMCPServer:
    """
    MOSS-enabled MCP Server wrapper.
    
    Wraps any MCP server to add cryptographic signing and policy
    enforcement to all tool calls.
    
    Example:
        # Wrap your existing MCP server
        from your_mcp_server import server
        from moss_mcp import MOSSMCPServer
        
        moss_server = MOSSMCPServer(
            agent_id="my-service-agent",
            wrapped_server=server,
        )
        
        # Use moss_server instead of server
        # All tool calls now go through MOSS
    
    With FastMCP:
        from fastmcp import FastMCP
        from moss_mcp import MOSSMCPServer
        
        mcp = FastMCP("my-service")
        
        @mcp.tool()
        def send_email(to: str, body: str) -> str:
            # Your tool implementation
            return "sent"
        
        # Wrap the server
        moss_mcp = MOSSMCPServer(
            agent_id="email-agent",
            wrapped_server=mcp,
        )
    """
    
    def __init__(
        self,
        agent_id: str,
        wrapped_server: Any = None,
        *,
        sign_requests: bool = True,
        sign_responses: bool = True,
        sign_resources: bool = True,
        block_on_policy_violation: bool = True,
        context: Optional[Dict[str, Any]] = None,
    ):
        self.config = MOSSMCPServerConfig(
            agent_id=agent_id,
            sign_requests=sign_requests,
            sign_responses=sign_responses,
            sign_resources=sign_resources,
            block_on_policy_violation=block_on_policy_violation,
            context=context or {},
        )
        self.wrapped_server = wrapped_server
        self._tools: Dict[str, Callable] = {}
        self._resources: Dict[str, Any] = {}
        self._last_signatures: Dict[str, MCPSignResult] = {}
    
    def tool(self, name: Optional[str] = None):
        """
        Decorator to register a tool with MOSS signing.
        
        Example:
            @moss_server.tool()
            async def send_email(to: str, body: str) -> str:
                return "sent"
        """
        def decorator(func: Callable) -> Callable:
            tool_name = name or func.__name__
            self._tools[tool_name] = func
            return func
        return decorator
    
    async def call_tool(
        self,
        name: str,
        arguments: Dict[str, Any],
        *,
        context: Optional[Dict[str, Any]] = None,
    ) -> Any:
        """
        Call a tool with MOSS signing.
        
        1. Signs the request BEFORE execution (policy check)
        2. Executes the tool if not blocked
        3. Signs the response AFTER execution
        
        Args:
            name: Tool name
            arguments: Tool arguments
            context: Additional context for signing
        
        Returns:
            Tool result
        
        Raises:
            PolicyViolationError: If policy blocks the request
        """
        merged_context = {**self.config.context, **(context or {})}
        
        # Step 1: Sign request (pre-execution policy check)
        request_sig = None
        if self.config.sign_requests:
            request_result = await sign_tool_request_async(
                tool_name=name,
                arguments=arguments,
                agent_id=self.config.agent_id,
                context=merged_context,
            )
            
            self._last_signatures[f"request:{name}"] = request_result
            request_sig = request_result.signature_id
            
            if request_result.blocked and self.config.block_on_policy_violation:
                raise PolicyViolationError(
                    tool=name,
                    reason=request_result.block_reason or "Policy violation",
                    signature_id=request_result.signature_id,
                )
            
            logger.debug(f"MOSS: Signed tool request {name} -> {request_sig}")
        
        # Step 2: Execute tool
        tool_func = self._tools.get(name)
        if tool_func is None and self.wrapped_server:
            # Delegate to wrapped server
            if hasattr(self.wrapped_server, "call_tool"):
                result = await self.wrapped_server.call_tool(name, arguments)
            else:
                raise ToolNotFoundError(f"Tool not found: {name}")
        elif tool_func:
            # Call our registered tool
            if asyncio.iscoroutinefunction(tool_func):
                result = await tool_func(**arguments)
            else:
                result = tool_func(**arguments)
        else:
            raise ToolNotFoundError(f"Tool not found: {name}")
        
        # Step 3: Sign response (post-execution)
        if self.config.sign_responses:
            response_result = await sign_tool_response_async(
                tool_name=name,
                result=result,
                agent_id=self.config.agent_id,
                request_sig=request_sig,
                context=merged_context,
            )
            
            self._last_signatures[f"response:{name}"] = response_result
            logger.debug(f"MOSS: Signed tool response {name} -> {response_result.signature_id}")
        
        return result
    
    async def access_resource(
        self,
        uri: str,
        *,
        access_type: str = "read",
        context: Optional[Dict[str, Any]] = None,
    ) -> MCPSignResult:
        """
        Sign a resource access event.
        
        Call this when your tools access MCP resources.
        
        Args:
            uri: Resource URI
            access_type: Type of access (read, write, etc.)
            context: Additional context
        
        Returns:
            MCPSignResult with signature
        """
        if not self.config.sign_resources:
            return MCPSignResult(
                signature="",
                signature_id="disabled",
                timestamp="",
                payload_hash="",
            )
        
        merged_context = {**self.config.context, **(context or {})}
        
        result = sign_resource_access(
            resource_uri=uri,
            agent_id=self.config.agent_id,
            access_type=access_type,
            context=merged_context,
        )
        
        self._last_signatures[f"resource:{uri}"] = result
        return result
    
    def get_last_signature(self, key: str) -> Optional[MCPSignResult]:
        """Get the last signature for a given key (e.g., 'request:send_email')."""
        return self._last_signatures.get(key)
    
    def list_tools(self) -> List[str]:
        """List all registered tools."""
        tools = list(self._tools.keys())
        if self.wrapped_server and hasattr(self.wrapped_server, "list_tools"):
            tools.extend(self.wrapped_server.list_tools())
        return list(set(tools))


class PolicyViolationError(Exception):
    """Raised when a MOSS policy blocks a tool call."""
    
    def __init__(self, tool: str, reason: str, signature_id: str):
        self.tool = tool
        self.reason = reason
        self.signature_id = signature_id
        super().__init__(f"Policy blocked {tool}: {reason}")


class ToolNotFoundError(Exception):
    """Raised when a tool is not found."""
    pass


# Import asyncio for coroutine check
import asyncio
