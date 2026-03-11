"""
MOSS MCP Client Wrapper

Wraps MCP client calls to add MOSS signing transparently.
This is the client-side integration point.
"""

import asyncio
from typing import Any, Dict, Optional, TypeVar
from dataclasses import dataclass
import logging

from .signing import (
    sign_tool_request_async,
    sign_tool_response_async,
    MCPSignResult,
)

logger = logging.getLogger(__name__)

T = TypeVar("T")


@dataclass
class MOSSMCPClientConfig:
    """Configuration for MOSS MCP Client."""
    agent_id: str
    sign_requests: bool = True
    sign_responses: bool = True
    block_on_policy_violation: bool = True
    context: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.context is None:
            self.context = {}


class MOSSMCPClient:
    """
    MOSS-enabled MCP Client wrapper.
    
    Wraps any MCP client to add cryptographic signing to all tool calls.
    
    Example:
        from mcp import Client
        from moss_mcp import MOSSMCPClient
        
        # Your existing MCP client
        mcp_client = Client(...)
        
        # Wrap with MOSS
        moss_client = MOSSMCPClient(
            agent_id="my-agent",
            wrapped_client=mcp_client,
        )
        
        # All tool calls now go through MOSS
        result = await moss_client.call_tool("weather", {"city": "SF"})
    """
    
    def __init__(
        self,
        agent_id: str,
        wrapped_client: Any,
        *,
        sign_requests: bool = True,
        sign_responses: bool = True,
        block_on_policy_violation: bool = True,
        context: Optional[Dict[str, Any]] = None,
    ):
        self.config = MOSSMCPClientConfig(
            agent_id=agent_id,
            sign_requests=sign_requests,
            sign_responses=sign_responses,
            block_on_policy_violation=block_on_policy_violation,
            context=context,
        )
        self.wrapped_client = wrapped_client
        self._signatures: Dict[str, MCPSignResult] = {}
    
    async def call_tool(
        self,
        name: str,
        arguments: Dict[str, Any],
        *,
        context: Optional[Dict[str, Any]] = None,
    ) -> Any:
        """
        Call a tool through the wrapped MCP client with MOSS signing.
        
        Args:
            name: Tool name
            arguments: Tool arguments
            context: Additional context for signing
        
        Returns:
            Tool result from the MCP server
        
        Raises:
            PolicyViolationError: If MOSS policy blocks the request
        """
        merged_context = {**self.config.context, **(context or {})}
        
        # Step 1: Sign request
        request_sig = None
        if self.config.sign_requests:
            request_result = await sign_tool_request_async(
                tool_name=name,
                arguments=arguments,
                agent_id=self.config.agent_id,
                context=merged_context,
            )
            
            self._signatures[f"request:{name}:{request_result.signature_id}"] = request_result
            request_sig = request_result.signature_id
            
            if request_result.blocked and self.config.block_on_policy_violation:
                from .server import PolicyViolationError
                raise PolicyViolationError(
                    tool=name,
                    reason=request_result.block_reason or "Policy violation",
                    signature_id=request_result.signature_id,
                )
            
            logger.debug(f"MOSS: Signed tool request {name} -> {request_sig}")
        
        # Step 2: Call wrapped client
        result = await self._call_wrapped(name, arguments)
        
        # Step 3: Sign response
        if self.config.sign_responses:
            response_result = await sign_tool_response_async(
                tool_name=name,
                result=result,
                agent_id=self.config.agent_id,
                request_sig=request_sig,
                context=merged_context,
            )
            
            self._signatures[f"response:{name}:{response_result.signature_id}"] = response_result
            logger.debug(f"MOSS: Signed tool response {name} -> {response_result.signature_id}")
        
        return result
    
    async def _call_wrapped(self, name: str, arguments: Dict[str, Any]) -> Any:
        """Call the wrapped MCP client."""
        if hasattr(self.wrapped_client, "call_tool"):
            method = self.wrapped_client.call_tool
            if asyncio.iscoroutinefunction(method):
                return await method(name, arguments)
            else:
                return method(name, arguments)
        elif hasattr(self.wrapped_client, "tools") and hasattr(self.wrapped_client.tools, "call"):
            # Some MCP clients use client.tools.call()
            method = self.wrapped_client.tools.call
            if asyncio.iscoroutinefunction(method):
                return await method(name, arguments)
            else:
                return method(name, arguments)
        else:
            raise AttributeError(
                f"Wrapped client {type(self.wrapped_client)} does not have call_tool method"
            )
    
    def get_signatures(self) -> Dict[str, MCPSignResult]:
        """Get all signatures from this session."""
        return self._signatures.copy()
    
    def __getattr__(self, name: str) -> Any:
        """Proxy all other attributes to wrapped client."""
        return getattr(self.wrapped_client, name)


def wrap_mcp_client(
    client: Any,
    agent_id: str,
    *,
    sign_requests: bool = True,
    sign_responses: bool = True,
    block_on_policy_violation: bool = True,
    context: Optional[Dict[str, Any]] = None,
) -> MOSSMCPClient:
    """
    Wrap an MCP client with MOSS signing.
    
    This is the simplest way to add MOSS governance to an existing MCP client.
    
    Args:
        client: Any MCP client instance
        agent_id: Identifier for the agent using this client
        sign_requests: Sign tool requests before execution
        sign_responses: Sign tool responses after execution
        block_on_policy_violation: Raise error if policy blocks
        context: Default context for all calls
    
    Returns:
        MOSSMCPClient wrapper
    
    Example:
        from mcp import Client
        from moss_mcp import wrap_mcp_client
        
        client = Client(...)
        moss_client = wrap_mcp_client(client, agent_id="my-agent")
        
        # Use moss_client.call_tool() - all calls are signed
        result = await moss_client.call_tool("weather", {"city": "SF"})
    """
    return MOSSMCPClient(
        agent_id=agent_id,
        wrapped_client=client,
        sign_requests=sign_requests,
        sign_responses=sign_responses,
        block_on_policy_violation=block_on_policy_violation,
        context=context,
    )
