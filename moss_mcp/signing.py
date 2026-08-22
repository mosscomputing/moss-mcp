"""
MOSS MCP Signing Functions

Low-level signing functions for MCP protocol messages.
These can be used directly or through the higher-level server/client wrappers.
"""

import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, Optional, TypedDict
from dataclasses import dataclass

# MOSS API configuration
MOSS_API_URL = os.environ.get("MOSS_API_URL", "https://api.mosscomputing.com")
MOSS_API_KEY = os.environ.get("MOSS_API_KEY")

logger = logging.getLogger(__name__)

# Keys whose values are redacted before sending to the MOSS API
_SENSITIVE_KEYS = frozenset({
    "password", "passwd", "secret", "token", "api_key", "apikey",
    "access_key", "private_key", "credentials", "authorization",
    "ssn", "credit_card", "card_number", "cvv",
})


def _redact_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Redact sensitive values before sending payload to the MOSS API.
    
    Replaces values for known sensitive keys with '[REDACTED]' so that
    passwords, tokens, and other secrets are not transmitted in plaintext.
    The payload_hash is computed on the original payload, so tamper
    detection is unaffected.
    """
    redacted = {}
    for key, value in payload.items():
        if key.lower() in _SENSITIVE_KEYS:
            redacted[key] = "[REDACTED]"
        elif isinstance(value, dict):
            redacted[key] = _redact_payload(value)
        else:
            redacted[key] = value
    return redacted


@dataclass
class MCPSignResult:
    """Result of signing an MCP message."""
    signature: str
    signature_id: str
    timestamp: str
    payload_hash: str
    verified: bool = True
    blocked: bool = False
    block_reason: Optional[str] = None
    decision: str = "ALLOW"
    mode: str = "enterprise"  # "enterprise" or "local" (dev only)
    

@dataclass
class MCPVerifyResult:
    """Result of verifying a signed MCP message."""
    valid: bool
    signature_id: Optional[str] = None
    error: Optional[str] = None


def _compute_payload_hash(payload: Dict[str, Any]) -> str:
    """Compute SHA-256 hash of canonical JSON payload."""
    canonical = json.dumps(payload, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _create_envelope(
    agent_id: str,
    action: str,
    payload: Dict[str, Any],
    parent_sig: Optional[str] = None,
) -> Dict[str, Any]:
    """Create MOSS signing envelope."""
    timestamp = datetime.now(timezone.utc).isoformat()
    payload_hash = _compute_payload_hash(payload)
    
    return {
        "subject": agent_id,
        "action": action,
        "timestamp": timestamp,
        "payload_hash": payload_hash,
        "payload": payload,
        "parent_sig": parent_sig,
    }


def _local_sign(envelope: Dict[str, Any]) -> MCPSignResult:
    """
    Local signing when MOSS_API_KEY not set.
    Creates a deterministic signature for development/testing only.
    
    Local signatures are NOT cryptographically verified - they are dev-only
    hashes that provide no tamper protection. The verified flag is False
    to make this explicit.
    """
    sig_input = json.dumps(envelope, sort_keys=True)
    signature = hashlib.sha256(sig_input.encode()).hexdigest()
    signature_id = f"local_{signature[:16]}"
    
    return MCPSignResult(
        signature=signature,
        signature_id=signature_id,
        timestamp=envelope["timestamp"],
        payload_hash=envelope["payload_hash"],
        verified=False,
        blocked=False,
        decision="ALLOW",
        mode="local",
    )


async def _enterprise_sign(envelope: Dict[str, Any]) -> MCPSignResult:
    """Sign via MOSS API for enterprise features (policies, ML-DSA-44, audit).
    
    Fail-closed: if the API is unreachable, returns a BLOCKED result rather than
    silently downgrading to local signing. This prevents an attacker from
    disrupting API connectivity to bypass policy enforcement.
    """
    import httpx
    
    async with httpx.AsyncClient() as client:
        try:
            response = await client.post(
                f"{MOSS_API_URL}/v1/sign",
                json={"envelope": {**envelope, "payload": _redact_payload(envelope["payload"])}, "payload": _redact_payload(envelope["payload"])},
                headers={"Authorization": f"Bearer {MOSS_API_KEY}"},
                timeout=10.0,
            )
            
            if response.status_code == 200:
                data = response.json()
                return MCPSignResult(
                    signature=data.get("signature", ""),
                    signature_id=data.get("signature_id", ""),
                    timestamp=envelope["timestamp"],
                    payload_hash=envelope["payload_hash"],
                    verified=True,
                    blocked=data.get("decision") == "BLOCK",
                    block_reason=data.get("block_reason"),
                    decision=data.get("decision", "ALLOW"),
                    mode="enterprise",
                )
            elif response.status_code == 403:
                data = response.json()
                return MCPSignResult(
                    signature="",
                    signature_id="",
                    timestamp=envelope["timestamp"],
                    payload_hash=envelope["payload_hash"],
                    verified=False,
                    blocked=True,
                    block_reason=data.get("detail", "Policy blocked"),
                    decision="BLOCK",
                    mode="enterprise",
                )
            else:
                # Fail-closed on non-200/403 responses
                return MCPSignResult(
                    signature="",
                    signature_id="",
                    timestamp=envelope["timestamp"],
                    payload_hash=envelope["payload_hash"],
                    verified=False,
                    blocked=True,
                    block_reason=f"MOSS API returned {response.status_code}",
                    decision="BLOCK",
                    mode="enterprise",
                )
                
        except Exception as exc:
            # Fail-closed on network error - do NOT fall back to local signing
            return MCPSignResult(
                signature="",
                signature_id="",
                timestamp=envelope["timestamp"],
                payload_hash=envelope["payload_hash"],
                verified=False,
                blocked=True,
                block_reason=f"MOSS API unreachable: {type(exc).__name__}",
                decision="BLOCK",
                mode="enterprise",
            )


def sign_tool_request(
    tool_name: str,
    arguments: Dict[str, Any],
    agent_id: str,
    *,
    parent_sig: Optional[str] = None,
    context: Optional[Dict[str, Any]] = None,
) -> MCPSignResult:
    """
    Sign an MCP tool request BEFORE execution.
    
    This creates a cryptographic record of the agent's intent to call a tool.
    Use this for pre-execution policy evaluation.
    
    Args:
        tool_name: Name of the MCP tool being called
        arguments: Tool arguments/parameters
        agent_id: Identifier for the agent making the call
        parent_sig: Optional parent signature for causal chaining
        context: Optional context (user_id, session_id, etc.)
    
    Returns:
        MCPSignResult with signature and policy decision
    
    Example:
        result = sign_tool_request(
            "send_email",
            {"to": "user@example.com", "body": "Hello"},
            agent_id="email-agent"
        )
        
        if result.blocked:
            raise PolicyViolationError(result.block_reason)
    """
    payload = {
        "mcp_type": "tool_request",
        "tool": tool_name,
        "arguments": arguments,
    }
    
    if context:
        payload["context"] = context
    
    envelope = _create_envelope(
        agent_id=agent_id,
        action=f"mcp:tool_request:{tool_name}",
        payload=payload,
        parent_sig=parent_sig,
    )
    
    if MOSS_API_KEY:
        import asyncio
        loop = asyncio.get_event_loop()
        if loop.is_running():
            # We're in an async context - fail-closed instead of silently downgrading
            logger.warning("sign_tool_request called in async context with MOSS_API_KEY set - use sign_tool_request_async instead")
            return MCPSignResult(
                signature="",
                signature_id="",
                timestamp=envelope["timestamp"],
                payload_hash=envelope["payload_hash"],
                verified=False,
                blocked=True,
                block_reason="Synchronous signing in async context - use sign_tool_request_async",
                decision="BLOCK",
                mode="enterprise",
            )
        return loop.run_until_complete(_enterprise_sign(envelope))
    
    return _local_sign(envelope)


async def sign_tool_request_async(
    tool_name: str,
    arguments: Dict[str, Any],
    agent_id: str,
    *,
    parent_sig: Optional[str] = None,
    context: Optional[Dict[str, Any]] = None,
) -> MCPSignResult:
    """Async version of sign_tool_request."""
    payload = {
        "mcp_type": "tool_request",
        "tool": tool_name,
        "arguments": arguments,
    }
    
    if context:
        payload["context"] = context
    
    envelope = _create_envelope(
        agent_id=agent_id,
        action=f"mcp:tool_request:{tool_name}",
        payload=payload,
        parent_sig=parent_sig,
    )
    
    if MOSS_API_KEY:
        return await _enterprise_sign(envelope)
    
    return _local_sign(envelope)


def sign_tool_response(
    tool_name: str,
    result: Any,
    agent_id: str,
    *,
    request_sig: Optional[str] = None,
    context: Optional[Dict[str, Any]] = None,
) -> MCPSignResult:
    """
    Sign an MCP tool response AFTER execution.
    
    This creates a cryptographic record of the tool's output.
    Links to the request signature for complete audit trail.
    
    Args:
        tool_name: Name of the MCP tool that was called
        result: Tool execution result
        agent_id: Identifier for the agent
        request_sig: Signature ID from sign_tool_request (for chaining)
        context: Optional context
    
    Returns:
        MCPSignResult with signature
    """
    # Serialize result
    if isinstance(result, dict):
        result_data = result
    elif hasattr(result, "__dict__"):
        result_data = result.__dict__
    else:
        result_data = {"output": str(result)}
    
    payload = {
        "mcp_type": "tool_response",
        "tool": tool_name,
        "result": result_data,
    }
    
    if context:
        payload["context"] = context
    
    envelope = _create_envelope(
        agent_id=agent_id,
        action=f"mcp:tool_response:{tool_name}",
        payload=payload,
        parent_sig=request_sig,
    )
    
    if MOSS_API_KEY:
        import asyncio
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                logger.warning("sign_tool_response called in async context with MOSS_API_KEY set - use sign_tool_response_async instead")
                return MCPSignResult(
                    signature="",
                    signature_id="",
                    timestamp=envelope["timestamp"],
                    payload_hash=envelope["payload_hash"],
                    verified=False,
                    blocked=True,
                    block_reason="Synchronous signing in async context - use sign_tool_response_async",
                    decision="BLOCK",
                    mode="enterprise",
                )
            return loop.run_until_complete(_enterprise_sign(envelope))
        except RuntimeError:
            return _local_sign(envelope)
    
    return _local_sign(envelope)


async def sign_tool_response_async(
    tool_name: str,
    result: Any,
    agent_id: str,
    *,
    request_sig: Optional[str] = None,
    context: Optional[Dict[str, Any]] = None,
) -> MCPSignResult:
    """Async version of sign_tool_response."""
    if isinstance(result, dict):
        result_data = result
    elif hasattr(result, "__dict__"):
        result_data = result.__dict__
    else:
        result_data = {"output": str(result)}
    
    payload = {
        "mcp_type": "tool_response",
        "tool": tool_name,
        "result": result_data,
    }
    
    if context:
        payload["context"] = context
    
    envelope = _create_envelope(
        agent_id=agent_id,
        action=f"mcp:tool_response:{tool_name}",
        payload=payload,
        parent_sig=request_sig,
    )
    
    if MOSS_API_KEY:
        return await _enterprise_sign(envelope)
    
    return _local_sign(envelope)


def sign_resource_access(
    resource_uri: str,
    agent_id: str,
    *,
    access_type: str = "read",
    context: Optional[Dict[str, Any]] = None,
) -> MCPSignResult:
    """
    Sign an MCP resource access.
    
    MCP resources are data sources (files, databases, APIs) that tools
    can access. This creates a record of what data the agent accessed.
    
    Args:
        resource_uri: URI of the resource being accessed
        agent_id: Identifier for the agent
        access_type: Type of access (read, write, etc.)
        context: Optional context
    
    Returns:
        MCPSignResult with signature and policy decision
    """
    payload = {
        "mcp_type": "resource_access",
        "resource_uri": resource_uri,
        "access_type": access_type,
    }
    
    if context:
        payload["context"] = context
    
    envelope = _create_envelope(
        agent_id=agent_id,
        action=f"mcp:resource:{access_type}",
        payload=payload,
    )
    
    if MOSS_API_KEY:
        import asyncio
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                logger.warning("sign_resource_access called in async context with MOSS_API_KEY set")
                return MCPSignResult(
                    signature="",
                    signature_id="",
                    timestamp=envelope["timestamp"],
                    payload_hash=envelope["payload_hash"],
                    verified=False,
                    blocked=True,
                    block_reason="Synchronous signing in async context",
                    decision="BLOCK",
                    mode="enterprise",
                )
            return loop.run_until_complete(_enterprise_sign(envelope))
        except RuntimeError:
            return _local_sign(envelope)
    
    return _local_sign(envelope)


def verify_signed_request(
    signature: str,
    signature_id: str,
    payload: Dict[str, Any],
) -> MCPVerifyResult:
    """
    Verify a signed MCP request.
    
    This checks that the signature is valid and the payload hasn't been tampered.
    For enterprise mode, also checks MOSS API for revocation status.
    
    Args:
        signature: The signature to verify
        signature_id: Signature ID from original signing
        payload: The payload that was signed
    
    Returns:
        MCPVerifyResult with valid=True/False
    """
    # Local signatures are dev-only and NOT cryptographically verified
    if signature_id.startswith("local_"):
        return MCPVerifyResult(
            valid=False,
            signature_id=signature_id,
            error="Local signatures are not cryptographically verified (dev mode only)",
        )
    
    # For enterprise signatures, verify via API
    if MOSS_API_KEY:
        import httpx
        import asyncio
        
        async def _verify():
            async with httpx.AsyncClient() as client:
                try:
                    response = await client.post(
                        f"{MOSS_API_URL}/v1/verify",
                        json={
                            "signature": signature,
                            "signature_id": signature_id,
                            "payload": payload,
                        },
                        headers={"Authorization": f"Bearer {MOSS_API_KEY}"},
                        timeout=10.0,
                    )
                    
                    if response.status_code == 200:
                        data = response.json()
                        return MCPVerifyResult(
                            valid=data.get("valid", False),
                            signature_id=signature_id,
                        )
                    else:
                        return MCPVerifyResult(
                            valid=False,
                            signature_id=signature_id,
                            error=f"API error: {response.status_code}",
                        )
                except Exception as e:
                    return MCPVerifyResult(
                        valid=False,
                        signature_id=signature_id,
                        error=str(e),
                    )
        
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                # Cannot verify synchronously in async context - fail-closed
                return MCPVerifyResult(
                    valid=False,
                    signature_id=signature_id,
                    error="Cannot verify synchronously in async context - use verify_signed_request_async",
                )
            return loop.run_until_complete(_verify())
        except RuntimeError:
            return MCPVerifyResult(
                valid=False,
                signature_id=signature_id,
                error="No event loop available for verification",
            )
    
    # No API key and not a local signature - cannot verify
    return MCPVerifyResult(
        valid=False,
        signature_id=signature_id,
        error="No MOSS_API_KEY set and signature is not a local dev signature",
    )
