# moss-mcp

**Protocol-Level Governance for Model Context Protocol (MCP)**

MOSS integration that signs ALL MCP tool calls with ML-DSA-44 (NIST FIPS 204) post-quantum cryptography. By intercepting at the MCP transport layer, MOSS governs every tool invocation regardless of the agent framework.

## Why MCP-Level Governance?

| Approach | Coverage | Bypassable? |
|----------|----------|-------------|
| Framework SDKs (LangChain, CrewAI) | Per-framework | Yes - agent can call tools directly |
| **MCP Integration** | **All tools** | **No - MCP is the transport** |

MCP is becoming the standard interface for agent-to-tool communication. MOSS at the MCP layer = governance at the protocol level.

## Installation

```bash
pip install moss-mcp
```

## Quick Start

### Option 1: Wrap MCP Client

```python
from mcp import Client
from moss_mcp import wrap_mcp_client

# Your existing MCP client
client = Client(...)

# Wrap with MOSS - all tool calls are now signed
moss_client = wrap_mcp_client(client, agent_id="my-agent")

# Use normally - signing happens automatically
result = await moss_client.call_tool("send_email", {
    "to": "user@example.com",
    "body": "Hello"
})
# Tool call signed BEFORE execution (policy check)
# Tool result signed AFTER execution (audit trail)
```

### Option 2: MOSS MCP Server

```python
from moss_mcp import MOSSMCPServer

# Create MOSS-enabled MCP server
server = MOSSMCPServer(agent_id="email-service")

@server.tool()
async def send_email(to: str, body: str) -> str:
    # Your tool implementation
    return f"Sent to {to}"

# All tool calls through this server are signed
result = await server.call_tool("send_email", {"to": "...", "body": "..."})
```

### Option 3: Middleware (Deepest Integration)

```python
from moss_mcp import MOSSMCPMiddleware

# Create middleware
middleware = MOSSMCPMiddleware(
    agent_id="my-service",
    block_on_policy_violation=True,
)

# Process MCP messages through MOSS
async def handle_mcp_message(message: dict) -> dict:
    return await middleware.process_message(message, your_handler)
```

## Enterprise Mode

Set `MOSS_API_KEY` to enable:
- **ML-DSA-44 Signatures**: Post-quantum cryptographic signing
- **Policy Enforcement**: Block tool calls that violate policies
- **Audit Trail**: All tool calls logged with tamper-proof evidence
- **Kill Switch**: Instant agent revocation

```bash
export MOSS_API_KEY="moss_live_xxx"
export MOSS_API_URL="https://api.mosscomputing.com"  # Optional, defaults to production
```

## Signing Functions

For fine-grained control:

```python
from moss_mcp import sign_tool_request, sign_tool_response, sign_resource_access

# Sign before execution (get policy decision)
request_sig = await sign_tool_request_async(
    tool_name="send_email",
    arguments={"to": "user@example.com"},
    agent_id="email-agent"
)

if request_sig.blocked:
    raise Exception(f"Policy blocked: {request_sig.block_reason}")

# Execute tool...
result = await execute_tool(...)

# Sign after execution (create audit record)
response_sig = await sign_tool_response_async(
    tool_name="send_email",
    result=result,
    agent_id="email-agent",
    request_sig=request_sig.signature_id  # Links to request
)
```

## Policy Enforcement

When `MOSS_API_KEY` is set, tool calls are evaluated against your organization's policies:

```python
from moss_mcp import wrap_mcp_client
from moss_mcp.server import PolicyViolationError

moss_client = wrap_mcp_client(client, agent_id="trading-agent")

try:
    # This might be blocked by policy
    await moss_client.call_tool("execute_trade", {"amount": 1000000})
except PolicyViolationError as e:
    print(f"Blocked: {e.reason}")
    print(f"Signature ID: {e.signature_id}")  # Proof of block
```

## Causal Chaining

MOSS tracks the causal chain of agent actions:

```python
# First action
result1 = await sign_tool_request_async("analyze_data", {...}, agent_id="agent-1")

# Second action references first
result2 = await sign_tool_request_async(
    "make_decision",
    {...},
    agent_id="agent-2",
    parent_sig=result1.signature_id  # Creates causal link
)

# Query lineage via MOSS API
# GET /v1/lineage/{signature_id} returns full causal chain
```

## Resource Access Signing

Track what data agents access:

```python
from moss_mcp import sign_resource_access

# Sign before accessing a resource
sig = sign_resource_access(
    resource_uri="file:///data/customers.csv",
    agent_id="data-agent",
    access_type="read"
)

# Access is now logged with cryptographic proof
```

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      Agent (Any Framework)                   │
└─────────────────────────────┬───────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                    MOSS MCP Client Wrapper                   │
│  ┌─────────────────────────────────────────────────────────┐│
│  │ 1. sign_tool_request() → Policy evaluation              ││
│  │ 2. If ALLOW → call wrapped client                       ││
│  │ 3. sign_tool_response() → Audit record                  ││
│  └─────────────────────────────────────────────────────────┘│
└─────────────────────────────┬───────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                      MCP Transport                           │
└─────────────────────────────┬───────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                      MCP Server / Tools                      │
└─────────────────────────────────────────────────────────────┘
```

## ML-DSA-44 (NIST FIPS 204)

All signatures use ML-DSA-44 (formerly Dilithium2), the NIST post-quantum signature standard:

- **Quantum-Resistant**: Safe against Shor's algorithm
- **NIST Approved**: FIPS 204 (August 2024)
- **Signature Size**: ~2,420 bytes (~3,228 chars base64)
- **Verification**: O(1) constant time

## Links

- [MOSS Documentation](https://docs.mosscomputing.com)
- [MCP Integration Guide](https://docs.mosscomputing.com/sdks/mcp)
- [API Reference](https://api.mosscomputing.com/docs)
- [Dashboard](https://app.mosscomputing.com)

## License

MIT License - see [LICENSE](LICENSE) for details.
