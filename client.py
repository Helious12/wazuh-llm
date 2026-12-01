"""MCP Host/Client: function calling with Grok or an API-free simulation."""
import asyncio
import json
import os
import sys
from pathlib import Path
from fastmcp import Client
from fastmcp.exceptions import ToolError

SERVER_FILE = str(Path(__file__).with_name("mcp_server.py"))
XAI_BASE_URL = os.getenv("XAI_BASE_URL", "https://api.x.ai/v1")
GROK_MODEL = os.getenv("GROK_MODEL", "grok-4.7")
USE_REAL_GROK = os.getenv("USE_REAL_GROK", "0") == "1"


def read_question():
    # Prevent invalid UTF-8 bytes from entering JSON requests.
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="strict")
    while True:
        try:
            question = input("Enter your question (exit to quit, Enter for the SSH example): ").strip()
            question.encode("utf-8", errors="strict")
            break
        except UnicodeError:
            print(
                "Input is not valid UTF-8. Enable UTF-8 in your terminal "
                "as described in the README and try again, or enter an ASCII-only question."
            )
        except EOFError:
            return None
    if question.lower() == "exit":
        return None
    return question or (
        "Find all failed SSH login attempts from IP address "
        "192.168.100.10 in the last 24 hours."
    )


async def answer_question(grok, mcp, question, tool_definitions, allowed_names, previous_response_id=None):
    context = {"previous_response_id": previous_response_id} if previous_response_id else {}
    response = await grok.responses.create(
        **context,
        model=GROK_MODEL,
        input=[{"role": "user", "content": question}],
        tools=tool_definitions,
    )

    outputs = []
    for call in response.output:
        if call.type != "function_call":
            continue
        print(f"[GROK] Requested tool call {call.name}: {call.arguments}")
        if call.name not in allowed_names:
            raise RuntimeError(f"Tool not allowed: {call.name}")
        args = json.loads(call.arguments)
        try:
            result = await mcp.call_tool(call.name, args)  # MCP: actual tools/call
        except ToolError as exc:
            # Return errors to the LLM; do not treat them as missing alerts.
            print(f"[MCP] Tool error: {exc}")
            output = {"is_error": True, "error": str(exc)}
        else:
            print("[MCP] Tool response received")
            output = result.data
        outputs.append({
            "type": "function_call_output",
            "call_id": call.call_id,
            "output": json.dumps(output, ensure_ascii=False, default=str),
        })

    if not outputs:
        print("[GROK] No tools called. Response:", response.output_text)
        return response.id

    final = await grok.responses.create(
        model=GROK_MODEL,
        previous_response_id=response.id,
        tool_choice="none",
        input=outputs,
        tools=tool_definitions,
    )
    print("\n[GROK] Final response:")
    print(final.output_text)
    return final.id


async def main():
    question = read_question()
    if question is None:
        print("Goodbye.")
        return

    # Use the MCP server URL on the Compose network when running in Docker.
    # Fall back to STDIO when MCP_SERVER_URL is not set.
    endpoint = os.getenv("MCP_SERVER_URL") or SERVER_FILE
    print(f"[MCP CLIENT] Connecting to {endpoint}")
    async with Client(endpoint) as mcp:
        available = await mcp.list_tools()  # MCP: tools/list
        tool_definitions = [
            {
                "type": "function",
                "name": t.name,
                "description": t.description or "",
                "parameters": t.inputSchema,
            }
            for t in available
        ]
        allowed_names = {t.name for t in available}
        print("\n[MCP] Available tools:", sorted(allowed_names))


        grok = None
        if USE_REAL_GROK:
            from openai import AsyncOpenAI

            api_key = os.getenv("XAI_API_KEY")
            if not api_key:
                raise RuntimeError("Missing XAI_API_KEY. Set the environment variable first.")
            grok = AsyncOpenAI(api_key=api_key, base_url=XAI_BASE_URL)

        previous_response_id = None
        try:
            while question is not None:
                try:
                    if grok is None:
                        # Mock mode uses fixed arguments, not question interpretation.
                        print("[MOCK LLM] Using fixed demo arguments.")
                        result = await mcp.call_tool("search_recent_alerts", {"hours": 24, "limit": 10})
                        print(json.dumps(result.data, ensure_ascii=False, indent=2))
                    else:
                        previous_response_id = await answer_question(
                            grok, mcp, question, tool_definitions, allowed_names,
                            previous_response_id,
                        )
                except Exception as exc:
                    print(f"[ERROR] Request failed: {exc}")
                question = read_question()
        finally:
            if grok is not None:
                await grok.close()
        print("Goodbye.")
        # test1


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nGoodbye.")
