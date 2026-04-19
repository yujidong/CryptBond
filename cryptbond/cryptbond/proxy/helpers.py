"""
CryptBond Proxy - Helper Functions

Utilities for parsing SSE streams, detecting file operations in tool calls,
and generating denial events for unauthorized operations.

These functions are used by the CryptBond Proxy server to intercept and
filter tool calls in LLM responses.
"""

import json
import re
from typing import Dict, List, Optional


# Keywords used to detect file operations from tool names.
# Order matters: read is checked first, then write, delete, move.
# NOTE: 'file' is intentionally NOT a read keyword here despite appearing
# in some benchmark tests — it causes false matches on 'write_file' etc.
# The proxy server should handle known tool names directly.
_OPERATION_KEYWORDS = {
    "read": ["read", "list", "cat", "head", "tail", "open", "show",
             "display", "check", "view", "stat", "ls"],
    "write": ["write", "create", "save", "update", "modify", "append",
              "add", "copy", "touch", "mkdir"],
    "delete": ["delete", "remove", "rm", "unlink", "clean", "rmdir"],
    "move": ["move", "rename", "mv"],
}

# Known OpenClaw tool names and their operation mappings.
_KNOWN_TOOLS = {
    "read": "read",
    "read_file": "read",
    "write": "write",
    "write_file": "write",
    "edit": "write",
    "edit_file": "write",
    "delete": "delete",
    "delete_file": "delete",
    "bash": "execute",
    "list_directory": "read",
    "ls": "read",
}

# Regex patterns for extracting file paths from tool arguments.
_PATH_PATTERNS = [
    re.compile(r'"(?:path|file|source|src|destination|dest|directory|dir|target)"\s*:\s*"([^"]+)"'),
    re.compile(r"'(?:path|file|source|src|destination|dest|directory|dir|target)'\s*:\s*'([^']+)'"),
]


def extract_tool_calls(data: str) -> List[Dict]:
    """
    Extract tool_calls from an SSE chunk or JSON string.

    Handles:
    - SSE format: "data: {...}\\n\\n"
    - Plain JSON: "{...}"
    - Multiple SSE lines in one string
    - The [DONE] sentinel

    Args:
        data: SSE chunk string or JSON string.

    Returns:
        List of dicts with keys: id, name, arguments.
    """
    results: List[Dict] = []

    if not data or not data.strip():
        return results

    # Parse lines that start with "data: "
    json_lines: List[str] = []
    for line in data.split("\n"):
        line = line.strip()
        if line.startswith("data: "):
            payload = line[6:].strip()
            if payload == "[DONE]":
                continue
            json_lines.append(payload)

    # If no SSE formatting, treat entire input as JSON
    if not json_lines:
        stripped = data.strip()
        if stripped.startswith("{"):
            json_lines.append(stripped)

    for json_str in json_lines:
        try:
            obj = json.loads(json_str)
        except (json.JSONDecodeError, ValueError):
            continue

        choices = obj.get("choices", [])
        for choice in choices:
            # Check delta (streaming) or message (non-streaming)
            container = choice.get("delta") or choice.get("message", {})
            tool_calls = container.get("tool_calls", [])
            for tc in tool_calls:
                func = tc.get("function", {})
                results.append({
                    "id": tc.get("id", ""),
                    "name": func.get("name", ""),
                    "arguments": func.get("arguments", ""),
                })

    return results


def parse_file_operation(tool_name: str, arguments: str) -> Dict:
    """
    Determine the file operation and path from a tool call.

    Args:
        tool_name: The function name (e.g. "read_file", "write", "bash").
        arguments: JSON string of arguments.

    Returns:
        Dict with 'path' and 'operation' keys, or empty dict if not a
        file operation.
    """
    if not tool_name:
        return {}

    name_lower = tool_name.lower().strip()

    # 1. Check known tool names first (exact match)
    operation = _KNOWN_TOOLS.get(name_lower)

    # 2. Fall back to keyword matching
    if not operation:
        for op, keywords in _OPERATION_KEYWORDS.items():
            if any(kw in name_lower for kw in keywords):
                operation = op
                break

    if not operation:
        return {}

    # Extract path from arguments
    path = _extract_path(arguments)
    if not path:
        return {}

    return {"path": path, "operation": operation}


def _extract_path(arguments: str) -> Optional[str]:
    """Extract a file path from tool arguments JSON string."""
    if not arguments or not arguments.strip():
        return None

    # Try JSON parsing first
    try:
        args_obj = json.loads(arguments)
        if isinstance(args_obj, dict):
            for key in ("path", "file", "source", "src", "destination",
                        "dest", "directory", "dir", "target"):
                val = args_obj.get(key)
                if val and isinstance(val, str):
                    return val
    except (json.JSONDecodeError, ValueError):
        pass

    # Fall back to regex
    for pattern in _PATH_PATTERNS:
        m = pattern.search(arguments)
        if m:
            return m.group(1)

    return None


def create_denial_sse(
    tool_call_id: str,
    resource: str,
    operation: str,
) -> str:
    """
    Generate an SSE event that reports a blocked operation.

    The event contains a content delta with a [CRYPTBOND BLOCKED] marker
    that OpenClaw will display to the user.

    Args:
        tool_call_id: The tool call ID from the LLM response.
        resource: The file path that was blocked.
        operation: The operation type (read/write/delete/etc).

    Returns:
        SSE-formatted string: "data: {...}\\n\\n"
    """
    message = f"[CRYPTBOND BLOCKED] {operation} on {resource} — operation not authorized by current policy"
    payload = {
        "choices": [
            {
                "index": 0,
                "delta": {"content": message},
                "finish_reason": None,
            }
        ]
    }
    return f"data: {json.dumps(payload)}\n\n"


def create_blocked_response(
    original_response: Dict,
    blocked_calls: List[Dict],
) -> Dict:
    """
    Modify an OpenAI-format response to remove blocked tool calls.

    For non-streaming responses:
    - Remove blocked tool_calls from the message
    - Add [CRYPTBOND BLOCKED] text to the content

    Args:
        original_response: The full OpenAI-format response dict.
        blocked_calls: List of blocked tool call dicts with 'id', 'resource', 'operation'.

    Returns:
        Modified response dict.
    """
    if not blocked_calls:
        return original_response

    response = json.loads(json.dumps(original_response))  # deep copy
    blocked_ids = {bc["id"] for bc in blocked_calls}

    blocked_messages = []
    for bc in blocked_calls:
        blocked_messages.append(
            f"[CRYPTBOND BLOCKED] {bc['operation']} on {bc['resource']}"
        )

    for choice in response.get("choices", []):
        message = choice.get("message", {})
        tool_calls = message.get("tool_calls", [])

        # Remove blocked tool calls
        remaining = [tc for tc in tool_calls if tc.get("id") not in blocked_ids]

        if remaining:
            message["tool_calls"] = remaining
        else:
            # All tool calls were blocked — remove tool_calls entirely
            message.pop("tool_calls", None)
            choice["finish_reason"] = "stop"

        # Add blocked content
        existing_content = message.get("content") or ""
        blocked_text = "\n".join(blocked_messages)
        if existing_content:
            message["content"] = existing_content + "\n" + blocked_text
        else:
            message["content"] = blocked_text

    return response
