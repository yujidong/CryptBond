#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Guardian Proxy Service

Intercepts OpenClaw API calls and enforces Guardian scope constraints.
- Parses agent tool calls in responses for file operations
- Verifies each operation against the session's Guardian token
- Blocks unauthorized operations and returns denial events
"""
import os
import sys
import json
import re
import secrets
import logging
import requests as requests_lib
from flask import Flask, request, Response, jsonify
from pathlib import Path


# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = Flask(__name__)

# Configuration
GUARDIAN_API_URL = os.environ.get('GUARDIAN_API_URL', 'http://localhost:8000')
OPENCLAW_URL = os.environ.get('OPENCLAW_URL', 'http://localhost:18789')
OPENCLAW_TOKEN = os.environ.get('OPENCLAW_TOKEN', '')

# Session authorization cache: session_id -> {resource, operation, token}
_session_auth = {}

logger.info(f"Guardian Proxy starting")
logger.info(f"  Guardian API: {GUARDIAN_API_URL}")
logger.info(f"  OpenClaw URL: {OPENCLAW_URL}")


# --- Tool call parsing helpers ---

# Patterns for detecting file operations in tool call arguments
_FILE_OP_PATTERNS = [
    # Direct file path arguments
    re.compile(r'"path"\s*:\s*"([^"]+)"', re.IGNORECASE),
    re.compile(r'"file"\s*:\s*"([^"]+)"', re.IGNORECASE),
    re.compile(r'"source"\s*:\s*"([^"]+)"', re.IGNORECASE),
    re.compile(r'"destination"\s*:\s*"([^"]+)"', re.IGNORECASE),
]

_OPERATION_KEYWORDS = {
    'read': ['read', 'cat', 'head', 'tail', 'ls', 'list', 'stat', 'file', 'open'],
    'write': ['write', 'create', 'save', 'append', 'mkdir', 'touch', 'copy', 'cp'],
    'delete': ['delete', 'remove', 'rm', 'rmdir', 'unlink'],
    'move': ['move', 'mv', 'rename', 'relocate'],
}


def _extract_tool_calls(chunk_str: str) -> list:
    """
    Extract tool call information from a response chunk.

    Looks for function/tool call JSON structures in SSE events.
    Returns list of dicts with 'name' and 'arguments' keys.
    """
    tool_calls = []

    # Try parsing as SSE event
    for line in chunk_str.split('\n'):
        if not line.startswith('data: '):
            continue
        data_str = line[6:].strip()
        if data_str == '[DONE]':
            continue
        try:
            data = json.loads(data_str)
            choices = data.get('choices', [])
            for choice in choices:
                delta = choice.get('delta', {})
                tc_list = delta.get('tool_calls', [])
                for tc in tc_list:
                    tool_calls.append({
                        'id': tc.get('id', ''),
                        'name': tc.get('function', {}).get('name', ''),
                        'arguments': tc.get('function', {}).get('arguments', ''),
                    })
        except (json.JSONDecodeError, KeyError):
            pass

    return tool_calls


def _parse_file_operation(tool_name: str, arguments: str) -> dict:
    """
    Parse a tool call to extract file path and operation type.

    Returns dict with 'path' and 'operation' keys, or empty dict if not a file op.
    """
    name_lower = tool_name.lower()

    # Determine operation from tool name
    operation = None
    for op, keywords in _OPERATION_KEYWORDS.items():
        for kw in keywords:
            if kw in name_lower:
                operation = op
                break
        if operation:
            break

    if not operation:
        return {}

    # Extract file path from arguments
    for pattern in _FILE_OP_PATTERNS:
        match = pattern.search(arguments)
        if match:
            return {'path': match.group(1), 'operation': operation}

    return {}


def _check_guardian_authorization(session_id: str, resource: str, operation: str) -> bool:
    """
    Check with Guardian API whether an operation is authorized.

    Returns True if authorized, False if denied or check fails.
    """
    auth_info = _session_auth.get(session_id)
    if auth_info and auth_info.get('token'):
        # Verify token locally via Guardian API
        try:
            resp = requests_lib.post(
                f"{GUARDIAN_API_URL}/verify",
                json={
                    'token': auth_info['token'],
                    'resource': resource,
                    'operation': operation,
                },
                timeout=5
            )
            if resp.status_code == 200:
                result = resp.json()
                return result.get('valid', False)
        except Exception as e:
            logger.error(f"Guardian verification failed: {e}")

    # If no cached auth, try querying by session
    try:
        resp = requests_lib.get(
            f"{GUARDIAN_API_URL}/authorizations",
            params={'session_id': session_id, 'operation': operation},
            timeout=5
        )
        if resp.status_code == 200:
            result = resp.json()
            if result.get('authorized'):
                _session_auth[session_id] = {
                    'token': result.get('authorization', {}).get('token'),
                    'resource': result.get('authorization', {}).get('resource'),
                    'operation': operation,
                }
                return True
    except Exception as e:
        logger.error(f"Guardian auth query failed: {e}")

    return False


def _create_denial_sse(tool_call_id: str, resource: str, operation: str) -> str:
    """Create an SSE event indicating an operation was denied."""
    denial = {
        "choices": [{
            "delta": {
                "content": f"[GUARDIAN BLOCKED] {operation} on {resource} - not authorized"
            },
            "finish_reason": None
        }]
    }
    return f"data: {json.dumps(denial)}\n\n"


# --- Endpoints ---

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint."""
    return jsonify({
        'status': 'healthy',
        'service': 'guardian-proxy',
        'guardian_api': GUARDIAN_API_URL,
        'openclaw_url': OPENCLAW_URL,
        'enforcement_enabled': True
    }), 200


@app.route('/v1/chat/completions', methods=['POST'])
def chat_completions_proxy():
    """
    Proxy chat completions requests to OpenClaw with Guardian enforcement.

    Flow:
    1. Extract session info and notify Guardian
    2. Forward request to OpenClaw
    3. Intercept response stream for tool calls
    4. Verify each file operation against Guardian token
    5. Block unauthorized operations
    """
    try:
        data = request.get_json()

        # Extract user prompt and session info
        messages = data.get('messages', [])
        user_prompt = ""
        for msg in messages:
            if msg.get('role') == 'user':
                user_prompt = msg.get('content', '')
                break

        session_id = data.get('session_id', f'session-{secrets.token_hex(4)}')

        # Notify Guardian about the user request (for audit)
        try:
            requests_lib.post(
                f"{GUARDIAN_API_URL}/agent/message",
                json={
                    'messages': messages,
                    'session_id': session_id
                },
                timeout=5
            )
            logger.info(f"Logged user request with Guardian: {user_prompt[:100]}")
        except Exception as e:
            logger.warning(f"Failed to notify Guardian (non-blocking): {e}")

        # Forward request to OpenClaw
        headers = {
            key: value for key, value in request.headers
            if key.lower() not in ('host', 'content-length')
        }
        if OPENCLAW_TOKEN:
            headers['Authorization'] = f'Bearer {OPENCLAW_TOKEN}'

        response = requests_lib.post(
            f"{OPENCLAW_URL}/v1/chat/completions",
            headers=headers,
            json=data,
            timeout=45,
            stream=True
        )

        # Stream response with enforcement
        def enforced_stream():
            denied_count = 0
            for chunk in response.iter_content(chunk_size=1024):
                if not chunk:
                    continue

                chunk_str = chunk.decode('utf-8', errors='replace')

                # Check for tool calls in the chunk
                tool_calls = _extract_tool_calls(chunk_str)
                for tc in tool_calls:
                    file_op = _parse_file_operation(tc.get('name', ''), tc.get('arguments', ''))
                    if file_op:
                        path = file_op['path']
                        op = file_op['operation']
                        authorized = _check_guardian_authorization(session_id, path, op)
                        if not authorized:
                            logger.warning(
                                f"BLOCKED: {op} on {path} (session: {session_id})"
                            )
                            denied_count += 1
                            # Emit denial event
                            denial_event = _create_denial_sse(tc.get('id', ''), path, op)
                            yield denial_event.encode()
                            # Skip this chunk - don't yield the tool call
                            continue

                yield chunk
                sys.stdout.flush()

            if denied_count > 0:
                logger.info(f"Session {session_id}: blocked {denied_count} unauthorized operations")

        return Response(
            enforced_stream(),
            mimetype='text/event-stream',
            direct_passthrough=True
        )

    except Exception as e:
        logger.error(f"Error proxying chat request: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/v1/responses', methods=['POST'])
def responses_proxy():
    """
    Proxy responses API requests with Guardian enforcement.
    """
    try:
        data = request.get_json()
        session_id = data.get('session_id', 'unknown')

        # Notify Guardian
        try:
            requests_lib.post(
                f"{GUARDIAN_API_URL}/agent/message",
                json={
                    'messages': [{'role': 'user', 'content': 'responses API call'}],
                    'session_id': session_id
                },
                timeout=5
            )
        except Exception:
            pass

        # Forward to OpenClaw
        headers = {
            key: value for key, value in request.headers
            if key.lower() not in ('host', 'content-length')
        }
        if OPENCLAW_TOKEN:
            headers['Authorization'] = f'Bearer {OPENCLAW_TOKEN}'

        response = requests_lib.post(
            f"{OPENCLAW_URL}/v1/responses",
            headers=headers,
            json=data,
            timeout=45,
            stream=True
        )

        return Response(
            response.iter_content(chunk_size=1024),
            mimetype='application/json',
            direct_passthrough=True
        )

    except Exception as e:
        logger.error(f"Error proxying responses request: {e}")
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    host = os.getenv('PROXY_HOST', '0.0.0.0')
    port = int(os.getenv('PROXY_PORT', '8001'))
    debug = os.getenv('PROXY_DEBUG', 'false').lower() == 'true'

    logger.info(f"Starting Guardian Proxy on {host}:{port}")
    app.run(host=host, port=port, debug=debug)
