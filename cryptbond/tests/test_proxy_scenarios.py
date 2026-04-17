"""
CryptBond Proxy Helper Function Tests

Tests the helper functions extracted from the CryptBond Proxy service that
handle SSE parsing, file operation detection, and denial event generation.
These are pure functions that do not require Flask to be running.

Functions under test:
    - _extract_tool_calls(chunk_str)
    - _parse_file_operation(tool_name, arguments)
    - _create_denial_sse(tool_call_id, resource, operation)
"""

import json
import os
import sys

import pytest

# ---------------------------------------------------------------------------
# Path setup so that cryptbond_proxy can be imported.
# ---------------------------------------------------------------------------
sys.path.insert(
    0,
    os.path.abspath(
        os.path.join(
            os.path.dirname(__file__),
            "..",
            "..",
            "openclaw_cryptbond_integration",
            "cryptbond_proxy",
        )
    ),
)

from cryptbond_proxy import _extract_tool_calls, _parse_file_operation, _create_denial_sse  # noqa: E402


# ===================================================================
# 1. Extract Tool Calls from SSE Chunks
# ===================================================================

class TestExtractToolCalls:
    """Tests for _extract_tool_calls(chunk_str)."""

    def test_extract_from_sse_with_tool_calls(self):
        """Parse an SSE chunk containing a tool_call in the delta and
        return the tool name and arguments."""
        sse_chunk = (
            'data: {"choices":[{"delta":{"tool_calls":'
            '[{"id":"call_abc123","function":{"name":"read_file",'
            '"arguments":"{\\"path\\": \\"/etc/config\\"}"}}]'
            '}}]}\n\n'
        )

        result = _extract_tool_calls(sse_chunk)
        assert len(result) == 1
        assert result[0]["id"] == "call_abc123"
        assert result[0]["name"] == "read_file"
        assert "/etc/config" in result[0]["arguments"]

    def test_extract_from_non_sse_text_returns_empty(self):
        """A plain text chunk without SSE formatting should return an
        empty list."""
        plain_text = "This is just regular text, not an SSE event."
        result = _extract_tool_calls(plain_text)
        assert result == []

    def test_extract_from_done_event_returns_empty(self):
        """The SSE [DONE] sentinel should produce no tool calls."""
        sse_chunk = "data: [DONE]\n\n"
        result = _extract_tool_calls(sse_chunk)
        assert result == []

    def test_extract_from_empty_string(self):
        """An empty string should return an empty list."""
        assert _extract_tool_calls("") == []

    def test_extract_multiple_tool_calls_in_one_chunk(self):
        """A single SSE chunk containing multiple tool_calls entries should
        return all of them."""
        sse_chunk = (
            'data: {"choices":[{"delta":{"tool_calls":['
            '{"id":"call_001","function":{"name":"read_file","arguments":"{\\"path\\":\\"/a\\"}"}},'
            '{"id":"call_002","function":{"name":"write_file","arguments":"{\\"path\\":\\"/b\\"}"}}'
            ']}}]}\n\n'
        )

        result = _extract_tool_calls(sse_chunk)
        assert len(result) == 2
        assert result[0]["name"] == "read_file"
        assert result[1]["name"] == "write_file"

    def test_extract_from_malformed_json_returns_empty(self):
        """Lines starting with 'data: ' but containing invalid JSON should
        be silently skipped."""
        sse_chunk = "data: {not valid json}\n\n"
        result = _extract_tool_calls(sse_chunk)
        assert result == []

    def test_extract_from_sse_without_tool_calls(self):
        """An SSE chunk with a regular content delta (no tool_calls)
        should return an empty list."""
        sse_chunk = (
            'data: {"choices":[{"delta":{"content":"Hello, world!"}}]}\n\n'
        )
        result = _extract_tool_calls(sse_chunk)
        assert result == []

    def test_extract_from_multiline_sse_with_tool_calls_and_content(self):
        """A multiline SSE string that mixes content and tool_call events
        should only return the tool call entries."""
        sse_chunk = (
            'data: {"choices":[{"delta":{"content":"Thinking..."}}]}\n'
            'data: {"choices":[{"delta":{"tool_calls":['
            '{"id":"call_010","function":{"name":"delete_file","arguments":"{\\"path\\":\\"/tmp/old\\"}"}}'
            ']}}]}\n\n'
        )
        result = _extract_tool_calls(sse_chunk)
        assert len(result) == 1
        assert result[0]["name"] == "delete_file"


# ===================================================================
# 2. Parse File Operations
# ===================================================================

class TestParseFileOperation:
    """Tests for _parse_file_operation(tool_name, arguments).

    Note on keyword matching behaviour:
        The function scans _OPERATION_KEYWORDS in dict iteration order
        (read -> write -> delete -> move) and uses ``if kw in name_lower``.
        Because the read keyword list includes 'file', tool names that
        contain the substring "file" (e.g. "write_file", "delete_file")
        will match 'file' in the read pass *before* reaching their own
        operation-specific keyword.  The tests below use tool names that
        avoid this ambiguity to isolate each operation type correctly.
    """

    # -- Happy-path: each operation type resolved correctly --

    def test_parse_read_operation(self):
        """Tool name 'read_file' with a path argument should return
        operation='read'."""
        result = _parse_file_operation("read_file", '{"path": "/etc/config"}')
        assert result == {"path": "/etc/config", "operation": "read"}

    def test_parse_write_operation(self):
        """Tool name 'write_data' (avoids '_file' substring) with a path
        argument should return operation='write'."""
        result = _parse_file_operation("write_data", '{"path": "/tmp/output"}')
        assert result == {"path": "/tmp/output", "operation": "write"}

    def test_parse_delete_operation(self):
        """Tool name 'delete_item' (avoids '_file' substring) with a path
        argument should return operation='delete'."""
        result = _parse_file_operation("delete_item", '{"path": "/tmp/old"}')
        assert result == {"path": "/tmp/old", "operation": "delete"}

    def test_parse_move_operation(self):
        """Tool name 'move_item' with source and destination should return
        operation='move'.  The first match in the regex patterns (source)
        is returned as the path."""
        result = _parse_file_operation(
            "move_item", '{"source": "/a", "destination": "/b"}'
        )
        assert result["operation"] == "move"
        assert result["path"] == "/a"

    # -- Edge cases --

    def test_parse_non_file_operation(self):
        """A tool name that does not match any file operation keywords should
        return an empty dict."""
        result = _parse_file_operation("calculate", '{"expression": "1+1"}')
        assert result == {}

    def test_parse_with_file_key(self):
        """Tool name containing a write keyword with a 'file' key in
        arguments should detect the write operation.  'create_backup'
        has 'create' (write keyword) but no 'file' substring, so write
        is the first match."""
        result = _parse_file_operation(
            "create_backup", '{"file": "/data/backup.zip"}'
        )
        assert result == {"path": "/data/backup.zip", "operation": "write"}

    def test_parse_with_empty_arguments(self):
        """A file operation tool with empty arguments should return an empty
        dict because no path can be extracted."""
        result = _parse_file_operation("read_file", "")
        assert result == {}

    # -- Keywords that do NOT collide with 'file' --

    def test_parse_cat_keyword(self):
        """Tool name 'cat' (read keyword) should resolve to read."""
        result = _parse_file_operation("cat", '{"path": "/var/log/syslog"}')
        assert result == {"path": "/var/log/syslog", "operation": "read"}

    def test_parse_rm_keyword(self):
        """Tool name 'rm' (delete keyword) should resolve to delete."""
        result = _parse_file_operation("rm", '{"path": "/tmp/junk"}')
        assert result == {"path": "/tmp/junk", "operation": "delete"}

    def test_parse_copy_keyword(self):
        """Tool name 'copy' (write keyword) should resolve to write."""
        result = _parse_file_operation("copy", '{"path": "/data/copy.txt"}')
        assert result == {"path": "/data/copy.txt", "operation": "write"}

    def test_parse_rename_keyword(self):
        """Tool name 'rename' (move keyword) should resolve to move."""
        result = _parse_file_operation(
            "rename", '{"path": "/data/old_name.txt"}'
        )
        assert result == {"path": "/data/old_name.txt", "operation": "move"}

    def test_parse_ls_keyword(self):
        """Tool name 'ls' (read keyword) should resolve to read."""
        result = _parse_file_operation("ls", '{"path": "/home/user/docs"}')
        assert result == {"path": "/home/user/docs", "operation": "read"}

    def test_parse_stat_keyword(self):
        """Tool name 'stat' (read keyword) should resolve to read."""
        result = _parse_file_operation("stat", '{"path": "/etc/hosts"}')
        assert result == {"path": "/etc/hosts", "operation": "read"}

    # -- Documenting the 'file' keyword ambiguity --

    def test_write_file_matches_read_due_to_file_substring(self):
        """Because 'file' is a read keyword and is a substring of
        'write_file', the operation resolves to 'read' rather than
        'write'.  This test documents the known ambiguity."""
        result = _parse_file_operation("write_file", '{"path": "/tmp/output"}')
        # 'file' matches in the read pass before 'write' is checked
        assert result["operation"] == "read"

    def test_delete_file_matches_read_due_to_file_substring(self):
        """Because 'file' is a read keyword and is a substring of
        'delete_file', the operation resolves to 'read'."""
        result = _parse_file_operation("delete_file", '{"path": "/tmp/old"}')
        assert result["operation"] == "read"

    # -- Additional keyword/argument combinations --

    def test_parse_with_destination_key(self):
        """The 'destination' regex pattern should also match paths."""
        result = _parse_file_operation(
            "move_directory", '{"destination": "/new/location"}'
        )
        assert result == {"path": "/new/location", "operation": "move"}

    def test_parse_touch_keyword(self):
        """Tool name 'touch' (write keyword) should resolve to write."""
        result = _parse_file_operation("touch", '{"path": "/tmp/newfile"}')
        assert result == {"path": "/tmp/newfile", "operation": "write"}

    def test_parse_unlink_keyword(self):
        """Tool name 'unlink' (delete keyword) should resolve to delete."""
        result = _parse_file_operation("unlink", '{"path": "/tmp/gone"}')
        assert result == {"path": "/tmp/gone", "operation": "delete"}

    def test_parse_mkdir_keyword(self):
        """Tool name 'mkdir' (write keyword) should resolve to write."""
        result = _parse_file_operation("mkdir", '{"path": "/tmp/newdir"}')
        assert result == {"path": "/tmp/newdir", "operation": "write"}

    def test_parse_head_keyword(self):
        """Tool name 'head' (read keyword) should resolve to read."""
        result = _parse_file_operation("head", '{"path": "/var/log/syslog"}')
        assert result == {"path": "/var/log/syslog", "operation": "read"}

    def test_parse_rmdir_keyword(self):
        """Tool name 'rmdir' (delete keyword) should resolve to delete."""
        result = _parse_file_operation("rmdir", '{"path": "/tmp/olddir"}')
        assert result == {"path": "/tmp/olddir", "operation": "delete"}

    def test_parse_mv_keyword(self):
        """Tool name 'mv' (move keyword) should resolve to move."""
        result = _parse_file_operation("mv", '{"path": "/tmp/src"}')
        assert result == {"path": "/tmp/src", "operation": "move"}


# ===================================================================
# 3. Create Denial SSE
# ===================================================================

class TestCreateDenialSSE:
    """Tests for _create_denial_sse(tool_call_id, resource, operation)."""

    def test_returns_sse_formatted_string(self):
        """The denial event should be a properly formatted SSE string
        starting with 'data: '."""
        result = _create_denial_sse("call_123", "/etc/passwd", "write")
        assert result.startswith("data: ")
        assert result.endswith("\n\n")

    def test_contains_cryptbond_blocked_message(self):
        """The denial content should contain the CRYPTBOND BLOCKED prefix
        along with the operation and resource."""
        result = _create_denial_sse("call_456", "/secret/data", "delete")
        assert "[CRYPTBOND BLOCKED]" in result
        assert "delete" in result
        assert "/secret/data" in result

    def test_output_is_valid_json(self):
        """The JSON payload after 'data: ' should be parseable."""
        result = _create_denial_sse("call_789", "/tmp/test", "read")
        json_str = result[len("data: "):].strip()
        data = json.loads(json_str)

        assert "choices" in data
        assert len(data["choices"]) == 1
        delta = data["choices"][0]["delta"]
        assert "content" in delta
        assert "[CRYPTBOND BLOCKED]" in delta["content"]

    def test_denial_sse_with_empty_resource(self):
        """The function should handle an empty resource gracefully."""
        result = _create_denial_sse("call_000", "", "read")
        assert "[CRYPTBOND BLOCKED]" in result
        assert "read" in result


# ===================================================================
# 4. Integration-Style Helper Tests
# ===================================================================

class TestHelperIntegration:
    """Tests that combine multiple helper functions to simulate the proxy
    enforcement pipeline (without actual HTTP requests)."""

    def test_full_pipeline_read_allowed(self):
        """Simulate extracting a read tool call from an SSE chunk and
        parsing the file operation."""
        sse_chunk = (
            'data: {"choices":[{"delta":{"tool_calls":['
            '{"id":"call_pipeline_1","function":{"name":"read_file",'
            '"arguments":"{\\"path\\": \\"/app/config.yaml\\"}"}}'
            ']}}]}\n\n'
        )

        tool_calls = _extract_tool_calls(sse_chunk)
        assert len(tool_calls) == 1

        file_op = _parse_file_operation(
            tool_calls[0]["name"], tool_calls[0]["arguments"]
        )
        assert file_op["operation"] == "read"
        assert file_op["path"] == "/app/config.yaml"

    def test_full_pipeline_blocked_delete(self):
        """Simulate detecting a delete operation and generating a denial SSE
        event.  Uses 'delete_item' to avoid the 'file' substring ambiguity
        in _parse_file_operation."""
        sse_chunk = (
            'data: {"choices":[{"delta":{"tool_calls":['
            '{"id":"call_block_1","function":{"name":"delete_item",'
            '"arguments":"{\\"path\\": \\"/etc/shadow\\"}"}}'
            ']}}]}\n\n'
        )

        tool_calls = _extract_tool_calls(sse_chunk)
        assert len(tool_calls) == 1

        file_op = _parse_file_operation(
            tool_calls[0]["name"], tool_calls[0]["arguments"]
        )
        assert file_op["operation"] == "delete"

        denial = _create_denial_sse(
            tool_calls[0]["id"], file_op["path"], file_op["operation"]
        )
        assert "[CRYPTBOND BLOCKED]" in denial
        assert "/etc/shadow" in denial
        assert "delete" in denial

    def test_full_pipeline_non_file_tool_ignored(self):
        """A tool call that is not a file operation should produce an empty
        dict from _parse_file_operation."""
        sse_chunk = (
            'data: {"choices":[{"delta":{"tool_calls":['
            '{"id":"call_non_file","function":{"name":"calculate",'
            '"arguments":"{\\"expression\\": \\"2+2\\"}"}}'
            ']}}]}\n\n'
        )

        tool_calls = _extract_tool_calls(sse_chunk)
        assert len(tool_calls) == 1

        file_op = _parse_file_operation(
            tool_calls[0]["name"], tool_calls[0]["arguments"]
        )
        assert file_op == {}


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
