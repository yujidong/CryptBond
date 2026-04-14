#!/usr/bin/env python3
"""
Guardian Agent - Main Application
Provides audit logging API for OpenClaw file operations
MVP Sprint 2: Added authorization management
"""
import os
import sys
import json
import uuid
import logging
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, Dict, List
from flask import Flask, request, jsonify, Response
from flask_cors import CORS

from audit_logger import AuditLogger

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - [Guardian Agent] - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

# Initialize Flask app
app = Flask(__name__)
CORS(app)

# Configuration
LOG_DIR = os.getenv('GUARDIAN_LOG_DIR', '/var/log/guardian')
LOG_LEVEL = os.getenv('GUARDIAN_LOG_LEVEL', 'INFO')
MAX_LOG_SIZE_MB = int(os.getenv('GUARDIAN_MAX_LOG_SIZE_MB', '100'))
MAX_LOG_FILES = int(os.getenv('GUARDIAN_MAX_LOG_FILES', '10'))

# Authorization storage (MVP: file-based)
AUTH_DIR = os.getenv('GUARDIAN_AUTH_DIR', '/var/lib/guardian')
AUTH_FILE = Path(AUTH_DIR) / 'authorizations.json'

# Set log level
logging.getLogger().setLevel(getattr(logging, LOG_LEVEL.upper(), logging.INFO))

# Initialize audit logger
audit_logger = AuditLogger(
    log_dir=LOG_DIR,
    max_size_mb=MAX_LOG_SIZE_MB,
    max_files=MAX_LOG_FILES
)


def ensure_auth_dir():
    """Ensure authorization directory and file exist"""
    AUTH_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not AUTH_FILE.exists():
        AUTH_FILE.write_text('[]')
        logger.info(f"Created authorization file: {AUTH_FILE}")


def load_authorizations() -> List[Dict]:
    """Load authorizations from file"""
    try:
        ensure_auth_dir()
        with open(AUTH_FILE, 'r') as f:
            return json.load(f)
    except Exception as e:
        logger.error(f"Failed to load authorizations: {e}")
        return []


def save_authorizations(authorizations: List[Dict]):
    """Save authorizations to file"""
    try:
        ensure_auth_dir()
        with open(AUTH_FILE, 'w') as f:
            json.dump(authorizations, f, indent=2)
        logger.info(f"Saved {len(authorizations)} authorizations")
    except Exception as e:
        logger.error(f"Failed to save authorizations: {e}")


# Initialize on startup
ensure_auth_dir()


@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'service': 'guardian-agent',
        'timestamp': datetime.utcnow().isoformat() + 'Z',
        'log_dir': LOG_DIR,
        'auth_dir': AUTH_DIR,
        'audit_enabled': True,
        'authorization_enabled': True
    }), 200


@app.route('/authorize', methods=['POST'])
def request_authorization():
    """
    Request user authorization for an operation
    MVP: Auto-authorize all requests

    Request body:
    {
        "resource": "/path/to/file",
        "operation": "read|write|delete",
        "session_id": "session-123",
        "user_prompt": "Read the configuration file",
        "risk_level": "low|medium|high|critical"
    }

    Returns:
    {
        "authorization_id": "auth_xxx",
        "authorized": true,
        "resource": "/path/to/file",
        "operation": "read",
        "session_id": "session-123",
        "timestamp": "2026-04-05T..."
    }
    """
    try:
        data = request.get_json()

        # Validate required fields
        required_fields = ['resource', 'operation', 'session_id']
        missing_fields = [f for f in required_fields if f not in data]
        if missing_fields:
            return jsonify({
                'success': False,
                'error': f'Missing required fields: {", ".join(missing_fields)}'
            }), 400

        # Validate operation
        valid_operations = ['read', 'write', 'delete']
        if data['operation'] not in valid_operations:
            return jsonify({
                'success': False,
                'error': f'Invalid operation. Must be one of: {", ".join(valid_operations)}'
            }), 400

        # MVP: Auto-authorize all requests
        auth_record = {
            "authorization_id": f"auth_{uuid.uuid4().hex[:12]}",
            "resource": data.get("resource"),
            "operation": data.get("operation"),
            "session_id": data.get("session_id"),
            "risk_level": data.get("risk_level", "low"),
            "user_prompt": data.get("user_prompt", ""),
            "authorized": True,  # MVP: Always authorize
            "timestamp": datetime.utcnow().isoformat() + 'Z',
            "auto_authorized": True  # Flag for MVP
        }

        # Save authorization
        authorizations = load_authorizations()
        authorizations.append(auth_record)
        save_authorizations(authorizations)

        logger.info(f"Authorized operation: {data['operation']} on {data['resource']} (auto-authorized)")

        return jsonify(auth_record), 201

    except Exception as e:
        logger.error(f"Failed to process authorization request: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/authorizations', methods=['GET'])
def get_authorizations():
    """
    Query authorization records

    Query parameters:
    - session_id: Filter by session ID (optional)
    - resource: Filter by resource path (optional)
    - operation: Filter by operation type (optional)

    Returns:
    {
        "authorized": true|false,
        "authorization": { ... }  // if authorized
    }
    """
    try:
        session_id = request.args.get("session_id")
        resource = request.args.get("resource")
        operation = request.args.get("operation")

        authorizations = load_authorizations()

        # Find matching authorization
        for auth in authorizations:
            if session_id and auth.get("session_id") != session_id:
                continue
            if resource and auth.get("resource") != resource:
                continue
            if operation and auth.get("operation") != operation:
                continue

            # Found a match
            logger.info(f"Found authorization for {operation} on {resource}")
            return jsonify({
                "authorized": auth.get("authorized", False),
                "authorization": auth
            }), 200

        # No match found
        logger.info(f"No authorization found for {operation} on {resource}")
        return jsonify({"authorized": False}), 200

    except Exception as e:
        logger.error(f"Failed to query authorizations: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/authorizations/list', methods=['GET'])
def list_authorizations():
    """
    List all authorization records with optional filters

    Query parameters:
    - session_id: Filter by session ID (optional)
    - limit: Maximum number of results (default: 100)

    Returns:
    {
        "success": true,
        "total": 50,
        "authorizations": [ ... ]
    }
    """
    try:
        session_id = request.args.get("session_id")
        limit = int(request.args.get("limit", "100"))

        authorizations = load_authorizations()

        # Filter by session_id if provided
        if session_id:
            authorizations = [a for a in authorizations if a.get("session_id") == session_id]

        # Apply limit
        total = len(authorizations)
        authorizations = authorizations[:limit]

        return jsonify({
            "success": True,
            "total": total,
            "limit": limit,
            "authorizations": authorizations
        }), 200

    except Exception as e:
        logger.error(f"Failed to list authorizations: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/authorizations/clear', methods=['POST'])
def clear_authorizations():
    """
    Clear authorization records

    Request body (optional):
    {
        "session_id": "session-123"  // Only clear authorizations for this session
    }

    Returns:
    {
        "success": true,
        "message": "Cleared X authorizations"
    }
    """
    try:
        data = request.get_json() or {}
        session_id = data.get("session_id")

        if session_id:
            # Clear only for specific session
            authorizations = load_authorizations()
            original_count = len(authorizations)
            authorizations = [a for a in authorizations if a.get("session_id") != session_id]
            save_authorizations(authorizations)
            cleared_count = original_count - len(authorizations)
            message = f"Cleared {cleared_count} authorizations for session {session_id}"
        else:
            # Clear all
            save_authorizations([])
            message = "Cleared all authorizations"

        logger.info(message)

        return jsonify({
            "success": True,
            "message": message
        }), 200

    except Exception as e:
        logger.error(f"Failed to clear authorizations: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/audit', methods=['POST'])
def log_audit():
    """
    Log a file operation audit event

    Request body:
    {
        "operation": "read|write|delete",
        "resource": "/path/to/file",
        "session_id": "session-123",
        "user_prompt": "Read the file",
        "decision": "allowed|denied|pending",
        "reason": "Operation permitted",
        "risk_level": "low|medium|high|critical",
        "metadata": {}  // optional
    }

    Returns:
    {
        "success": true,
        "log_entry": { ... }
    }
    """
    try:
        data = request.get_json()

        # Validate required fields
        required_fields = ['operation', 'resource', 'session_id', 'user_prompt',
                          'decision', 'reason', 'risk_level']

        missing_fields = [f for f in required_fields if f not in data]
        if missing_fields:
            return jsonify({
                'success': False,
                'error': f'Missing required fields: {", ".join(missing_fields)}'
            }), 400

        # Validate operation type
        valid_operations = ['read', 'write', 'delete']
        if data['operation'] not in valid_operations:
            return jsonify({
                'success': False,
                'error': f'Invalid operation. Must be one of: {", ".join(valid_operations)}'
            }), 400

        # Validate decision
        valid_decisions = ['allowed', 'denied', 'pending']
        if data['decision'] not in valid_decisions:
            return jsonify({
                'success': False,
                'error': f'Invalid decision. Must be one of: {", ".join(valid_decisions)}'
            }), 400

        # Validate risk level
        valid_risk_levels = ['low', 'medium', 'high', 'critical']
        if data['risk_level'] not in valid_risk_levels:
            return jsonify({
                'success': False,
                'error': f'Invalid risk level. Must be one of: {", ".join(valid_risk_levels)}'
            }), 400

        # Log the operation
        log_entry = audit_logger.log_operation(
            operation=data['operation'],
            resource=data['resource'],
            session_id=data['session_id'],
            user_prompt=data['user_prompt'],
            decision=data['decision'],
            reason=data['reason'],
            risk_level=data['risk_level'],
            metadata=data.get('metadata')
        )

        logger.info(f"Logged audit: {data['operation']} on {data['resource']} - {data['decision']}")

        return jsonify({
            'success': True,
            'log_entry': log_entry
        }), 201

    except Exception as e:
        logger.error(f"Failed to log audit: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/audit/query', methods=['GET'])
def query_audit_logs():
    """
    Query audit logs with filters and pagination

    Query parameters:
    - start_time: ISO 8601 timestamp (optional)
    - end_time: ISO 8601 timestamp (optional)
    - operation: Filter by operation type (optional)
    - session_id: Filter by session ID (optional)
    - risk_level: Filter by risk level (optional)
    - decision: Filter by decision (optional)
    - limit: Maximum number of results (default: 100)
    - offset: Offset for pagination (default: 0)

    Returns:
    {
        "success": true,
        "total": 50,
        "limit": 100,
        "offset": 0,
        "logs": [ ... ]
    }
    """
    try:
        # Parse query parameters
        start_time = None
        end_time = None

        if request.args.get('start_time'):
            try:
                start_time = datetime.fromisoformat(request.args.get('start_time').replace('Z', '+00:00'))
            except ValueError as e:
                return jsonify({
                    'success': False,
                    'error': f'Invalid start_time format: {e}'
                }), 400

        if request.args.get('end_time'):
            try:
                end_time = datetime.fromisoformat(request.args.get('end_time').replace('Z', '+00:00'))
            except ValueError as e:
                return jsonify({
                    'success': False,
                    'error': f'Invalid end_time format: {e}'
                }), 400

        operation = request.args.get('operation')
        session_id = request.args.get('session_id')
        risk_level = request.args.get('risk_level')
        decision = request.args.get('decision')

        try:
            limit = int(request.args.get('limit', '100'))
            offset = int(request.args.get('offset', '0'))
        except ValueError:
            return jsonify({
                'success': False,
                'error': 'Invalid limit or offset value'
            }), 400

        # Query logs
        logs = audit_logger.query_logs(
            start_time=start_time,
            end_time=end_time,
            operation=operation,
            session_id=session_id,
            risk_level=risk_level,
            decision=decision,
            limit=limit,
            offset=offset
        )

        # Get total count (approximate by querying with larger limit)
        all_logs = audit_logger.query_logs(
            start_time=start_time,
            end_time=end_time,
            operation=operation,
            session_id=session_id,
            risk_level=risk_level,
            decision=decision,
            limit=10000  # Reasonable upper limit
        )

        total = len(all_logs)

        logger.info(f"Query returned {len(logs)} logs (total: {total})")

        return jsonify({
            'success': True,
            'total': total,
            'limit': limit,
            'offset': offset,
            'logs': logs
        }), 200

    except Exception as e:
        logger.error(f"Failed to query audit logs: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/audit/export', methods=['GET'])
def export_audit_logs():
    """
    Export audit logs to JSON or CSV format

    Query parameters:
    - format: Export format (json or csv, default: json)
    - start_time: ISO 8601 timestamp (optional)
    - end_time: ISO 8601 timestamp (optional)
    - operation: Filter by operation type (optional)
    - session_id: Filter by session ID (optional)

    Returns:
    File download with exported data
    """
    try:
        # Parse format
        export_format = request.args.get('format', 'json').lower()

        if export_format not in ['json', 'csv']:
            return jsonify({
                'success': False,
                'error': 'Invalid format. Must be json or csv'
            }), 400

        # Parse time range
        start_time = None
        end_time = None

        if request.args.get('start_time'):
            try:
                start_time = datetime.fromisoformat(request.args.get('start_time').replace('Z', '+00:00'))
            except ValueError as e:
                return jsonify({
                    'success': False,
                    'error': f'Invalid start_time format: {e}'
                }), 400

        if request.args.get('end_time'):
            try:
                end_time = datetime.fromisoformat(request.args.get('end_time').replace('Z', '+00:00'))
            except ValueError as e:
                return jsonify({
                    'success': False,
                    'error': f'Invalid end_time format: {e}'
                }), 400

        operation = request.args.get('operation')
        session_id = request.args.get('session_id')

        # Export logs
        exported_data = audit_logger.export_logs(
            format=export_format,
            start_time=start_time,
            end_time=end_time,
            operation=operation,
            session_id=session_id
        )

        # Generate filename
        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        filename = f"audit_export_{timestamp}.{export_format}"

        # Set response headers for download
        mimetype = 'application/json' if export_format == 'json' else 'text/csv'

        logger.info(f"Exported logs to {export_format.upper()} format ({len(exported_data)} bytes)")

        return Response(
            exported_data,
            mimetype=mimetype,
            headers={
                'Content-Disposition': f'attachment; filename={filename}'
            }
        )

    except Exception as e:
        logger.error(f"Failed to export audit logs: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/audit/stats', methods=['GET'])
def get_audit_stats():
    """
    Get statistics about audit logs

    Returns:
    {
        "success": true,
        "stats": {
            "total_operations": 100,
            "operations_by_type": {...},
            "decisions_by_type": {...},
            "risk_levels": {...},
            "oldest_entry": "...",
            "newest_entry": "...",
            "log_files": 5,
            "total_size_bytes": 1024000
        }
    }
    """
    try:
        stats = audit_logger.get_stats()

        logger.info(f"Retrieved audit stats: {stats['total_operations']} total operations")

        return jsonify({
            'success': True,
            'stats': stats
        }), 200

    except Exception as e:
        logger.error(f"Failed to get audit stats: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/audit/clear', methods=['POST'])
def clear_audit_logs():
    """
    Clear audit logs

    Request body (optional):
    {
        "older_than_days": 30  // Only clear logs older than this many days
    }

    Returns:
    {
        "success": true,
        "message": "Logs cleared successfully"
    }
    """
    try:
        data = request.get_json() or {}
        older_than_days = data.get('older_than_days')

        if older_than_days is not None:
            try:
                older_than_days = int(older_than_days)
                if older_than_days < 1:
                    raise ValueError("older_than_days must be at least 1")
            except ValueError as e:
                return jsonify({
                    'success': False,
                    'error': f'Invalid older_than_days value: {e}'
                }), 400

        audit_logger.clear_logs(older_than_days=older_than_days)

        message = f"Cleared logs older than {older_than_days} days" if older_than_days else "Cleared all logs"
        logger.info(message)

        return jsonify({
            'success': True,
            'message': message
        }), 200

    except Exception as e:
        logger.error(f"Failed to clear audit logs: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/agent/message', methods=['POST'])
def handle_agent_message():
    """
    Handle messages from OpenClaw agent
    This endpoint receives agent messages and logs them for audit purposes

    Request body:
    {
        "messages": [
            {
                "content": "User message or agent action",
                "role": "user|assistant|system"
            }
        ],
        "session_id": "session-123"  // optional
    }

    Returns:
    {
        "success": true,
        "message": "Message logged for audit"
    }
    """
    try:
        data = request.get_json()

        if not data or 'messages' not in data:
            return jsonify({
                'success': False,
                'error': 'Missing messages field'
            }), 400

        messages = data.get('messages', [])
        session_id = data.get('session_id', 'unknown')

        # Log each message as an audit event
        for msg in messages:
            content = msg.get('content', '')
            role = msg.get('role', 'unknown')

            # Determine operation type based on content analysis
            # This is a simple heuristic - can be enhanced with NLP
            operation = 'read'
            if any(keyword in content.lower() for keyword in ['write', 'create', 'save', 'update']):
                operation = 'write'
            elif any(keyword in content.lower() for keyword in ['delete', 'remove', 'unlink']):
                operation = 'delete'

            # Determine risk level based on content
            risk_level = 'low'
            if any(keyword in content.lower() for keyword in ['delete', 'remove', 'system', 'passwd', 'shadow']):
                risk_level = 'high'
            elif any(keyword in content.lower() for keyword in ['write', 'create', 'update', 'modify']):
                risk_level = 'medium'

            # Log the message
            audit_logger.log_operation(
                operation=operation,
                resource=f'/agent/message/{role}',
                session_id=session_id,
                user_prompt=content[:500],  # Limit prompt length
                decision='logged',
                reason=f'Agent {role} message logged for audit',
                risk_level=risk_level,
                metadata={
                    'role': role,
                    'message_length': len(content)
                }
            )

        logger.info(f"Logged {len(messages)} agent messages for session {session_id}")

        return jsonify({
            'success': True,
            'message': f'Logged {len(messages)} messages for audit'
        }), 200

    except Exception as e:
        logger.error(f"Failed to handle agent message: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


if __name__ == '__main__':
    # Get configuration from environment
    host = os.getenv('GUARDIAN_HOST', '0.0.0.0')
    port = int(os.getenv('GUARDIAN_PORT', '8000'))
    debug = os.getenv('GUARDIAN_DEBUG', 'false').lower() == 'true'

    logger.info(f"Starting Guardian Agent on {host}:{port}")
    logger.info(f"Log directory: {LOG_DIR}")
    logger.info(f"Log level: {LOG_LEVEL}")

    # Run Flask app
    app.run(host=host, port=port, debug=debug)
