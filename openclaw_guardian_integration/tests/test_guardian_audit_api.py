#!/usr/bin/env python3
"""
Integration tests for Guardian Agent API
"""
import os
import sys
import json
import tempfile
import shutil
from datetime import datetime, timedelta
from pathlib import Path
import unittest

# Add guardian_agent to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'guardian_agent'))

# Import after path is set
from app import app, audit_logger


class TestGuardianAgentAPI(unittest.TestCase):
    """Test cases for Guardian Agent Flask API"""

    def setUp(self):
        """Set up test fixtures"""
        # Configure test client
        app.config['TESTING'] = True
        self.client = app.test_client()

        # Create temporary directory for test logs
        self.test_log_dir = tempfile.mkdtemp()

        # Update audit logger to use test directory
        audit_logger.log_dir = Path(self.test_log_dir)
        audit_logger.current_log_file = audit_logger.log_dir / "audit.log"
        audit_logger.log_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        """Clean up test fixtures"""
        # Remove temporary directory
        if os.path.exists(self.test_log_dir):
            shutil.rmtree(self.test_log_dir)

    def test_health_check(self):
        """Test health check endpoint"""
        response = self.client.get('/health')

        self.assertEqual(response.status_code, 200)
        data = json.loads(response.data)
        self.assertEqual(data['status'], 'healthy')
        self.assertEqual(data['service'], 'guardian-agent')
        self.assertIn('timestamp', data)
        self.assertTrue(data['audit_enabled'])

    def test_log_audit_success(self):
        """Test successful audit log creation"""
        audit_data = {
            'operation': 'read',
            'resource': '/test/file.txt',
            'session_id': 'test-session-123',
            'user_prompt': 'Read the test file',
            'decision': 'allowed',
            'reason': 'File access permitted',
            'risk_level': 'low'
        }

        response = self.client.post('/audit',
                                    data=json.dumps(audit_data),
                                    content_type='application/json')

        self.assertEqual(response.status_code, 201)
        data = json.loads(response.data)
        self.assertTrue(data['success'])
        self.assertIn('log_entry', data)
        self.assertEqual(data['log_entry']['operation'], 'read')

    def test_log_audit_with_metadata(self):
        """Test audit log with metadata"""
        audit_data = {
            'operation': 'write',
            'resource': '/test/file.txt',
            'session_id': 'test-session-456',
            'user_prompt': 'Write to test file',
            'decision': 'denied',
            'reason': 'Write access denied',
            'risk_level': 'high',
            'metadata': {
                'user_id': 'user-123',
                'ip_address': '192.168.1.1'
            }
        }

        response = self.client.post('/audit',
                                    data=json.dumps(audit_data),
                                    content_type='application/json')

        self.assertEqual(response.status_code, 201)
        data = json.loads(response.data)
        self.assertTrue(data['success'])
        self.assertEqual(data['log_entry']['metadata']['user_id'], 'user-123')

    def test_log_audit_missing_fields(self):
        """Test audit log with missing required fields"""
        audit_data = {
            'operation': 'read',
            'resource': '/test/file.txt'
            # Missing other required fields
        }

        response = self.client.post('/audit',
                                    data=json.dumps(audit_data),
                                    content_type='application/json')

        self.assertEqual(response.status_code, 400)
        data = json.loads(response.data)
        self.assertFalse(data['success'])
        self.assertIn('Missing required fields', data['error'])

    def test_log_audit_invalid_operation(self):
        """Test audit log with invalid operation type"""
        audit_data = {
            'operation': 'execute',  # Invalid operation
            'resource': '/test/file.txt',
            'session_id': 'test-session',
            'user_prompt': 'Execute file',
            'decision': 'allowed',
            'reason': 'Test',
            'risk_level': 'low'
        }

        response = self.client.post('/audit',
                                    data=json.dumps(audit_data),
                                    content_type='application/json')

        self.assertEqual(response.status_code, 400)
        data = json.loads(response.data)
        self.assertIn('Invalid operation', data['error'])

    def test_log_audit_invalid_decision(self):
        """Test audit log with invalid decision"""
        audit_data = {
            'operation': 'read',
            'resource': '/test/file.txt',
            'session_id': 'test-session',
            'user_prompt': 'Read file',
            'decision': 'maybe',  # Invalid decision
            'reason': 'Test',
            'risk_level': 'low'
        }

        response = self.client.post('/audit',
                                    data=json.dumps(audit_data),
                                    content_type='application/json')

        self.assertEqual(response.status_code, 400)
        data = json.loads(response.data)
        self.assertIn('Invalid decision', data['error'])

    def test_log_audit_invalid_risk_level(self):
        """Test audit log with invalid risk level"""
        audit_data = {
            'operation': 'read',
            'resource': '/test/file.txt',
            'session_id': 'test-session',
            'user_prompt': 'Read file',
            'decision': 'allowed',
            'reason': 'Test',
            'risk_level': 'extreme'  # Invalid risk level
        }

        response = self.client.post('/audit',
                                    data=json.dumps(audit_data),
                                    content_type='application/json')

        self.assertEqual(response.status_code, 400)
        data = json.loads(response.data)
        self.assertIn('Invalid risk level', data['error'])

    def test_query_logs_no_filters(self):
        """Test querying logs without filters"""
        # Add some test entries
        for i in range(5):
            self.client.post('/audit',
                           data=json.dumps({
                               'operation': 'read',
                               'resource': f'/test/file{i}.txt',
                               'session_id': f'session-{i}',
                               'user_prompt': f'Read file {i}',
                               'decision': 'allowed',
                               'reason': 'Test',
                               'risk_level': 'low'
                           }),
                           content_type='application/json')

        response = self.client.get('/audit/query?limit=100')

        self.assertEqual(response.status_code, 200)
        data = json.loads(response.data)
        self.assertTrue(data['success'])
        self.assertEqual(len(data['logs']), 5)
        self.assertEqual(data['total'], 5)

    def test_query_logs_with_filters(self):
        """Test querying logs with filters"""
        # Add entries with different types
        self.client.post('/audit',
                        data=json.dumps({
                            'operation': 'read',
                            'resource': '/test/file1.txt',
                            'session_id': 'session-1',
                            'user_prompt': 'Read file',
                            'decision': 'allowed',
                            'reason': 'Test',
                            'risk_level': 'low'
                        }),
                        content_type='application/json')

        self.client.post('/audit',
                        data=json.dumps({
                            'operation': 'write',
                            'resource': '/test/file2.txt',
                            'session_id': 'session-2',
                            'user_prompt': 'Write file',
                            'decision': 'denied',
                            'reason': 'Test',
                            'risk_level': 'high'
                        }),
                        content_type='application/json')

        # Query by operation
        response = self.client.get('/audit/query?operation=write')
        data = json.loads(response.data)
        self.assertEqual(len(data['logs']), 1)
        self.assertEqual(data['logs'][0]['operation'], 'write')

        # Query by risk level
        response = self.client.get('/audit/query?risk_level=high')
        data = json.loads(response.data)
        self.assertEqual(len(data['logs']), 1)
        self.assertEqual(data['logs'][0]['risk_level'], 'high')

        # Query by decision
        response = self.client.get('/audit/query?decision=denied')
        data = json.loads(response.data)
        self.assertEqual(len(data['logs']), 1)

    def test_query_logs_pagination(self):
        """Test log query pagination"""
        # Add 15 entries
        for i in range(15):
            self.client.post('/audit',
                           data=json.dumps({
                               'operation': 'read',
                               'resource': f'/test/file{i}.txt',
                               'session_id': f'session-{i}',
                               'user_prompt': f'Read file {i}',
                               'decision': 'allowed',
                               'reason': 'Test',
                               'risk_level': 'low'
                           }),
                           content_type='application/json')

        # Test first page
        response = self.client.get('/audit/query?limit=5&offset=0')
        data = json.loads(response.data)
        self.assertEqual(len(data['logs']), 5)
        self.assertEqual(data['offset'], 0)

        # Test second page
        response = self.client.get('/audit/query?limit=5&offset=5')
        data = json.loads(response.data)
        self.assertEqual(len(data['logs']), 5)
        self.assertEqual(data['offset'], 5)

    def test_query_logs_time_range(self):
        """Test querying logs with time range"""
        # Add entry
        self.client.post('/audit',
                        data=json.dumps({
                            'operation': 'read',
                            'resource': '/test/file.txt',
                            'session_id': 'session-1',
                            'user_prompt': 'Read file',
                            'decision': 'allowed',
                            'reason': 'Test',
                            'risk_level': 'low'
                        }),
                        content_type='application/json')

        now = datetime.utcnow()

        # Query with future start time (should return 0)
        future_time = (now + timedelta(hours=1)).isoformat()
        response = self.client.get(f'/audit/query?start_time={future_time}')
        data = json.loads(response.data)
        self.assertEqual(len(data['logs']), 0)

        # Query with past start time (should return results)
        past_time = (now - timedelta(hours=1)).isoformat()
        response = self.client.get(f'/audit/query?start_time={past_time}&limit=100')
        data = json.loads(response.data)
        self.assertGreaterEqual(len(data['logs']), 1)

    def test_export_json(self):
        """Test exporting logs to JSON"""
        # Add some entries
        for i in range(3):
            self.client.post('/audit',
                           data=json.dumps({
                               'operation': 'read',
                               'resource': f'/test/file{i}.txt',
                               'session_id': f'session-{i}',
                               'user_prompt': f'Read file {i}',
                               'decision': 'allowed',
                               'reason': 'Test',
                               'risk_level': 'low'
                           }),
                           content_type='application/json')

        response = self.client.get('/audit/export?format=json')

        self.assertEqual(response.status_code, 200)
        self.assertIn('application/json', response.content_type)

        # Verify content
        data = json.loads(response.data)
        self.assertEqual(len(data), 3)

    def test_export_csv(self):
        """Test exporting logs to CSV"""
        # Add some entries
        for i in range(3):
            self.client.post('/audit',
                           data=json.dumps({
                               'operation': 'read',
                               'resource': f'/test/file{i}.txt',
                               'session_id': f'session-{i}',
                               'user_prompt': f'Read file {i}',
                               'decision': 'allowed',
                               'reason': 'Test',
                               'risk_level': 'low'
                           }),
                           content_type='application/json')

        response = self.client.get('/audit/export?format=csv')

        self.assertEqual(response.status_code, 200)
        self.assertIn('text/csv', response.content_type)

        # Verify CSV structure
        lines = response.data.decode('utf-8').strip().split('\n')
        self.assertEqual(len(lines), 4)  # Header + 3 data rows

    def test_export_invalid_format(self):
        """Test exporting with invalid format"""
        response = self.client.get('/audit/export?format=xml')

        self.assertEqual(response.status_code, 400)
        data = json.loads(response.data)
        self.assertIn('Invalid format', data['error'])

    def test_get_stats(self):
        """Test getting audit statistics"""
        # Add diverse entries
        for i in range(5):
            self.client.post('/audit',
                           data=json.dumps({
                               'operation': 'read',
                               'resource': f'/test/file{i}.txt',
                               'session_id': f'session-{i}',
                               'user_prompt': f'Read file {i}',
                               'decision': 'allowed',
                               'reason': 'Test',
                               'risk_level': 'low'
                           }),
                           content_type='application/json')

        for i in range(3):
            self.client.post('/audit',
                           data=json.dumps({
                               'operation': 'write',
                               'resource': f'/test/file{i}.txt',
                               'session_id': f'session-{i}',
                               'user_prompt': f'Write file {i}',
                               'decision': 'denied',
                               'reason': 'Test',
                               'risk_level': 'high'
                           }),
                           content_type='application/json')

        response = self.client.get('/audit/stats')

        self.assertEqual(response.status_code, 200)
        data = json.loads(response.data)
        self.assertTrue(data['success'])
        stats = data['stats']

        self.assertEqual(stats['total_operations'], 8)
        self.assertEqual(stats['operations_by_type']['read'], 5)
        self.assertEqual(stats['operations_by_type']['write'], 3)

    def test_clear_logs(self):
        """Test clearing all logs"""
        # Add some entries
        for i in range(3):
            self.client.post('/audit',
                           data=json.dumps({
                               'operation': 'read',
                               'resource': f'/test/file{i}.txt',
                               'session_id': f'session-{i}',
                               'user_prompt': f'Read file {i}',
                               'decision': 'allowed',
                               'reason': 'Test',
                               'risk_level': 'low'
                           }),
                           content_type='application/json')

        # Clear logs
        response = self.client.post('/audit/clear',
                                   data=json.dumps({}),
                                   content_type='application/json')

        self.assertEqual(response.status_code, 200)
        data = json.loads(response.data)
        self.assertTrue(data['success'])

        # Verify logs are cleared
        response = self.client.get('/audit/query?limit=100')
        data = json.loads(response.data)
        self.assertEqual(len(data['logs']), 0)

    def test_clear_logs_older_than_days(self):
        """Test clearing logs older than specific days"""
        # Add some entries
        for i in range(3):
            self.client.post('/audit',
                           data=json.dumps({
                               'operation': 'read',
                               'resource': f'/test/file{i}.txt',
                               'session_id': f'session-{i}',
                               'user_prompt': f'Read file {i}',
                               'decision': 'allowed',
                               'reason': 'Test',
                               'risk_level': 'low'
                           }),
                           content_type='application/json')

        # Clear logs older than 1 day (should not clear recent logs)
        response = self.client.post('/audit/clear',
                                   data=json.dumps({'older_than_days': 1}),
                                   content_type='application/json')

        self.assertEqual(response.status_code, 200)

        # Verify logs are still there
        response = self.client.get('/audit/query?limit=100')
        data = json.loads(response.data)
        self.assertEqual(len(data['logs']), 3)

    def test_agent_message_endpoint(self):
        """Test agent message endpoint"""
        message_data = {
            'messages': [
                {'role': 'user', 'content': 'Read the file /test/file.txt'},
                {'role': 'assistant', 'content': 'File read successfully'}
            ],
            'session_id': 'test-session-789'
        }

        response = self.client.post('/agent/message',
                                   data=json.dumps(message_data),
                                   content_type='application/json')

        self.assertEqual(response.status_code, 200)
        data = json.loads(response.data)
        self.assertTrue(data['success'])
        self.assertIn('Logged 2 messages', data['message'])

        # Verify logs were created
        response = self.client.get('/audit/query?limit=100')
        data = json.loads(response.data)
        self.assertEqual(len(data['logs']), 2)

    def test_agent_message_missing_messages(self):
        """Test agent message endpoint with missing messages"""
        message_data = {
            'session_id': 'test-session'
            # Missing 'messages' field
        }

        response = self.client.post('/agent/message',
                                   data=json.dumps(message_data),
                                   content_type='application/json')

        self.assertEqual(response.status_code, 400)
        data = json.loads(response.data)
        self.assertIn('Missing messages field', data['error'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
