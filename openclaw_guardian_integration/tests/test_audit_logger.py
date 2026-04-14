#!/usr/bin/env python3
"""
Unit tests for Guardian Audit Logger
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

from audit_logger import AuditLogger


class TestAuditLogger(unittest.TestCase):
    """Test cases for AuditLogger class"""

    def setUp(self):
        """Set up test fixtures"""
        # Create temporary directory for test logs
        self.test_log_dir = tempfile.mkdtemp()
        self.logger = AuditLogger(
            log_dir=self.test_log_dir,
            max_size_mb=0,  # Small size for testing rotation
            max_files=5
        )

    def test_log_rotation(self):
        """Test log file rotation"""
        # Write enough entries to trigger rotation (larger entries to reach size limit)
        for i in range(100):
            # Create a large entry to fill up space quickly
            large_prompt = "x" * 1000  # Large string to consume space
            self.logger.log_operation(
                operation='read',
                resource=f'/test/file{i}.txt',
                session_id='test-session',
                user_prompt=large_prompt,
                decision='allowed',
                reason='Test',
                risk_level='low'
            )

    def tearDown(self):
        """Clean up test fixtures"""
        # Remove temporary directory
        if os.path.exists(self.test_log_dir):
            shutil.rmtree(self.test_log_dir)

    def test_log_operation_basic(self):
        """Test basic log operation"""
        entry = self.logger.log_operation(
            operation='read',
            resource='/test/file.txt',
            session_id='test-session-123',
            user_prompt='Read the test file',
            decision='allowed',
            reason='File access permitted',
            risk_level='low'
        )

        # Verify entry structure
        self.assertIn('timestamp', entry)
        self.assertEqual(entry['operation'], 'read')
        self.assertEqual(entry['resource'], '/test/file.txt')
        self.assertEqual(entry['session_id'], 'test-session-123')
        self.assertEqual(entry['user_prompt'], 'Read the test file')
        self.assertEqual(entry['decision'], 'allowed')
        self.assertEqual(entry['reason'], 'File access permitted')
        self.assertEqual(entry['risk_level'], 'low')

        # Verify file was created
        log_file = Path(self.test_log_dir) / 'audit.log'
        self.assertTrue(log_file.exists())

        # Verify content
        with open(log_file, 'r') as f:
            lines = f.readlines()
            self.assertEqual(len(lines), 1)
            stored_entry = json.loads(lines[0])
            self.assertEqual(stored_entry['operation'], 'read')

    def test_log_operation_with_metadata(self):
        """Test log operation with metadata"""
        metadata = {
            'user_id': 'user-123',
            'ip_address': '192.168.1.1',
            'additional_info': 'Some extra data'
        }

        entry = self.logger.log_operation(
            operation='write',
            resource='/test/file.txt',
            session_id='test-session-456',
            user_prompt='Write to test file',
            decision='denied',
            reason='Write access denied',
            risk_level='high',
            metadata=metadata
        )

        # Verify metadata was stored
        self.assertEqual(entry['metadata']['user_id'], 'user-123')
        self.assertEqual(entry['metadata']['ip_address'], '192.168.1.1')

    def test_log_rotation(self):
        """Test log file rotation"""
        # Write enough entries to trigger rotation
        for i in range(100):
            self.logger.log_operation(
                operation='read',
                resource=f'/test/file{i}.txt',
                session_id='test-session',
                user_prompt=f'Read file {i}',
                decision='allowed',
                reason='Test',
                risk_level='low'
            )

        # Check if rotation occurred
        log_files = list(Path(self.test_log_dir).glob('audit*.log*'))
        # Should have current log + at least one rotated log
        self.assertGreater(len(log_files), 1)

    def test_query_logs_no_filter(self):
        """Test querying logs without filters"""
        # Add some test entries
        for i in range(10):
            self.logger.log_operation(
                operation='read',
                resource=f'/test/file{i}.txt',
                session_id=f'session-{i}',
                user_prompt=f'Read file {i}',
                decision='allowed',
                reason='Test',
                risk_level='low'
            )

        # Query all logs
        logs = self.logger.query_logs(limit=100)

        self.assertEqual(len(logs), 10)

    def test_query_logs_with_filters(self):
        """Test querying logs with filters"""
        # Add entries with different operations and risk levels
        self.logger.log_operation(
            operation='read',
            resource='/test/file1.txt',
            session_id='session-1',
            user_prompt='Read file',
            decision='allowed',
            reason='Test',
            risk_level='low'
        )

        self.logger.log_operation(
            operation='write',
            resource='/test/file2.txt',
            session_id='session-2',
            user_prompt='Write file',
            decision='denied',
            reason='Test',
            risk_level='high'
        )

        self.logger.log_operation(
            operation='delete',
            resource='/test/file3.txt',
            session_id='session-3',
            user_prompt='Delete file',
            decision='denied',
            reason='Test',
            risk_level='critical'
        )

        # Query by operation
        logs = self.logger.query_logs(operation='write')
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]['operation'], 'write')

        # Query by risk level
        logs = self.logger.query_logs(risk_level='high')
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]['risk_level'], 'high')

        # Query by decision
        logs = self.logger.query_logs(decision='denied')
        self.assertEqual(len(logs), 2)

        # Query by session ID
        logs = self.logger.query_logs(session_id='session-1')
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]['session_id'], 'session-1')

    def test_query_logs_with_time_range(self):
        """Test querying logs with time range filter"""
        now = datetime.utcnow()

        # Add some entries
        self.logger.log_operation(
            operation='read',
            resource='/test/file1.txt',
            session_id='session-1',
            user_prompt='Read file',
            decision='allowed',
            reason='Test',
            risk_level='low'
        )

        # Query with future start time (should return 0)
        future_time = now + timedelta(hours=1)
        logs = self.logger.query_logs(start_time=future_time)
        self.assertEqual(len(logs), 0)

        # Query with past start time (should return all)
        past_time = now - timedelta(hours=1)
        logs = self.logger.query_logs(start_time=past_time, limit=100)
        self.assertGreaterEqual(len(logs), 1)

    def test_query_logs_pagination(self):
        """Test log query pagination"""
        # Add 25 entries
        for i in range(25):
            self.logger.log_operation(
                operation='read',
                resource=f'/test/file{i}.txt',
                session_id=f'session-{i}',
                user_prompt=f'Read file {i}',
                decision='allowed',
                reason='Test',
                risk_level='low'
            )

        # Test pagination
        page1 = self.logger.query_logs(limit=10, offset=0)
        self.assertEqual(len(page1), 10)

        page2 = self.logger.query_logs(limit=10, offset=10)
        self.assertEqual(len(page2), 10)

        page3 = self.logger.query_logs(limit=10, offset=20)
        self.assertEqual(len(page3), 5)

    def test_get_stats(self):
        """Test getting audit statistics"""
        # Add diverse entries
        for i in range(5):
            self.logger.log_operation(
                operation='read',
                resource=f'/test/file{i}.txt',
                session_id=f'session-{i}',
                user_prompt=f'Read file {i}',
                decision='allowed',
                reason='Test',
                risk_level='low'
            )

        for i in range(3):
            self.logger.log_operation(
                operation='write',
                resource=f'/test/file{i}.txt',
                session_id=f'session-{i}',
                user_prompt=f'Write file {i}',
                decision='denied',
                reason='Test',
                risk_level='high'
            )

        stats = self.logger.get_stats()

        # Verify stats
        self.assertEqual(stats['total_operations'], 8)
        self.assertEqual(stats['operations_by_type']['read'], 5)
        self.assertEqual(stats['operations_by_type']['write'], 3)
        self.assertEqual(stats['decisions_by_type']['allowed'], 5)
        self.assertEqual(stats['decisions_by_type']['denied'], 3)
        self.assertEqual(stats['risk_levels']['low'], 5)
        self.assertEqual(stats['risk_levels']['high'], 3)
        self.assertIsNotNone(stats['newest_entry'])
        self.assertIsNotNone(stats['oldest_entry'])

    def test_export_json(self):
        """Test exporting logs to JSON format"""
        # Add some entries
        for i in range(3):
            self.logger.log_operation(
                operation='read',
                resource=f'/test/file{i}.txt',
                session_id=f'session-{i}',
                user_prompt=f'Read file {i}',
                decision='allowed',
                reason='Test',
                risk_level='low'
            )

        # Export to JSON
        exported = self.logger.export_logs(format='json')

        # Verify export
        self.assertIsInstance(exported, str)
        data = json.loads(exported)
        self.assertEqual(len(data), 3)

    def test_export_csv(self):
        """Test exporting logs to CSV format"""
        # Add some entries
        for i in range(3):
            self.logger.log_operation(
                operation='read',
                resource=f'/test/file{i}.txt',
                session_id=f'session-{i}',
                user_prompt=f'Read file {i}',
                decision='allowed',
                reason='Test',
                risk_level='low'
            )

        # Export to CSV
        exported = self.logger.export_logs(format='csv')

        # Verify export
        self.assertIsInstance(exported, str)
        lines = exported.strip().split('\n')
        self.assertEqual(len(lines), 4)  # Header + 3 data rows
        self.assertIn('timestamp,operation,resource', lines[0])

    def test_clear_all_logs(self):
        """Test clearing all logs"""
        # Add some entries
        for i in range(5):
            self.logger.log_operation(
                operation='read',
                resource=f'/test/file{i}.txt',
                session_id=f'session-{i}',
                user_prompt=f'Read file {i}',
                decision='allowed',
                reason='Test',
                risk_level='low'
            )

        # Clear logs
        self.logger.clear_logs()

        # Verify logs are cleared
        log_file = Path(self.test_log_dir) / 'audit.log'
        self.assertFalse(log_file.exists())

        logs = self.logger.query_logs(limit=100)
        self.assertEqual(len(logs), 0)

    def test_timestamp_format(self):
        """Test that timestamps are in ISO 8601 format"""
        entry = self.logger.log_operation(
            operation='read',
            resource='/test/file.txt',
            session_id='test-session',
            user_prompt='Read file',
            decision='allowed',
            reason='Test',
            risk_level='low'
        )

        # Verify timestamp format
        timestamp = entry['timestamp']
        self.assertTrue(timestamp.endswith('Z'))

        # Should be parseable as ISO 8601
        parsed_time = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
        self.assertIsInstance(parsed_time, datetime)


class TestAuditLoggerThreadSafety(unittest.TestCase):
    """Test thread safety of AuditLogger"""

    def setUp(self):
        """Set up test fixtures"""
        self.test_log_dir = tempfile.mkdtemp()
        self.logger = AuditLogger(log_dir=self.test_log_dir, max_size_mb=10, max_files=5)

    def tearDown(self):
        """Clean up test fixtures"""
        if os.path.exists(self.test_log_dir):
            shutil.rmtree(self.test_log_dir)

    def test_concurrent_logging(self):
        """Test concurrent log operations"""
        import threading

        num_threads = 10
        entries_per_thread = 50
        threads = []

        def log_entries(thread_id):
            for i in range(entries_per_thread):
                self.logger.log_operation(
                    operation='read',
                    resource=f'/test/thread{thread_id}_file{i}.txt',
                    session_id=f'session-{thread_id}',
                    user_prompt=f'Read file {i}',
                    decision='allowed',
                    reason='Concurrent test',
                    risk_level='low'
                )

        # Create and start threads
        for i in range(num_threads):
            t = threading.Thread(target=log_entries, args=(i,))
            threads.append(t)
            t.start()

        # Wait for all threads to complete
        for t in threads:
            t.join()

        # Verify all entries were logged
        logs = self.logger.query_logs(limit=1000)
        expected_total = num_threads * entries_per_thread
        self.assertEqual(len(logs), expected_total)


if __name__ == '__main__':
    unittest.main(verbosity=2)
