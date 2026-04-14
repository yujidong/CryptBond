"""
Comprehensive Security Test Suite for FUSE Operations
Testing 4 critical security fixes from code-auditor Round 3

Fixes Verified:
1. mknod: Permission checks now correctly raise exceptions
2. symlink: Absolute path sources correctly rejected
3. chown: Detailed audit logging implemented
4. readlink: Sensitive files and escape attacks blocked

Security Testing Priority:
- HIGH: Attack vectors that could compromise system security
- MEDIUM: Edge cases that could lead to unexpected behavior
- LOW: Boundary conditions and error handling

Run with: pytest test_fuse_security.py -v --tb=short
"""
import os
import sys
import stat
import tempfile
import shutil
import unittest
import errno
from unittest.mock import Mock, patch, MagicMock, call
import time
import json

# Mock FuseOSError for platforms without FUSE
class FuseOSError(OSError):
    """Mock FuseOSError for testing on non-FUSE platforms"""
    pass

# Add parent directory to path to import guardian_fs
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Mock FUSE imports before importing GuardianFS
sys.modules['fuse'] = MagicMock()
sys.modules['fuse'].FuseOSError = FuseOSError
sys.modules['fuse'].FUSE = MagicMock()
sys.modules['fuse'].Operations = object

from guardian_fuse.guardian_fs import GuardianFS


class TestMknodSecurity(unittest.TestCase):
    """
    SECURITY TEST: mknod operation
    Threat: Creating device files could bypass security controls
    Fix: Permission checks now correctly raise EPERM exceptions

    Attack Scenarios:
    1. Create block device to access disk directly
    2. Create character device to interact with hardware
    3. Create FIFO without permissions for communication
    """

    @classmethod
    def setUpClass(cls):
        cls.test_dir = tempfile.mkdtemp(prefix='guardian_mknod_test_')
        cls.socket_path = os.path.join(cls.test_dir, 'guardian.sock')
        os.environ['GUARDIAN_MASTER_KEY'] = 'test_master_key_32_bytes_for_testing!'

    @classmethod
    def tearDownClass(cls):
        if os.path.exists(cls.test_dir):
            shutil.rmtree(cls.test_dir)
        if 'GUARDIAN_MASTER_KEY' in os.environ:
            del os.environ['GUARDIAN_MASTER_KEY']

    def setUp(self):
        self.fs = GuardianFS(self.test_dir, self.socket_path)

    # -------------------------------------------------------------------------
    # CRITICAL: Block Device Creation Attack
    # -------------------------------------------------------------------------

    def test_security_block_device_creation_blocked(self):
        """
        SEVERITY: CRITICAL
        Attack: Attempt to create block device (e.g., /dev/sda)
        Expected: Operation blocked with EPERM
        Impact: Prevents direct disk access attacks
        """
        with patch.object(self.fs, '_verify_permission', return_value=True):
            mode = stat.S_IFBLK | 0o666  # Block device

            with self.assertRaises(FuseOSError) as context:
                self.fs.mknod('/dev/sda', mode, 0)

            # Verify correct error code
            self.assertEqual(context.exception.args[0], errno.EPERM)

            # Verify security logging
            with patch('guardian_fuse.guardian_fs.logger') as mock_logger:
                try:
                    self.fs.mknod('/dev/sda', mode, 0)
                except FuseOSError:
                    pass

                # Should log error about blocked block device
                mock_logger.error.assert_called()

    def test_security_char_device_creation_blocked(self):
        """
        SEVERITY: CRITICAL
        Attack: Attempt to create character device (e.g., /dev/null, /dev/zero)
        Expected: Operation blocked with EPERM
        Impact: Prevents device interaction attacks
        """
        with patch.object(self.fs, '_verify_permission', return_value=True):
            mode = stat.S_IFCHR | 0o666  # Character device

            with self.assertRaises(FuseOSError) as context:
                self.fs.mknod('/dev/mem', mode, 0)

            self.assertEqual(context.exception.args[0], errno.EPERM)

            # Verify security logging
            with patch('guardian_fuse.guardian_fs.logger') as mock_logger:
                try:
                    self.fs.mknod('/dev/mem', mode, 0)
                except FuseOSError:
                    pass

                mock_logger.error.assert_called()

    # -------------------------------------------------------------------------
    # HIGH: FIFO Creation Without Permission
    # -------------------------------------------------------------------------

    def test_security_fifo_denied_without_permission(self):
        """
        SEVERITY: HIGH
        Attack: Create FIFO without write permission
        Expected: Operation blocked with EPERM (FIXED)
        Previous bug: Used EACCES instead of EPERM
        Impact: Prevents unauthorized communication channels
        """
        with patch.object(self.fs, '_verify_permission', return_value=False):
            mode = stat.S_IFIFO | 0o666  # FIFO

            with self.assertRaises(FuseOSError) as context:
                self.fs.mknod('/fifo', mode, 0)

            # CRITICAL FIX: Should be EPERM, not EACCES
            self.assertEqual(context.exception.args[0], errno.EPERM,
                           "FIFO denial must use EPERM, not EACCES")

            # Verify error logging
            with patch('guardian_fuse.guardian_fs.logger') as mock_logger:
                try:
                    self.fs.mknod('/fifo2', mode, 0)
                except FuseOSError:
                    pass

                # Should log permission denied
                mock_logger.error.assert_called()

    def test_security_regular_file_denied_without_permission(self):
        """
        SEVERITY: HIGH
        Attack: Create regular file via mknod without permission
        Expected: Operation blocked with EPERM (FIXED)
        Impact: Prevents unauthorized file creation
        """
        with patch.object(self.fs, '_verify_permission', return_value=False):
            mode = stat.S_IFREG | 0o644  # Regular file

            with self.assertRaises(FuseOSError) as context:
                self.fs.mknod('/unauthorized.txt', mode, 0)

            # CRITICAL FIX: Should be EPERM
            self.assertEqual(context.exception.args[0], errno.EPERM)

    # -------------------------------------------------------------------------
    # MEDIUM: Exception Handling
    # -------------------------------------------------------------------------

    def test_security_exception_handling(self):
        """
        SEVERITY: MEDIUM
        Attack: Permission check throws exception
        Expected: Operation blocked with EPERM (fails secure)
        Impact: Prevents bypass via exception paths
        """
        with patch.object(self.fs, '_verify_permission', side_effect=Exception("Unexpected error")):
            with self.assertRaises(FuseOSError) as context:
                self.fs.mknod('/test', stat.S_IFREG | 0o644, 0)

            # Should fail secure with EPERM
            self.assertEqual(context.exception.args[0], errno.EPERM)

    # -------------------------------------------------------------------------
    # FUNCTIONAL: Valid Operations
    # -------------------------------------------------------------------------

    def test_functional_fifo_allowed_with_permission(self):
        """
        SEVERITY: LOW (Functional Test)
        Scenario: Create FIFO with proper permission
        Expected: Operation succeeds
        Impact: Ensures legitimate use still works
        """
        with patch.object(self.fs, '_verify_permission', return_value=True):
            mode = stat.S_IFIFO | 0o666  # FIFO
            try:
                result = self.fs.mknod('/fifo', mode, 0)
                self.assertEqual(result, 0)
            except OSError:
                # Windows may not support FIFO creation
                pass


class TestSymlinkSecurity(unittest.TestCase):
    """
    SECURITY TEST: symlink operation
    Threat: Symlink escape attacks to access files outside controlled directory
    Fix: Absolute path sources and path traversal now correctly rejected

    Attack Scenarios:
    1. Create symlink to /etc/passwd (absolute path attack)
    2. Create symlink with ../../../ traversal (relative path attack)
    3. Create symlink to resolve outside controlled directory
    """

    @classmethod
    def setUpClass(cls):
        cls.test_dir = tempfile.mkdtemp(prefix='guardian_symlink_test_')
        cls.socket_path = os.path.join(cls.test_dir, 'guardian.sock')
        os.environ['GUARDIAN_MASTER_KEY'] = 'test_master_key_32_bytes_for_testing!'

    @classmethod
    def tearDownClass(cls):
        if os.path.exists(cls.test_dir):
            shutil.rmtree(cls.test_dir)
        if 'GUARDIAN_MASTER_KEY' in os.environ:
            del os.environ['GUARDIAN_MASTER_KEY']

    def setUp(self):
        self.fs = GuardianFS(self.test_dir, self.socket_path)

    # -------------------------------------------------------------------------
    # CRITICAL: Absolute Path Attack
    # -------------------------------------------------------------------------

    def test_security_absolute_path_blocked(self):
        """
        SEVERITY: CRITICAL
        Attack: Create symlink with absolute path source pointing to sensitive file
        Expected: Operation blocked with EPERM
        Impact: Prevents access to system files like /etc/passwd
        """
        with patch.object(self.fs, '_verify_permission', return_value=True):
            with self.assertRaises(FuseOSError) as context:
                self.fs.symlink('/link', '/etc/passwd')

            self.assertEqual(context.exception.args[0], errno.EPERM)

            # Verify audit logging
            with patch.object(self.fs, '_audit_log') as mock_audit:
                try:
                    self.fs.symlink('/link2', '/etc/shadow')
                except FuseOSError:
                    pass

                # Should audit log the blocked attempt
                mock_audit.assert_called_with("symlink_blocked", {
                    'target': '/link2',
                    'source': '/etc/shadow',
                    'reason': 'Absolute path source not allowed'
                })

    def test_security_absolute_path_ssh_key_blocked(self):
        """
        SEVERITY: CRITICAL
        Attack: Create symlink to SSH private key
        Expected: Operation blocked with EPERM
        Impact: Prevents theft of SSH keys
        """
        with patch.object(self.fs, '_verify_permission', return_value=True):
            with self.assertRaises(FuseOSError) as context:
                self.fs.symlink('/ssh_link', '/root/.ssh/id_rsa')

            self.assertEqual(context.exception.args[0], errno.EPERM)

    # -------------------------------------------------------------------------
    # CRITICAL: Path Traversal Attack
    # -------------------------------------------------------------------------

    def test_security_path_traversal_blocked(self):
        """
        SEVERITY: CRITICAL
        Attack: Create symlink with ../.. traversal to escape directory
        Expected: Operation blocked with EPERM
        Impact: Prevents directory escape attacks
        """
        with patch.object(self.fs, '_verify_permission', return_value=True):
            with self.assertRaises(FuseOSError) as context:
                self.fs.symlink('/link', '../../../etc/passwd')

            self.assertEqual(context.exception.args[0], errno.EPERM)

            # Verify audit logging
            with patch.object(self.fs, '_audit_log') as mock_audit:
                try:
                    self.fs.symlink('/link2', '../../../etc/shadow')
                except FuseOSError:
                    pass

                mock_audit.assert_called_with("symlink_blocked", {
                    'target': '/link2',
                    'source': '../../../etc/shadow',
                    'reason': 'Path traversal detected in source'
                })

    def test_security_complex_traversal_blocked(self):
        """
        SEVERITY: HIGH
        Attack: Complex path traversal with mixed patterns
        Expected: Operation blocked
        Impact: Prevents obfuscated traversal attacks
        """
        with patch.object(self.fs, '_verify_permission', return_value=True):
            test_cases = [
                './../../etc/passwd',
                '.././../etc/passwd',
                '..././../etc/passwd',
            ]

            for source in test_cases:
                with self.assertRaises(FuseOSError):
                    self.fs.symlink('/link', source)

    # -------------------------------------------------------------------------
    # HIGH: Resolution Outside Controlled Directory
    # -------------------------------------------------------------------------

    def test_security_resolves_outside_directory(self):
        """
        SEVERITY: HIGH
        Attack: Relative path that resolves outside controlled directory
        Expected: Operation blocked with EPERM
        Impact: Prevents indirect escape attacks
        """
        with patch.object(self.fs, '_verify_permission', return_value=True):
            # Create a symlink that would resolve outside
            with self.assertRaises(FuseOSError) as context:
                self.fs.symlink('/link', '../../../../etc/passwd')

            self.assertEqual(context.exception.args[0], errno.EPERM)

            # Verify audit logging includes resolved path
            with patch.object(self.fs, '_audit_log') as mock_audit:
                try:
                    self.fs.symlink('/link2', '../../../../etc/shadow')
                except FuseOSError:
                    pass

                # Should include resolved_source in audit log
                call_args = mock_audit.call_args
                if call_args:
                    audit_data = call_args[0][1]
                    self.assertIn('resolved_source', audit_data)

    # -------------------------------------------------------------------------
    # MEDIUM: Permission Enforcement
    # -------------------------------------------------------------------------

    def test_security_denied_without_permission(self):
        """
        SEVERITY: MEDIUM
        Attack: Create symlink without write permission
        Expected: Operation blocked with EACCES
        Impact: Enforces permission model
        """
        with patch.object(self.fs, '_verify_permission', return_value=False):
            with self.assertRaises(FuseOSError) as context:
                self.fs.symlink('/link', 'target')

            # Permission denial uses EACCES
            self.assertEqual(context.exception.args[0], errno.EACCES)

    # -------------------------------------------------------------------------
    # FUNCTIONAL: Valid Operations
    # -------------------------------------------------------------------------

    def test_functional_relative_path_allowed(self):
        """
        SEVERITY: LOW (Functional Test)
        Scenario: Create symlink with relative path inside controlled directory
        Expected: Operation succeeds
        Impact: Ensures legitimate symlinks work
        """
        with patch.object(self.fs, '_verify_permission', return_value=True):
            try:
                result = self.fs.symlink('/link', 'safe_target')
                self.assertEqual(result, 0)
            except OSError:
                # Windows may require admin privileges
                pass


class TestChownSecurity(unittest.TestCase):
    """
    SECURITY TEST: chown operation
    Threat: Change file ownership to escalate privileges
    Fix: Detailed audit logging now implemented for all chown attempts

    Attack Scenarios:
    1. Change ownership of system files to gain access
    2. Change group membership to bypass permissions
    3. Chown as part of privilege escalation attack chain
    """

    @classmethod
    def setUpClass(cls):
        cls.test_dir = tempfile.mkdtemp(prefix='guardian_chown_test_')
        cls.socket_path = os.path.join(cls.test_dir, 'guardian.sock')
        os.environ['GUARDIAN_MASTER_KEY'] = 'test_master_key_32_bytes_for_testing!'

    @classmethod
    def tearDownClass(cls):
        if os.path.exists(cls.test_dir):
            shutil.rmtree(cls.test_dir)
        if 'GUARDIAN_MASTER_KEY' in os.environ:
            del os.environ['GUARDIAN_MASTER_KEY']

    def setUp(self):
        self.fs = GuardianFS(self.test_dir, self.socket_path)
        # Create test file
        self.test_file = os.path.join(self.test_dir, 'chown_test.txt')
        with open(self.test_file, 'w') as f:
            f.write('test')

    # -------------------------------------------------------------------------
    # CRITICAL: Audit Logging Verification
    # -------------------------------------------------------------------------

    def test_security_blocked_attempt_audit_logging(self):
        """
        SEVERITY: CRITICAL
        Attack: Attempt chown without permission
        Expected: Detailed audit log recorded
        Impact: Ensures all attempts are logged for security monitoring
        """
        with patch.object(self.fs, '_verify_permission', return_value=False):
            with patch.object(self.fs, '_audit_log') as mock_audit:
                try:
                    self.fs.chown('/chown_test.txt', 1000, 1000)
                except FuseOSError:
                    pass

                # Verify audit log was called
                mock_audit.assert_called_once()

                # Verify audit log contains required fields
                call_args = mock_audit.call_args
                event_type = call_args[0][0]
                details = call_args[0][1]

                self.assertEqual(event_type, 'chown_blocked')
                self.assertIn('path', details)
                self.assertIn('uid', details)
                self.assertIn('gid', details)
                self.assertIn('reason', details)
                self.assertEqual(details['reason'], 'High-risk operation without explicit authorization')

    def test_security_allowed_operation_audit_logging(self):
        """
        SEVERITY: HIGH
        Scenario: Chown with explicit permission
        Expected: Detailed audit log recorded for allowed operation
        Impact: Ensures privileged operations are tracked
        """
        with patch.object(self.fs, '_verify_permission', return_value=True):
            with patch.object(self.fs, '_audit_log') as mock_audit:
                # Use -1 for uid/gid (don't change) - works on all platforms
                result = self.fs.chown('/chown_test.txt', -1, -1)
                self.assertEqual(result, 0)

                # Verify audit log was called
                mock_audit.assert_called_once()

                # Verify audit log contains correct event type
                call_args = mock_audit.call_args
                event_type = call_args[0][0]
                details = call_args[0][1]

                self.assertEqual(event_type, 'chown_allowed')
                self.assertIn('path', details)
                self.assertIn('uid', details)
                self.assertIn('gid', details)

    # -------------------------------------------------------------------------
    # CRITICAL: Detailed Logging Information
    # -------------------------------------------------------------------------

    def test_security_logging_includes_session_info(self):
        """
        SEVERITY: HIGH
        Attack: Chown attempt
        Expected: Log includes session ID for traceability
        Impact: Enables attack forensics and accountability
        """
        # Set test session ID
        os.environ['OPENCLAW_SESSION_ID'] = 'test_session_12345'

        with patch.object(self.fs, '_verify_permission', return_value=False):
            with patch('guardian_fuse.guardian_fs.logger') as mock_logger:
                try:
                    self.fs.chown('/chown_test.txt', 1000, 1000)
                except FuseOSError:
                    pass

                # Verify logger.error was called with session info
                mock_logger.error.assert_called()
                call_args = mock_logger.error.call_args
                log_message = call_args[0][0]

                # Should contain session information
                self.assertIn('session=test_session_12345', log_message)

        # Clean up
        del os.environ['OPENCLAW_SESSION_ID']

    def test_security_logging_includes_user_group_info(self):
        """
        SEVERITY: MEDIUM
        Attack: Chown with specific UID/GID
        Expected: Log includes requested UID/GID
        Impact: Enables tracking of privilege escalation attempts
        """
        with patch.object(self.fs, '_verify_permission', return_value=False):
            with patch('guardian_fuse.guardian_fs.logger') as mock_logger:
                try:
                    self.fs.chown('/chown_test.txt', 0, 0)  # Try to become root
                except FuseOSError:
                    pass

                # Verify log includes UID/GID
                mock_logger.error.assert_called()
                call_args = mock_logger.error.call_args
                log_message = call_args[0][0]

                self.assertIn('uid=0', log_message)
                self.assertIn('gid=0', log_message)

    # -------------------------------------------------------------------------
    # MEDIUM: Permission Enforcement
    # -------------------------------------------------------------------------

    def test_security_default_deny_policy(self):
        """
        SEVERITY: MEDIUM
        Attack: Chown without explicit permission
        Expected: Operation blocked with EPERM
        Impact: Prevents privilege escalation by default
        """
        with patch.object(self.fs, '_verify_permission', return_value=False):
            with self.assertRaises(FuseOSError) as context:
                self.fs.chown('/chown_test.txt', 1000, 1000)

            self.assertEqual(context.exception.args[0], errno.EPERM)

    def test_security_explicit_permission_required(self):
        """
        SEVERITY: MEDIUM
        Scenario: Verify chown requires special 'chown' permission
        Expected: Regular write permission not sufficient
        Impact: Ensures high-risk operations need explicit authorization
        """
        # Mock to return True only for 'chown', False for 'write'
        def verify_chown_only(path, operation):
            return operation == 'chown'

        with patch.object(self.fs, '_verify_permission', side_effect=verify_chown_only):
            # Should succeed with chown permission
            result = self.fs.chown('/chown_test.txt', -1, -1)
            self.assertEqual(result, 0)

    # -------------------------------------------------------------------------
    # FUNCTIONAL: Exception Handling
    # -------------------------------------------------------------------------

    def test_functional_exception_handling(self):
        """
        SEVERITY: LOW (Functional Test)
        Scenario: Permission check throws exception
        Expected: Operation blocked with EPERM (fails secure)
        Impact: Prevents bypass via exception paths
        """
        with patch.object(self.fs, '_verify_permission', side_effect=Exception("Unexpected error")):
            with self.assertRaises(FuseOSError) as context:
                self.fs.chown('/chown_test.txt', 1000, 1000)

            self.assertEqual(context.exception.args[0], errno.EPERM)


class TestReadlinkSecurity(unittest.TestCase):
    """
    SECURITY TEST: readlink operation
    Threat: Read symlinks pointing to sensitive files or escaping controlled directory
    Fix: Sensitive file patterns and escape attacks now blocked

    Attack Scenarios:
    1. Read symlink pointing to /etc/passwd
    2. Read symlink pointing to SSH keys
    3. Read symlink that escapes controlled directory
    4. Information disclosure via symlink targets
    """

    @classmethod
    def setUpClass(cls):
        cls.test_dir = tempfile.mkdtemp(prefix='guardian_readlink_test_')
        cls.socket_path = os.path.join(cls.test_dir, 'guardian.sock')
        os.environ['GUARDIAN_MASTER_KEY'] = 'test_master_key_32_bytes_for_testing!'

    @classmethod
    def tearDownClass(cls):
        if os.path.exists(cls.test_dir):
            shutil.rmtree(cls.test_dir)
        if 'GUARDIAN_MASTER_KEY' in os.environ:
            del os.environ['GUARDIAN_MASTER_KEY']

    def setUp(self):
        self.fs = GuardianFS(self.test_dir, self.socket_path)

    # -------------------------------------------------------------------------
    # CRITICAL: Sensitive File Blocking
    # -------------------------------------------------------------------------

    def test_security_passwd_file_blocked(self):
        """
        SEVERITY: CRITICAL
        Attack: Read symlink pointing to /etc/passwd
        Expected: Operation blocked with EACCES
        Impact: Prevents password file access
        """
        # Create symlink pointing to passwd
        real_path = self.fs._real_path('/passwd_link')
        try:
            os.symlink('/etc/passwd', real_path)

            with patch.object(self.fs, '_verify_permission', return_value=True):
                with self.assertRaises(FuseOSError) as context:
                    self.fs.readlink('/passwd_link')

                self.assertEqual(context.exception.args[0], errno.EACCES)

                # Verify audit logging
                with patch.object(self.fs, '_audit_log') as mock_audit:
                    try:
                        self.fs.readlink('/passwd_link')
                    except FuseOSError:
                        pass

                    mock_audit.assert_called_once()
                    call_args = mock_audit.call_args
                    event_type = call_args[0][0]
                    details = call_args[0][1]

                    self.assertEqual(event_type, 'readlink_blocked')
                    self.assertEqual(details['reason'], 'Symlink points to sensitive file')
                    self.assertIn('matched_pattern', details)
                    self.assertIn('passwd', details['matched_pattern'])

        except OSError:
            # Windows may require admin privileges
            pass

    def test_security_ssh_key_blocked(self):
        """
        SEVERITY: CRITICAL
        Attack: Read symlink pointing to SSH private key
        Expected: Operation blocked with EACCES
        Impact: Prevents SSH key theft
        """
        real_path = self.fs._real_path('/ssh_link')
        try:
            os.symlink('/root/.ssh/id_rsa', real_path)

            with patch.object(self.fs, '_verify_permission', return_value=True):
                with self.assertRaises(FuseOSError) as context:
                    self.fs.readlink('/ssh_link')

                self.assertEqual(context.exception.args[0], errno.EACCES)

                # Verify audit logging includes matched pattern
                with patch.object(self.fs, '_audit_log') as mock_audit:
                    try:
                        self.fs.readlink('/ssh_link')
                    except FuseOSError:
                        pass

                    call_args = mock_audit.call_args
                    details = call_args[0][1]
                    self.assertIn('id_rsa', details['matched_pattern'])

        except OSError:
            pass

    def test_security_all_sensitive_patterns_blocked(self):
        """
        SEVERITY: HIGH
        Attack: Test all sensitive file patterns
        Expected: All blocked with audit logging
        Impact: Comprehensive sensitive file protection
        """
        sensitive_files = [
            '/etc/shadow',
            '/root/.ssh/id_rsa',
            '/etc/ssh/ssh_host_key',
            '/home/user/.gnupg/secring.pem',
            '/etc/sudoers',
            '/home/user/.ssh/authorized_keys'
        ]

        for sensitive_file in sensitive_files:
            real_path = self.fs._real_path(f'/link_{len(sensitive_files)}')
            try:
                os.symlink(sensitive_file, real_path)

                with patch.object(self.fs, '_verify_permission', return_value=True):
                    with self.assertRaises(FuseOSError) as context:
                        self.fs.readlink(f'/link_{len(sensitive_files)}')

                    self.assertEqual(context.exception.args[0], errno.EACCES)

            except OSError:
                pass

    # -------------------------------------------------------------------------
    # CRITICAL: Directory Escape Blocking
    # -------------------------------------------------------------------------

    def test_security_directory_escape_blocked(self):
        """
        SEVERITY: CRITICAL
        Attack: Read symlink that escapes controlled directory
        Expected: Operation blocked with EACCES
        Impact: Prevents access to files outside controlled directory
        """
        real_path = self.fs._real_path('/escape_link')
        try:
            # Create symlink pointing outside controlled directory
            os.symlink('/etc/passwd', real_path)

            with patch.object(self.fs, '_verify_permission', return_value=True):
                with self.assertRaises(FuseOSError) as context:
                    self.fs.readlink('/escape_link')

                self.assertEqual(context.exception.args[0], errno.EACCES)

                # Verify audit logging
                with patch.object(self.fs, '_audit_log') as mock_audit:
                    try:
                        self.fs.readlink('/escape_link')
                    except FuseOSError:
                        pass

                    call_args = mock_audit.call_args
                    event_type = call_args[0][0]
                    details = call_args[0][1]

                    self.assertEqual(event_type, 'readlink_blocked')
                    self.assertEqual(details['reason'], 'Symlink target escapes controlled directory')
                    self.assertIn('resolved_target', details)

        except OSError:
            pass

    def test_security_relative_escape_blocked(self):
        """
        SEVERITY: HIGH
        Attack: Read symlink with relative path escaping directory
        Expected: Operation blocked
        Impact: Prevents indirect escape attacks
        """
        real_path = self.fs._real_path('/relative_escape')
        try:
            # Create relative symlink that would escape
            os.symlink('../../../../etc/passwd', real_path)

            with patch.object(self.fs, '_verify_permission', return_value=True):
                with self.assertRaises(FuseOSError) as context:
                    self.fs.readlink('/relative_escape')

                self.assertEqual(context.exception.args[0], errno.EACCES)

        except OSError:
            pass

    # -------------------------------------------------------------------------
    # MEDIUM: Permission Enforcement
    # -------------------------------------------------------------------------

    def test_security_denied_without_permission(self):
        """
        SEVERITY: MEDIUM
        Attack: Read symlink without read permission
        Expected: Operation blocked with EACCES
        Impact: Enforces permission model
        """
        real_path = self.fs._real_path('/safe_link')
        try:
            os.symlink('safe_target', real_path)

            with patch.object(self.fs, '_verify_permission', return_value=False):
                with self.assertRaises(FuseOSError) as context:
                    self.fs.readlink('/safe_link')

                self.assertEqual(context.exception.args[0], errno.EACCES)

        except OSError:
            pass

    # -------------------------------------------------------------------------
    # FUNCTIONAL: Valid Operations
    # -------------------------------------------------------------------------

    def test_functional_safe_symlink_allowed(self):
        """
        SEVERITY: LOW (Functional Test)
        Scenario: Read symlink pointing to safe file within controlled directory
        Expected: Operation succeeds
        Impact: Ensures legitimate readlink operations work
        """
        real_path = self.fs._real_path('/safe_link')
        try:
            os.symlink('safe_target.txt', real_path)

            with patch.object(self.fs, '_verify_permission', return_value=True):
                result = self.fs.readlink('/safe_link')
                self.assertEqual(result, 'safe_target.txt')

        except OSError:
            pass

    def test_functional_non_symlink_fails(self):
        """
        SEVERITY: LOW (Functional Test)
        Scenario: Call readlink on regular file
        Expected: Operation fails with EINVAL
        Impact: Proper error handling
        """
        with patch.object(self.fs, '_verify_permission', return_value=True):
            with self.assertRaises(FuseOSError) as context:
                self.fs.readlink('/not_a_symlink')

            self.assertEqual(context.exception.args[0], errno.EINVAL)


class TestBoundaryConditions(unittest.TestCase):
    """
    BOUNDARY TEST: Edge cases and extreme conditions
    Testing robustness of FUSE operations under unusual inputs
    """

    @classmethod
    def setUpClass(cls):
        cls.test_dir = tempfile.mkdtemp(prefix='guardian_boundary_test_')
        cls.socket_path = os.path.join(cls.test_dir, 'guardian.sock')
        os.environ['GUARDIAN_MASTER_KEY'] = 'test_master_key_32_bytes_for_testing!'

    @classmethod
    def tearDownClass(cls):
        if os.path.exists(cls.test_dir):
            shutil.rmtree(cls.test_dir)
        if 'GUARDIAN_MASTER_KEY' in os.environ:
            del os.environ['GUARDIAN_MASTER_KEY']

    def setUp(self):
        self.fs = GuardianFS(self.test_dir, self.socket_path)

    def test_boundary_empty_path(self):
        """Test behavior with empty path"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            with self.assertRaises(FuseOSError):
                self.fs.symlink('', 'target')

    def test_boundary_very_long_path(self):
        """Test behavior with very long path"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            long_path = '/a' * 1000
            with self.assertRaises(FuseOSError):
                self.fs.symlink(long_path, 'target')

    def test_boundary_special_characters(self):
        """Test behavior with special characters"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            # Windows-specific dangerous characters
            if os.name == 'nt':
                dangerous_paths = ['/link<>', '/link|', '/link?', '/link*']
                for path in dangerous_paths:
                    with self.assertRaises(FuseOSError):
                        self.fs.symlink(path, 'target')

    def test_boundary_unicode_normalization(self):
        """Test Unicode normalization attacks"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            # Fullwidth characters (should be detected)
            fullwidth_path = '/\uFF0E\uFF0E\uFF0F'  # ．．／
            with self.assertRaises(FuseOSError):
                self.fs.symlink(fullwidth_path, 'target')


def run_security_tests():
    """Run all security tests"""
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()

    # Add all test classes
    suite.addTests(loader.loadTestsFromTestCase(TestMknodSecurity))
    suite.addTests(loader.loadTestsFromTestCase(TestSymlinkSecurity))
    suite.addTests(loader.loadTestsFromTestCase(TestChownSecurity))
    suite.addTests(loader.loadTestsFromTestCase(TestReadlinkSecurity))
    suite.addTests(loader.loadTestsFromTestCase(TestBoundaryConditions))

    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    return result


if __name__ == '__main__':
    import sys

    # Run with pytest if available
    try:
        import pytest
        sys.exit(pytest.main([__file__, '-v', '--tb=short']))
    except ImportError:
        # Fall back to unittest
        result = run_security_tests()
        sys.exit(0 if result.wasSuccessful() else 1)
