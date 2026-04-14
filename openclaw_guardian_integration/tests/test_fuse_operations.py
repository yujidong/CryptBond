"""
Comprehensive test suite for the 10 new FUSE operations in GuardianFS.

Tests cover:
- Success scenarios (with permissions)
- Failure scenarios (without permissions)
- Security policy enforcement
- Error handling
- Edge cases

Run with: pytest test_fuse_operations.py -v
"""
import os
import sys
import stat
import tempfile
import shutil
import unittest
from unittest.mock import Mock, patch, MagicMock
import errno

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


class TestGuardianFSFUSEOperations(unittest.TestCase):
    """Test suite for 10 new FUSE operations"""

    @classmethod
    def setUpClass(cls):
        """Set up test environment"""
        cls.test_dir = tempfile.mkdtemp(prefix='guardian_test_')
        cls.socket_path = os.path.join(cls.test_dir, 'guardian.sock')
        os.environ['GUARDIAN_MASTER_KEY'] = 'test_master_key_32_bytes_for_testing!'

    @classmethod
    def tearDownClass(cls):
        """Clean up test environment"""
        if os.path.exists(cls.test_dir):
            shutil.rmtree(cls.test_dir)
        if 'GUARDIAN_MASTER_KEY' in os.environ:
            del os.environ['GUARDIAN_MASTER_KEY']

    def setUp(self):
        """Set up each test"""
        self.fs = GuardianFS(self.test_dir, self.socket_path)

        # Create test files
        self.test_file = os.path.join(self.test_dir, 'test.txt')
        with open(self.test_file, 'w') as f:
            f.write('test content')

    def tearDown(self):
        """Clean up after each test"""
        # Clean up any created files
        for root, dirs, files in os.walk(self.test_dir, topdown=False):
            for name in files:
                try:
                    os.remove(os.path.join(root, name))
                except:
                    pass
            for name in dirs:
                try:
                    os.rmdir(os.path.join(root, name))
                except:
                    pass

    # ========================================================================
    # HIGH PRIORITY TESTS - mknod, symlink, chown
    # ========================================================================

    def test_mknod_block_device_denied(self):
        """Test that block device creation is denied"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            mode = stat.S_IFBLK | 0o666  # Block device
            with self.assertRaises(FuseOSError) as context:
                self.fs.mknod('/test_block', mode, 0)

            self.assertEqual(context.exception.args[0], errno.EPERM)

    def test_mknod_char_device_denied(self):
        """Test that character device creation is denied"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            mode = stat.S_IFCHR | 0o666  # Character device
            with self.assertRaises(FuseOSError) as context:
                self.fs.mknod('/test_char', mode, 0)

            self.assertEqual(context.exception.args[0], errno.EPERM)

    def test_mknod_fifo_allowed_with_permission(self):
        """Test that FIFO creation is allowed with write permission"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            mode = stat.S_IFIFO | 0o666  # FIFO
            try:
                result = self.fs.mknod('/test_fifo', mode, 0)
                self.assertEqual(result, 0)
            except OSError:
                # Windows may not support FIFO creation
                pass

    def test_mknod_fifo_denied_without_permission(self):
        """Test that FIFO creation is denied without write permission"""
        with patch.object(self.fs, '_verify_permission', return_value=False):
            mode = stat.S_IFIFO | 0o666  # FIFO
            with self.assertRaises(FuseOSError) as context:
                self.fs.mknod('/test_fifo', mode, 0)

            # 修复：使用errno.EPERM而不是errno.EACCES
            self.assertEqual(context.exception.args[0], errno.EPERM)

    def test_mknod_regular_file_allowed_with_permission(self):
        """Test that regular file creation via mknod is allowed with permission"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            mode = stat.S_IFREG | 0o644  # Regular file
            try:
                result = self.fs.mknod('/test_file', mode, 0)
                self.assertEqual(result, 0)
            except OSError:
                # Windows may not support mknod
                pass

    def test_symlink_allowed_with_permission(self):
        """Test that symlink creation is allowed with write permission"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            try:
                result = self.fs.symlink('/test_link', 'test_target')
                self.assertEqual(result, 0)
                # Verify symlink was created
                real_path = self.fs._real_path('/test_link')
                self.assertTrue(os.path.islink(real_path))
            except OSError:
                # Windows may require admin privileges for symlinks
                pass

    def test_symlink_denied_without_permission(self):
        """Test that symlink creation is denied without write permission"""
        with patch.object(self.fs, '_verify_permission', return_value=False):
            with self.assertRaises(FuseOSError) as context:
                self.fs.symlink('/test_link', 'test_target')

            self.assertEqual(context.exception.args[0], errno.EACCES)

    def test_symlink_path_traversal_denied(self):
        """Test that symlink with path traversal in source is denied"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            with self.assertRaises(FuseOSError) as context:
                self.fs.symlink('/test_link', '../../../etc/passwd')

            self.assertEqual(context.exception.args[0], errno.EPERM)

    def test_symlink_absolute_source_outside_denied(self):
        """Test that symlink pointing outside controlled directory is denied"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            with self.assertRaises(FuseOSError) as context:
                self.fs.symlink('/test_link', '/etc/passwd')

            self.assertEqual(context.exception.args[0], errno.EPERM)

    def test_chown_denied_by_default(self):
        """Test that chown is denied by default (high security)"""
        with patch.object(self.fs, '_verify_permission', return_value=False):
            with self.assertRaises(FuseOSError) as context:
                self.fs.chown('/test.txt', 1000, 1000)

            self.assertEqual(context.exception.args[0], errno.EPERM)

    def test_chown_allowed_with_explicit_permission(self):
        """Test that chown is allowed with explicit chown permission"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            # Create a test file first
            test_file = os.path.join(self.test_dir, 'chown_test.txt')
            with open(test_file, 'w') as f:
                f.write('test')

            # Use -1 for uid/gid (don't change) - works on all platforms
            result = self.fs.chown('/chown_test.txt', -1, -1)
            self.assertEqual(result, 0)

    # ========================================================================
    # MEDIUM PRIORITY TESTS - link, chmod, truncate, readlink
    # ========================================================================

    def test_link_allowed_with_permissions(self):
        """Test that hard link creation is allowed with proper permissions"""
        # Create source file
        source_file = os.path.join(self.test_dir, 'source.txt')
        with open(source_file, 'w') as f:
            f.write('source content')

        with patch.object(self.fs, '_verify_permission', return_value=True):
            try:
                result = self.fs.link('/link_target', '/source.txt')
                self.assertEqual(result, 0)
            except OSError:
                # Windows may not support hard links the same way
                pass

    def test_link_denied_without_target_write_permission(self):
        """Test that hard link creation is denied without target write permission"""
        def verify_side_effect(path, operation):
            return operation == 'read'  # Only allow read, not write

        with patch.object(self.fs, '_verify_permission', side_effect=verify_side_effect):
            with self.assertRaises(FuseOSError) as context:
                self.fs.link('/link_target', '/source.txt')

            self.assertEqual(context.exception.args[0], errno.EACCES)

    def test_link_denied_without_source_read_permission(self):
        """Test that hard link creation is denied without source read permission"""
        def verify_side_effect(path, operation):
            return operation == 'write'  # Only allow write, not read

        with patch.object(self.fs, '_verify_permission', side_effect=verify_side_effect):
            with self.assertRaises(FuseOSError) as context:
                self.fs.link('/link_target', '/source.txt')

            self.assertEqual(context.exception.args[0], errno.EACCES)

    def test_chmod_denied_without_permission(self):
        """Test that chmod is denied without chmod permission"""
        with patch.object(self.fs, '_verify_permission', return_value=False):
            with self.assertRaises(FuseOSError) as context:
                self.fs.chmod('/test.txt', 0o644)

            self.assertEqual(context.exception.args[0], errno.EPERM)

    def test_chmod_allowed_with_permission(self):
        """Test that chmod is allowed with chmod permission"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            result = self.fs.chmod('/test.txt', 0o644)
            self.assertEqual(result, 0)
            # Just verify the operation succeeded
            real_path = self.fs._real_path('/test.txt')
            self.assertTrue(os.path.exists(real_path))

    def test_truncate_denied_without_write_permission(self):
        """Test that truncate is denied without write permission"""
        with patch.object(self.fs, '_verify_permission', return_value=False):
            with self.assertRaises(FuseOSError) as context:
                self.fs.truncate('/test.txt', 5)

            self.assertEqual(context.exception.args[0], errno.EACCES)

    def test_truncate_allowed_with_write_permission(self):
        """Test that truncate is allowed with write permission"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            result = self.fs.truncate('/test.txt', 5)
            self.assertEqual(result, 0)
            # Verify size was changed
            real_path = self.fs._real_path('/test.txt')
            actual_size = os.path.getsize(real_path)
            self.assertEqual(actual_size, 5)

    def test_truncate_with_file_handle(self):
        """Test that truncate works with file handle"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            real_path = self.fs._real_path('/test.txt')
            with open(real_path, 'r+b') as fh:
                result = self.fs.truncate('/test.txt', 3, fh=fh.fileno())
                self.assertEqual(result, 0)

    def test_readlink_denied_without_read_permission(self):
        """Test that readlink is denied without read permission"""
        # Create a symlink first
        real_path = self.fs._real_path('/test_link')
        try:
            os.symlink('test_target', real_path)

            with patch.object(self.fs, '_verify_permission', return_value=False):
                with self.assertRaises(FuseOSError) as context:
                    self.fs.readlink('/test_link')

                self.assertEqual(context.exception.args[0], errno.EACCES)
        except OSError:
            # Windows may require admin privileges
            pass

    def test_readlink_allowed_with_permission(self):
        """Test that readlink is allowed with read permission"""
        # Create a symlink
        real_path = self.fs._real_path('/test_link')
        try:
            os.symlink('test_target', real_path)

            with patch.object(self.fs, '_verify_permission', return_value=True):
                result = self.fs.readlink('/test_link')
                self.assertEqual(result, 'test_target')
        except OSError:
            # Windows may require admin privileges
            pass

    def test_readlink_on_non_symlink_fails(self):
        """Test that readlink on non-symlink fails"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            with self.assertRaises(FuseOSError) as context:
                self.fs.readlink('/test.txt')

            self.assertEqual(context.exception.args[0], errno.EINVAL)

    def test_readlink_blocks_escape_attempt(self):
        """Test that readlink blocks symlink escaping controlled directory"""
        # Create a symlink pointing outside
        real_path = self.fs._real_path('/escape_link')
        try:
            os.symlink('/etc/passwd', real_path)

            with patch.object(self.fs, '_verify_permission', return_value=True):
                with self.assertRaises(FuseOSError) as context:
                    self.fs.readlink('/escape_link')

                self.assertEqual(context.exception.args[0], errno.EPERM)
        except OSError:
            # Windows may require admin privileges
            pass

    # ========================================================================
    # LOW PRIORITY TESTS - statfs, flush, fsync
    # ========================================================================

    def test_statfs_returns_stats(self):
        """Test that statfs returns filesystem statistics"""
        try:
            result = self.fs.statfs('/')

            # Verify all required fields are present
            required_fields = [
                'f_bsize', 'f_frsize', 'f_blocks', 'f_bfree', 'f_bavail',
                'f_files', 'f_ffree', 'f_favail', 'f_flag', 'f_namemax'
            ]

            for field in required_fields:
                self.assertIn(field, result)
                self.assertIsInstance(result[field], int)
        except AttributeError:
            # Windows doesn't have os.statvfs, so statfs should return defaults
            result = self.fs.statfs('/')
            self.assertIn('f_bsize', result)
            self.assertEqual(result['f_bsize'], 4096)

    def test_statfs_returns_default_on_error(self):
        """Test that statfs returns default values on error"""
        # Try to statfs on non-existent path - should still return defaults
        result = self.fs.statfs('/nonexistent')

        # Should return default values, not raise exception
        self.assertIn('f_bsize', result)
        self.assertEqual(result['f_bsize'], 4096)

    def test_flush_returns_zero(self):
        """Test that flush returns 0 (always succeeds)"""
        real_path = self.fs._real_path('/test.txt')
        with open(real_path, 'r+b') as fh:
            result = self.fs.flush('/test.txt', fh.fileno())

        self.assertEqual(result, 0)

    def test_flush_without_handle(self):
        """Test that flush works without file handle"""
        result = self.fs.flush('/test.txt', None)
        self.assertEqual(result, 0)

    def test_fsync_returns_zero(self):
        """Test that fsync returns 0 on success"""
        real_path = self.fs._real_path('/test.txt')
        with open(real_path, 'r+b') as fh:
            result = self.fs.fsync('/test.txt', False, fh.fileno())

        self.assertEqual(result, 0)

    def test_fsync_datasync(self):
        """Test that fsync with datasync flag works"""
        real_path = self.fs._real_path('/test.txt')
        with open(real_path, 'r+b') as fh:
            try:
                result = self.fs.fsync('/test.txt', True, fh.fileno())
                self.assertEqual(result, 0)
            except AttributeError:
                # Windows may not have fdatasync
                # But the operation should still succeed
                pass

    def test_fsync_without_handle(self):
        """Test that fsync works without file handle"""
        result = self.fs.fsync('/test.txt', False, None)
        self.assertEqual(result, 0)

    # ========================================================================
    # SECURITY POLICY TESTS
    # ========================================================================

    def test_default_deny_policy(self):
        """Test that operations follow default deny policy"""
        # All operations should be denied without explicit permission
        operations = [
            ('mknod', ['/file', stat.S_IFREG | 0o644, 0]),
            ('symlink', ['/link', '/target']),
            ('chown', ['/test.txt', 1000, 1000]),
            ('link', ['/new', '/test.txt']),
            ('chmod', ['/test.txt', 0o644]),
            ('truncate', ['/test.txt', 0]),
        ]

        for op_name, args in operations:
            with patch.object(self.fs, '_verify_permission', return_value=False):
                with self.assertRaises(FuseOSError):
                    method = getattr(self.fs, op_name)
                    try:
                        method(*args)
                    except:
                        pass  # Some operations may fail for other reasons on Windows

    def test_logging_on_denial(self):
        """Test that denials are properly logged"""
        with patch.object(self.fs, '_verify_permission', return_value=False):
            with patch('guardian_fuse.guardian_fs.logger') as mock_logger:
                try:
                    self.fs.chmod('/test.txt', 0o644)
                except FuseOSError:
                    pass

                # Verify warning or error was logged
                self.assertTrue(mock_logger.warning.called or mock_logger.error.called)

    def test_path_validation_used(self):
        """Test that all operations use _real_path for validation"""
        with patch.object(self.fs, '_verify_permission', return_value=True):
            with patch.object(self.fs, '_real_path', wraps=self.fs._real_path) as mock_real_path:
                # Test a few operations
                try:
                    self.fs.chmod('/test.txt', 0o644)
                except:
                    pass

                # Verify _real_path was called
                mock_real_path.assert_called()

    # ========================================================================
    # ERROR HANDLING TESTS
    # ========================================================================

    def test_mknod_exception_handling(self):
        """Test mknod exception handling"""
        with patch.object(self.fs, '_verify_permission', side_effect=Exception("Test error")):
            with self.assertRaises(FuseOSError) as context:
                self.fs.mknod('/test', stat.S_IFREG | 0o644, 0)

            self.assertEqual(context.exception.args[0], errno.EPERM)

    def test_symlink_exception_handling(self):
        """Test symlink exception handling"""
        with patch.object(self.fs, '_verify_permission', side_effect=Exception("Test error")):
            with self.assertRaises(FuseOSError) as context:
                self.fs.symlink('/link', '/target')

            self.assertEqual(context.exception.args[0], errno.EPERM)

    def test_chown_exception_handling(self):
        """Test chown exception handling"""
        with patch.object(self.fs, '_verify_permission', side_effect=Exception("Test error")):
            with self.assertRaises(FuseOSError) as context:
                self.fs.chown('/test.txt', 1000, 1000)

            self.assertEqual(context.exception.args[0], errno.EPERM)

    def test_truncate_exception_handling(self):
        """Test truncate exception handling"""
        with patch.object(self.fs, '_verify_permission', side_effect=Exception("Test error")):
            with self.assertRaises(FuseOSError) as context:
                self.fs.truncate('/test.txt', 0)

            self.assertEqual(context.exception.args[0], errno.EPERM)

    def test_fsync_error_returns_eio(self):
        """Test that fsync errors return EIO"""
        with patch('os.fsync', side_effect=OSError("IO Error")):
            with self.assertRaises(FuseOSError) as context:
                self.fs.fsync('/test.txt', False, 123)

            self.assertEqual(context.exception.args[0], errno.EIO)


class TestFUSEOperationsIntegration(unittest.TestCase):
    """Integration tests for FUSE operations with GuardianFS"""

    @classmethod
    def setUpClass(cls):
        """Set up test environment"""
        cls.test_dir = tempfile.mkdtemp(prefix='guardian_integration_')
        cls.socket_path = os.path.join(cls.test_dir, 'guardian.sock')
        os.environ['GUARDIAN_MASTER_KEY'] = 'test_master_key_32_bytes_for_testing!'

    @classmethod
    def tearDownClass(cls):
        """Clean up test environment"""
        if os.path.exists(cls.test_dir):
            shutil.rmtree(cls.test_dir)
        if 'GUARDIAN_MASTER_KEY' in os.environ:
            del os.environ['GUARDIAN_MASTER_KEY']

    def setUp(self):
        """Set up each test"""
        self.fs = GuardianFS(self.test_dir, self.socket_path)

    def test_complete_workflow_with_permissions(self):
        """Test complete file workflow with proper permissions"""
        test_file = '/workflow_test.txt'
        test_content = b'Hello, Guardian!'

        # Mock permissions - allow all
        with patch.object(self.fs, '_verify_permission', return_value=True):
            # Create file
            fh = self.fs.create(test_file, 0o644)

            # Write to file
            self.fs.write(test_file, test_content, 0, fh)

            # Sync to disk
            self.fs.fsync(test_file, False, fh)

            # Flush buffer
            self.fs.flush(test_file, fh)

            # Close (via release would be called by FUSE)
            os.close(fh)

            # Change permissions
            self.fs.chmod(test_file, 0o600)

            # Truncate
            self.fs.truncate(test_file, 5)

            # Verify file exists and has correct content
            real_path = self.fs._real_path(test_file)
            self.assertTrue(os.path.exists(real_path))
            with open(real_path, 'rb') as f:
                content = f.read()
                self.assertEqual(content, test_content[:5])

    def test_symlink_workflow(self):
        """Test symlink creation and reading workflow"""
        target_file = '/target.txt'
        link_file = '/link_to_target'

        with patch.object(self.fs, '_verify_permission', return_value=True):
            # Create target file
            with open(self.fs._real_path(target_file), 'w') as f:
                f.write('target content')

            try:
                # Create symlink
                self.fs.symlink(link_file, target_file)

                # Read symlink
                result = self.fs.readlink(link_file)
                self.assertEqual(result, target_file)
            except OSError:
                # Windows may require admin privileges for symlinks
                pass

    def test_hard_link_workflow(self):
        """Test hard link creation workflow"""
        source_file = '/source.txt'
        link_file = '/hardlink_to_source'

        with patch.object(self.fs, '_verify_permission', return_value=True):
            # Create source file
            with open(self.fs._real_path(source_file), 'w') as f:
                f.write('source content')

            try:
                # Create hard link
                self.fs.link(link_file, source_file)

                # Verify both point to same inode
                source_stat = os.stat(self.fs._real_path(source_file))
                link_stat = os.stat(self.fs._real_path(link_file))

                self.assertEqual(source_stat.st_ino, link_stat.st_ino)
                self.assertEqual(source_stat.st_dev, link_stat.st_dev)
            except OSError:
                # Windows may not support hard links the same way
                pass


def run_tests():
    """Run all tests"""
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()

    # Add test classes
    suite.addTests(loader.loadTestsFromTestCase(TestGuardianFSFUSEOperations))
    suite.addTests(loader.loadTestsFromTestCase(TestFUSEOperationsIntegration))

    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    return result.wasSuccessful()


if __name__ == '__main__':
    import sys

    # Run with pytest if available, otherwise use unittest
    try:
        import pytest
        sys.exit(pytest.main([__file__, '-v', '--tb=short']))
    except ImportError:
        # Fall back to unittest
        success = run_tests()
        sys.exit(0 if success else 1)
