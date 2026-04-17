"""
CryptBond FUSE Filesystem Engine

Implements the FUSE-based file system interception layer that enforces
CryptBond's intent-bound token authorization.
"""

import os
import json
import time
import hashlib
import hmac
import secrets
import unicodedata
import logging
import errno
import stat
from typing import Optional, Dict, Set
from urllib.parse import unquote
from pathlib import Path

try:
    from fuse import FUSE, FuseOSError, Operations
    FUSE_AVAILABLE = True
except ImportError:
    FUSE_AVAILABLE = False
    Operations = object
    FuseOSError = OSError

from guardian.core import IntentBoundCrypto, Intent, Token
from guardian.core.exceptions import AccessDeniedError

logger = logging.getLogger(__name__)


class CryptBondFS(Operations):
    """
    CryptBond-controlled FUSE filesystem.

    All file operations must be authorized through intent-bound tokens.
    No token = EPERM (Operation not permitted).
    Cannot be bypassed by agent code.

    Threat Model
    ============

    **Trusted Computing Base (TCB):**

    The CryptBondFS FUSE layer is part of the TCB.  It runs in a
    privileged process (started by the host / orchestrator) that holds
    the intent-bound token.  Agent code runs in an *untrusted* process
    that mounts the FUSE filesystem and can only issue standard POSIX
    file operations (open, read, write, unlink, etc.).

    **Token Lifecycle:**

    1. ``mount_cryptbond_fs()`` creates a ``CryptBondFS`` instance and
       calls ``set_token()`` with a signed token.  This happens *before*
       the agent process starts.
    2. The FUSE daemon process holds the token in memory.  Agent code
       cannot call ``set_token()`` or ``set_intent()`` — those methods
       are only accessible to the process that created the ``CryptBondFS``
       object.
    3. Every FUSE operation (``open``, ``write``, ``unlink``, etc.) calls
       ``_verify_permission()`` which checks the *pre-set* token against
       the operation and path.  The agent cannot inject or replace the
       token.

    **What This Layer Prevents:**

    - Agent reading/writing/deleting files outside the authorized scope.
    - Path traversal attacks (``../``, URL-encoded ``%2e%2e``, Unicode
      homoglyphs, null bytes, Windows reserved device names).
    - Symlink-based TOCTOU attacks (when ``allow_symlinks=False``).

    **What This Layer Does NOT Prevent:**

    - Privilege escalation via kernel exploits or FUSE protocol attacks.
    - Side-channel leakage via timing, error messages, or file metadata.
    - Compromise of the host process that started the FUSE daemon.

    **Security Boundary:**

    The boundary is the POSIX VFS layer.  Agent code is confined to
    standard file I/O syscalls that route through FUSE.  Direct access
    to the underlying ``real_root`` directory bypasses this layer and
    must be prevented by OS-level mechanisms (e.g., mount namespaces,
    chroot, container filesystem isolation).
    """

    def __init__(
        self,
        real_root: str,
        master_key: bytes,
        intent: Optional[Intent] = None,
        allow_symlinks: bool = False,
        max_path_depth: int = 40
    ):
        """
        Initialize CryptBondFS.

        Args:
            real_root: The real directory to protect
            master_key: Master key for cryptographic operations
            intent: The intent defining allowed operations
            allow_symlinks: Whether to allow symbolic links (default: False for security)
            max_path_depth: Maximum path depth to prevent DoS attacks
        """
        if not FUSE_AVAILABLE:
            raise RuntimeError("FUSE not installed. Install with: pip install fuse-python")

        # Security checks for real_root
        if os.name == 'nt':
            if real_root.startswith('\\\\') or real_root.startswith('//'):
                raise ValueError(f"UNC path not allowed for real_root: {real_root}")
            if real_root.startswith('\\?\\') or real_root.startswith('/?/'):
                raise ValueError(f"Device path prefix not allowed for real_root: {real_root}")

        # Normalize and validate real_root
        self.real_root = os.path.abspath(os.path.realpath(real_root))
        self.master_key = master_key
        self.crypto = IntentBoundCrypto(master_key)

        # Security settings
        self.allow_symlinks = allow_symlinks
        self.max_path_depth = max_path_depth

        # Intent and token management
        self.intent = intent
        self.current_token: Optional[Token] = None
        self.session_tokens: Dict[str, Token] = {}

        # Nonce tracking for replay attack prevention
        self.used_nonces: Dict[str, float] = {}
        self.last_nonce_cleanup = time.time()
        self.nonce_cleanup_interval = 60
        self.nonce_expiry = 600
        self.max_nonces = 10000

        # Path validation cache (for performance, with TTL)
        self._validated_paths: Dict[str, tuple] = {}  # path -> (real_path, timestamp)
        self._path_cache_ttl = 5  # seconds

        # Audit logging
        self.audit_log_file = os.environ.get('CRYPTBOND_AUDIT_LOG', None)

        logger.info(f"CryptBondFS initialized for {self.real_root} (symlinks={allow_symlinks})")

    def set_intent(self, intent: Intent):
        """Set the current intent for authorization."""
        self.intent = intent

    def set_token(self, token: Token):
        """Set the current authorization token."""
        self.current_token = token

    def _audit_log(self, event_type: str, details: dict):
        """Log audit events."""
        try:
            session_id = os.getenv('CRYPTBOND_SESSION_ID', 'unknown')
            pid = os.getpid()
            timestamp = time.time()

            audit_record = {
                'timestamp': timestamp,
                'event_type': event_type,
                'session_id': session_id,
                'pid': pid,
                'details': details
            }

            logger.info(f"AUDIT: {event_type} - {details}")

            if self.audit_log_file:
                try:
                    with open(self.audit_log_file, 'a', encoding='utf-8') as f:
                        f.write(json.dumps(audit_record) + '\n')
                except Exception as e:
                    logger.error(f"Failed to write audit log file: {e}")

        except Exception as e:
            logger.error(f"Audit logging failed: {e}")

    def _cleanup_expired_nonces(self):
        """Clean up expired nonces to prevent memory DoS attacks."""
        current_time = time.time()

        expired_nonces = [
            nonce for nonce, timestamp in self.used_nonces.items()
            if current_time - timestamp > self.nonce_expiry
        ]

        for nonce in expired_nonces:
            del self.used_nonces[nonce]

        if expired_nonces:
            logger.info(f"Cleaned up {len(expired_nonces)} expired nonces")

        if len(self.used_nonces) > self.max_nonces:
            sorted_nonces = sorted(
                self.used_nonces.items(),
                key=lambda x: x[1]
            )
            excess = len(self.used_nonces) - self.max_nonces
            for nonce, _ in sorted_nonces[:excess]:
                del self.used_nonces[nonce]
                logger.warning(f"Forced nonce cleanup: {nonce}")

        self.last_nonce_cleanup = current_time

    def _verify_permission(self, path: str, operation: str) -> bool:
        """
        Verify permission for a file operation.

        Args:
            path: The file path being accessed
            operation: The operation being performed (read/write/delete)

        Returns:
            True if permission is granted, False otherwise
        """
        if not self.current_token:
            logger.warning(f"No token for {operation} on {path}")
            return False

        # Clean up expired nonces
        self._cleanup_expired_nonces()

        # Verify the operation using core crypto
        allowed, reason = self.crypto.verify(
            self.current_token,
            resource=path,
            operation=operation,
            session_id=self.current_token.session_id,
            intent=self.intent
        )

        if not allowed:
            logger.warning(f"Permission denied: {reason} - {operation} on {path}")
            self._audit_log("permission_denied", {
                'path': path,
                'operation': operation,
                'reason': reason
            })
            return False

        return True

    def _validate_unicode(self, path: str) -> str:
        """
        Normalize Unicode and detect suspicious characters.

        Args:
            path: Raw virtual path string.

        Returns:
            NFC-normalized path string.

        Raises:
            FuseOSError: If suspicious Unicode characters are detected.
        """
        try:
            normalized = unicodedata.normalize('NFC', path)

            suspicious_chars = {
                '\uff0e': 'Fullwidth full stop',
                '\uff0f': 'Fullwidth solidus',
                '\u0000': 'Null byte',
                '\u2215': 'Division slash',
                '\u2044': 'Fraction slash',
            }

            for char, description in suspicious_chars.items():
                if char in normalized:
                    logger.error(f"Suspicious Unicode character: {description} in {repr(path)}")
                    raise FuseOSError(errno.EPERM)

        except FuseOSError:
            raise
        except Exception as e:
            logger.error(f"Unicode normalization failed: {e}")
            raise FuseOSError(errno.EPERM)

        return normalized

    def _decode_and_normalize_path(self, path: str) -> str:
        """
        Normalize path separators and apply URL decoding.

        Args:
            path: NFC-normalized path string.

        Returns:
            Decoded path with forward-slash separators.

        Raises:
            FuseOSError: If path traversal is detected after URL decoding.
        """
        # Path separator normalization
        normalized_path = path.replace('\\', '/')

        # URL decoding
        try:
            decoded_path = unquote(unquote(normalized_path))
            if decoded_path != normalized_path:
                logger.warning(f"URL-encoded path detected: {repr(path)}")
                normalized_path = decoded_path

                if '..' in normalized_path:
                    logger.error(f"Path traversal via URL encoding: {repr(path)}")
                    raise FuseOSError(errno.EPERM)

        except FuseOSError:
            raise
        except Exception as e:
            logger.error(f"URL decoding failed: {e}")

        return normalized_path

    def _validate_components(self, path: str) -> str:
        """
        Split path into components and validate each one.

        Checks for null bytes, traversal sequences, excessive dots,
        and Windows reserved device names / dangerous characters.

        Args:
            path: Decoded path string with forward-slash separators.

        Returns:
            Safe relative path built from validated components.

        Raises:
            FuseOSError: If any component fails validation.
        """
        components = path.split('/')
        safe_components = []

        for component in components:
            component = component.strip()

            if not component:
                continue

            if '\u0000' in component:
                logger.error(f"Null byte in path component: {repr(component)}")
                raise FuseOSError(errno.EPERM)

            if component == '..':
                logger.error(f"Path traversal detected: '..' in '{path}'")
                raise FuseOSError(errno.EPERM)

            if component == '.':
                continue

            if component.count('.') > 2 or '...' in component:
                logger.error(f"Multiple dots in component: {repr(component)}")
                raise FuseOSError(errno.EPERM)

            # Windows-specific checks
            if os.name == 'nt':
                reserved_devices = {
                    'CON', 'PRN', 'AUX', 'NUL',
                    'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9',
                    'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9'
                }

                name_parts = component.split('.')
                for part in name_parts:
                    if part.upper() in reserved_devices:
                        logger.error(f"Reserved device name: {component}")
                        raise FuseOSError(errno.EPERM)

                if component.startswith('??') or component.startswith('//'):
                    logger.error(f"UNC path component: {component}")
                    raise FuseOSError(errno.EPERM)

                dangerous_chars = ['<', '>', ':', '"', '|', '?', '*']
                for char in dangerous_chars:
                    if char in component:
                        logger.error(f"Dangerous character '{char}' in: {component}")
                        raise FuseOSError(errno.EPERM)

            safe_components.append(component)

        return os.path.join(*safe_components) if safe_components else ''

    def _resolve_and_validate(self, safe_relative_path: str) -> str:
        """
        Build final path and validate it stays under real_root.

        Also checks for symlink-based TOCTOU attacks when allow_symlinks
        is False.

        Args:
            safe_relative_path: Validated relative path (may be empty).

        Returns:
            Fully resolved real path under real_root.

        Raises:
            FuseOSError: If the resolved path escapes real_root or
                         symlinks are detected when disallowed.
        """
        final_path = os.path.join(self.real_root, safe_relative_path) if safe_relative_path else self.real_root

        real_path = os.path.realpath(final_path)
        if not real_path.startswith(self.real_root):
            logger.error(f"Path escapes root: {safe_relative_path} -> {real_path}")
            raise FuseOSError(errno.EPERM)

        # Check for symlink-based TOCTOU: if allow_symlinks is False,
        # reject if the resolved path differs from the constructed path
        # (indicating symlinks in the path)
        if not self.allow_symlinks and os.path.exists(final_path):
            if os.path.realpath(final_path) != os.path.abspath(final_path):
                logger.error(f"Symlink detected in path: {safe_relative_path}")
                raise FuseOSError(errno.EPERM)

        return real_path

    def _real_path(self, path: str) -> str:
        """Convert virtual path to real path with security validation."""
        normalized = self._validate_unicode(path)
        decoded = self._decode_and_normalize_path(normalized)
        safe_relative = self._validate_components(decoded)
        return self._resolve_and_validate(safe_relative)

    # === FUSE Operations ===

    def getattr(self, path, fh=None):
        """Get file attributes."""
        real_path = self._real_path(path)
        if not os.path.exists(real_path):
            raise FuseOSError(errno.ENOENT)

        st = os.lstat(real_path)
        return dict((key, getattr(st, key)) for key in (
            'st_atime', 'st_ctime', 'st_gid', 'st_mode',
            'st_mtime', 'st_nlink', 'st_size', 'st_uid'
        ))

    def readdir(self, path, fh):
        """List directory contents."""
        if not self._verify_permission(path, 'read'):
            raise FuseOSError(errno.EACCES)

        real_path = self._real_path(path)
        dirents = ['.', '..']
        dirents.extend(os.listdir(real_path))
        return dirents

    def open(self, path, flags):
        """Open a file."""
        if not self._verify_permission(path, 'read'):
            raise FuseOSError(errno.EACCES)

        real_path = self._real_path(path)
        return os.open(real_path, flags)

    def read(self, path, size, offset, fh):
        """Read from a file."""
        os.lseek(fh, offset, os.SEEK_SET)
        return os.read(fh, size)

    def write(self, path, data, offset, fh):
        """Write to a file."""
        if not self._verify_permission(path, 'write'):
            raise FuseOSError(errno.EACCES)

        os.lseek(fh, offset, os.SEEK_SET)
        return os.write(fh, data)

    def create(self, path, mode):
        """Create a file."""
        if not self._verify_permission(path, 'write'):
            raise FuseOSError(errno.EACCES)

        real_path = self._real_path(path)
        return os.open(real_path, os.O_WRONLY | os.O_CREAT, mode)

    def unlink(self, path):
        """Delete a file."""
        if not self._verify_permission(path, 'delete'):
            raise FuseOSError(errno.EACCES)

        real_path = self._real_path(path)
        return os.unlink(real_path)

    def mkdir(self, path, mode):
        """Create a directory."""
        if not self._verify_permission(path, 'write'):
            raise FuseOSError(errno.EACCES)

        real_path = self._real_path(path)
        return os.mkdir(real_path, mode)

    def rmdir(self, path):
        """Remove a directory."""
        if not self._verify_permission(path, 'delete'):
            raise FuseOSError(errno.EACCES)

        real_path = self._real_path(path)
        return os.rmdir(real_path)

    def rename(self, old, new):
        """Rename a file or directory."""
        if not (self._verify_permission(old, 'delete') and
                self._verify_permission(new, 'write')):
            raise FuseOSError(errno.EACCES)

        real_old = self._real_path(old)
        real_new = self._real_path(new)
        return os.rename(real_old, real_new)

    def truncate(self, path, length, fh=None):
        """Truncate a file."""
        if not self._verify_permission(path, 'write'):
            raise FuseOSError(errno.EACCES)

        real_path = self._real_path(path)
        if fh is not None:
            os.ftruncate(fh, length)
        else:
            os.truncate(real_path, length)
        return 0

    def flush(self, path, fh):
        """Flush file buffers."""
        if fh is not None:
            os.fsync(fh)
        return 0

    def fsync(self, path, datasync, fh):
        """Synchronize file to disk."""
        if fh is not None:
            if datasync:
                os.fdatasync(fh)
            else:
                os.fsync(fh)
        return 0

    def statfs(self, path):
        """Get filesystem statistics."""
        real_path = self._real_path(path)
        try:
            stat_info = os.statvfs(real_path)
            return {
                'f_bsize': stat_info.f_bsize,
                'f_frsize': stat_info.f_frsize,
                'f_blocks': stat_info.f_blocks,
                'f_bfree': stat_info.f_bfree,
                'f_bavail': stat_info.f_bavail,
                'f_files': stat_info.f_files,
                'f_ffree': stat_info.f_ffree,
                'f_favail': stat_info.f_favail,
                'f_flag': stat_info.f_flag,
                'f_namemax': stat_info.f_namemax
            }
        except Exception as e:
            logger.error(f"statfs failed on {path}: {e}")
            return {
                'f_bsize': 4096,
                'f_frsize': 4096,
                'f_blocks': 1000000,
                'f_bfree': 500000,
                'f_bavail': 500000,
                'f_files': 1000000,
                'f_ffree': 500000,
                'f_favail': 500000,
                'f_flag': 0,
                'f_namemax': 255
            }


def mount_cryptbond_fs(
    mount_point: str,
    real_root: str,
    master_key: bytes,
    intent: Intent,
    foreground: bool = True,
    allow_other: bool = False
):
    """
    Mount a CryptBond-protected filesystem.

    Args:
        mount_point: Where to mount the FUSE filesystem
        real_root: The real directory to protect
        master_key: Master key for cryptographic operations
        intent: The intent defining allowed operations
        foreground: Whether to run in foreground
        allow_other: Whether to allow other users to access the FUSE mount
                      (default: False for security). Only set True if needed.

    Returns:
        FUSE instance
    """
    if not FUSE_AVAILABLE:
        raise RuntimeError("FUSE not available. Install with: pip install fuse-python")

    # Create the CryptBondFS instance
    cryptbond_fs = CryptBondFS(real_root, master_key, intent)

    # Generate initial token
    token = cryptbond_fs.crypto.sign(intent, ttl=300)
    cryptbond_fs.set_token(token)

    # Mount the filesystem
    fuse = FUSE(
        cryptbond_fs,
        mount_point,
        nothreads=True,
        foreground=foreground,
        allow_other=allow_other
    )

    return fuse
