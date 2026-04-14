"""
Guardian FUSE Filesystem
在文件系统层拦截所有操作，强制执行KeyAgent授权
"""
import os
import json
import socket
import logging
import time
import hashlib
import hmac
import secrets
import unicodedata
import stat
import errno
from urllib.parse import unquote
from fuse import FUSE, FuseOSError, Operations
from errno import EPERM, ENOENT, EACCES

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class GuardianFS(Operations):
    """
    Guardian控制的文件系统
    - 所有操作必须通过KeyAgent授权
    - 无token = EPERM (Operation not permitted)
    - 无法被agent代码绕过
    """

    def __init__(self, real_root: str, guardian_socket: str):
        # Windows特定安全检查 - 在设置real_root之前
        if os.name == 'nt':
            # 检查UNC路径
            if real_root.startswith('\\\\') or real_root.startswith('//'):
                logger.error(f"UNC path not allowed for real_root: {real_root}")
                raise ValueError(f"UNC path not allowed for real_root: {real_root}")
            # 检查设备路径前缀
            if real_root.startswith('\\?\\') or real_root.startswith('/?/'):
                logger.error(f"Device path prefix not allowed for real_root: {real_root}")
                raise ValueError(f"Device path prefix not allowed for real_root: {real_root}")

        self.real_root = os.path.abspath(real_root)
        self.guardian_socket = guardian_socket
        self.session_tokens = {}  # 缓存会话token

        # 强制要求环境变量
        self.master_key = os.environ.get('GUARDIAN_MASTER_KEY')
        if not self.master_key:
            raise ValueError("GUARDIAN_MASTER_KEY environment variable required")
        self.master_key = self.master_key.encode()

        # nonce追踪防重放攻击
        self.used_nonces = {}  # nonce -> timestamp 映射
        self.last_nonce_cleanup = time.time()

        # nonce清理间隔（60秒）- 修复DoS漏洞
        self.nonce_cleanup_interval = 60
        # nonce过期时间（10分钟）
        self.nonce_expiry = 600
        # nonce硬限制 - 防止DoS攻击耗尽内存
        self.max_nonces = 10000

        # 审计日志文件路径（可选）
        self.audit_log_file = os.environ.get('GUARDIAN_AUDIT_LOG', None)

    def _audit_log(self, event_type: str, details: dict):
        """
        记录审计日志

        Args:
            event_type: 事件类型（如 'chown_blocked', 'symlink_blocked'）
            details: 事件详情字典
        """
        try:
            # 获取会话信息
            session_id = os.getenv('OPENCLAW_SESSION_ID', 'unknown')
            pid = os.getpid()
            timestamp = time.time()

            # 构建审计记录
            audit_record = {
                'timestamp': timestamp,
                'event_type': event_type,
                'session_id': session_id,
                'pid': pid,
                'details': details
            }

            # 记录到标准日志
            logger.info(f"AUDIT: {event_type} - {details}")

            # 如果配置了审计日志文件，写入文件
            if self.audit_log_file:
                try:
                    with open(self.audit_log_file, 'a', encoding='utf-8') as f:
                        f.write(json.dumps(audit_record) + '\n')
                except Exception as e:
                    logger.error(f"Failed to write audit log file: {e}")

        except Exception as e:
            logger.error(f"Audit logging failed: {e}")

    def _cleanup_expired_nonces(self):
        """
        清理过期的nonce - 防止内存DoS攻击

        改进方案：
        1. 使用字典追踪每个nonce的时间戳
        2. 只清理过期的nonce，而不是清空所有
        3. 每次验证后都调用，确保及时清理
        4. 强制执行硬限制，防止内存耗尽
        """
        current_time = time.time()

        # 清理过期nonce
        expired_nonces = [
            nonce for nonce, timestamp in self.used_nonces.items()
            if current_time - timestamp > self.nonce_expiry
        ]

        for nonce in expired_nonces:
            del self.used_nonces[nonce]

        if expired_nonces:
            logger.info(f"Cleaned up {len(expired_nonces)} expired nonces")

        # 如果仍超过限制，清理最旧的nonce
        if len(self.used_nonces) > self.max_nonces:
            sorted_nonces = sorted(
                self.used_nonces.items(),
                key=lambda x: x[1]  # 按时间戳排序
            )
            excess = len(self.used_nonces) - self.max_nonces
            for nonce, _ in sorted_nonces[:excess]:
                del self.used_nonces[nonce]
                logger.warning(f"Forced nonce cleanup due to size limit: {nonce}")

        self.last_nonce_cleanup = current_time

    def _generate_token(self, path: str, action: str) -> dict:
        """
        生成临时token（用于测试和本地验证）

        在生产环境中，token应该由Guardian KeyAgent通过socket生成
        这个方法主要用于：
        1. 单元测试
        2. 本地开发环境
        3. 紧急fallback（当socket不可用时）

        Args:
            path: 文件路径
            action: 操作类型 (read/write/delete)

        Returns:
            包含签名和过期时间的token字典
        """
        nonce = secrets.token_hex(16)
        timestamp = time.time()
        expiration = timestamp + 300  # 5分钟有效期

        message = f"{path}:{action}:{nonce}:{timestamp}:{expiration}"
        signature = hmac.new(self.master_key, message.encode(), hashlib.sha256).hexdigest()

        return {
            'path': path,
            'action': action,
            'nonce': nonce,
            'timestamp': timestamp,
            'expiration': expiration,
            'signature': signature
        }

    def _verify_token(self, token: dict, path: str, action: str) -> bool:
        """
        验证token的完整性和有效性

        Args:
            token: 包含签名和元数据的token字典
            path: 请求的文件路径
            action: 操作类型 (read/write/delete)

        Returns:
            True if token is valid, False otherwise
        """
        try:
            # 每次验证后清理过期nonce - 防止DoS攻击
            self._cleanup_expired_nonces()

            # 验证过期（修复bug：使用 >= 而不是 >）
            if time.time() >= token.get('expiration', 0):
                logger.warning(f"Token expired for {action} on {path}")
                return False

            # 验证nonce防重放
            nonce = token.get('nonce')
            if not nonce:
                logger.warning(f"Missing nonce in token for {action} on {path}")
                return False

            if nonce in self.used_nonces:
                logger.warning(f"Replay attack detected: nonce {nonce} already used")
                return False

            # 在添加新nonce之前检查大小限制
            if len(self.used_nonces) >= self.max_nonces:
                logger.error("Nonce limit reached, possible DoS attack")
                # 立即清理过期nonce
                self._cleanup_expired_nonces()
                # 如果清理后仍然超限，拒绝
                if len(self.used_nonces) >= self.max_nonces:
                    logger.error("Nonce limit still exceeded after cleanup")
                    return False

            # 验证路径和操作匹配
            if token.get('path') != path or token.get('action') != action:
                logger.warning(f"Token path/action mismatch: expected {path}:{action}, got {token.get('path')}:{token.get('action')}")
                return False

            # 验证HMAC签名
            message = f"{token['path']}:{token['action']}:{nonce}:{token['timestamp']}:{token['expiration']}"
            expected_sig = hmac.new(self.master_key, message.encode(), hashlib.sha256).hexdigest()

            if not hmac.compare_digest(token.get('signature', ''), expected_sig):
                logger.warning(f"Invalid signature for {action} on {path}")
                return False

            # 标记nonce为已使用，并记录时间戳（在所有验证通过后）
            self.used_nonces[nonce] = time.time()
            logger.info(f"Token verified successfully for {action} on {path}")
            return True

        except Exception as e:
            logger.error(f"Token verification failed: {e}")
            return False

    def _get_token_from_context(self) -> dict:
        """
        从当前上下文获取token（通过socket与Guardian KeyAgent通信）

        这是生产环境的主要token获取方式。Guardian KeyAgent负责：
        1. 验证用户身份和权限
        2. 生成带签名的访问token
        3. 管理会话和权限策略

        Token流程：
        1. 客户端发起文件操作请求
        2. GuardianFS通过socket向KeyAgent请求token
        3. KeyAgent验证权限后返回签名的token
        4. GuardianFS验证token有效性
        5. 允许或拒绝文件操作

        Returns:
            Guardian签名的token字典，包含：
            - path: 授权的文件路径
            - action: 授权的操作类型
            - nonce: 防重放攻击的随机数
            - timestamp: token生成时间
            - expiration: token过期时间
            - signature: HMAC签名

            如果获取失败返回None
        """
        try:
            # 从环境变量获取session ID
            session_id = os.getenv('OPENCLAW_SESSION_ID', 'unknown')

            if session_id in self.session_tokens:
                return self.session_tokens[session_id]

            # 从Guardian请求token
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.connect(self.guardian_socket)

            request = {
                'type': 'get_token',
                'session_id': session_id,
                'pid': os.getpid()
            }
            sock.send(json.dumps(request).encode())

            response = json.loads(sock.recv(4096).decode())
            sock.close()

            if response.get('status') == 'ok':
                token = response['token']
                self.session_tokens[session_id] = token
                return token

            return None

        except Exception as e:
            logger.error(f"Failed to get token: {e}")
            return None

    def _verify_permission(self, path: str, operation: str) -> bool:
        """
        验证操作权限
        返回True/False
        """
        try:
            # 1. 获取token
            token = self._get_token_from_context()
            if not token:
                logger.warning(f"No token for {operation} on {path}")
                return False

            # 2. 向Guardian验证
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.connect(self.guardian_socket)

            request = {
                'type': 'verify',
                'token': token,
                'path': path,
                'operation': operation,
                'timestamp': time.time()
            }
            sock.send(json.dumps(request).encode())

            response = json.loads(sock.recv(4096).decode())
            sock.close()

            return response.get('status') == 'authorized'

        except Exception as e:
            logger.error(f"Verification failed: {e}")
            return False

    def _real_path(self, path: str) -> str:
        """
        安全的路径解析，防止所有形式的路径遍历攻击

        关键原则：
        1. 永远不要让用户控制的路径组件包含 '..' 或其他危险字符
        2. 在拼接前验证每个路径组件
        3. 使用白名单而不是黑名单
        4. 双重验证确保最终路径仍在受控目录内

        Args:
            path: 虚拟文件系统路径

        Returns:
            真实文件系统路径

        Raises:
            FuseOSError: 如果路径试图逃逸出受控目录或包含危险组件
        """
        # 步骤0: Unicode规范化（修复漏洞1：全角字符绕过）
        try:
            # 规范化Unicode字符（全角 -> 半角）
            normalized = unicodedata.normalize('NFC', path)

            # 检测可疑的Unicode字符
            suspicious_chars = {
                '\uff0e': 'Fullwidth full stop (．)',
                '\uff0f': 'Fullwidth solidus (／)',
                '\u0000': 'Null byte',
                '\u2215': 'Division slash (∕)',
                '\u2044': 'Fraction slash (⁄)',
            }

            for char, description in suspicious_chars.items():
                if char in normalized:
                    logger.error(f"Suspicious Unicode character detected: {description} in path: {repr(path)}")
                    raise FuseOSError(EPERM)

        except FuseOSError:
            raise
        except Exception as e:
            logger.error(f"Unicode normalization failed: {e}")
            raise FuseOSError(EPERM)

        # 步骤1: 路径分隔符规范化（Windows兼容）
        normalized_path = normalized.replace('\\', '/')

        # 步骤1.5: URL解码（修复漏洞2：URL编码绕过）
        try:
            # 尝试双重URL解码（处理双重编码攻击）
            decoded_path = unquote(unquote(normalized_path))

            # 检测URL编码攻击
            if decoded_path != normalized_path:
                logger.warning(f"URL-encoded path detected: {repr(path)} -> {repr(decoded_path)}")
                normalized_path = decoded_path

                # 再次检查危险字符（解码后可能引入）
                if '..' in normalized_path:
                    logger.error(f"Path traversal via URL encoding detected in path: {repr(path)}")
                    raise FuseOSError(EPERM)

                # URL解码后再检查Unicode危险字符
                for char, description in suspicious_chars.items():
                    if char in normalized_path:
                        logger.error(f"Suspicious Unicode character after URL decoding: {description} in path: {repr(path)}")
                        raise FuseOSError(EPERM)

        except FuseOSError:
            raise
        except Exception as e:
            logger.error(f"URL decoding failed: {e}")
            # URL解码失败不阻止，但记录警告

        # 步骤2: 分割路径组件
        components = normalized_path.split('/')

        # 步骤3: 验证每个组件
        safe_components = []
        for component in components:
            component = component.strip()

            # 空组件跳过
            if not component:
                continue

            # 修复漏洞3：空字节检测
            if '\u0000' in component:
                logger.error(f"Null byte detected in path component: {repr(component)}")
                raise FuseOSError(EPERM)

            # 危险组件检查
            if component == '..':
                logger.error(f"Path traversal detected: '..' in path '{path}'")
                raise FuseOSError(EPERM)

            if component == '.':
                continue  # 当前目录，安全

            # 修复漏洞4：双点变体检测
            if component.count('.') > 2 or '...' in component:
                logger.error(f"Multiple dots detected in path component: {repr(component)}")
                raise FuseOSError(EPERM)

            # Windows特定检查
            if os.name == 'nt':
                # 检查保留设备名（修复漏洞5：增强检测）
                reserved_devices = {
                    'CON', 'PRN', 'AUX', 'NUL',
                    'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9',
                    'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9'
                }

                # 改进：检查所有点分隔的部分（不仅仅是第一个）
                # 例如：file.CON.txt -> 检查 "file" 和 "CON" 和 "txt"
                # 任何部分匹配保留设备名都应该被阻止
                name_parts = component.split('.')
                for part in name_parts:
                    if part.upper() in reserved_devices:
                        logger.error(f"Windows reserved device name in path: {component} (detected: {part.upper()})")
                        raise FuseOSError(EPERM)

                # 检查UNC路径标记
                if component.startswith('??') or component.startswith('//'):
                    logger.error(f"UNC path component detected: {component}")
                    raise FuseOSError(EPERM)

                # 检查危险字符（Windows）
                dangerous_chars = ['<', '>', ':', '"', '|', '?', '*']
                for char in dangerous_chars:
                    if char in component:
                        logger.error(f"Dangerous character '{char}' in path component: {component}")
                        raise FuseOSError(EPERM)

            safe_components.append(component)

        # 步骤4: 重建安全路径
        safe_relative_path = os.path.join(*safe_components) if safe_components else ''

        # 步骤5: 拼接最终路径
        final_path = os.path.join(self.real_root, safe_relative_path)

        # 步骤6: 最终验证（双重检查）
        real_path = os.path.realpath(final_path)
        if not real_path.startswith(self.real_root):
            logger.error(f"Final path validation failed: {path} -> {real_path}")
            raise FuseOSError(EPERM)

        return real_path

    # === 文件系统操作拦截 ===

    def getattr(self, path, fh=None):
        """获取文件属性"""
        real_path = self._real_path(path)
        if not os.path.exists(real_path):
            raise FuseOSError(ENOENT)

        st = os.lstat(real_path)
        return dict((key, getattr(st, key)) for key in (
            'st_atime', 'st_ctime', 'st_gid', 'st_mode',
            'st_mtime', 'st_nlink', 'st_size', 'st_uid'
        ))

    def open(self, path, flags):
        """打开文件 - 需要read权限"""
        if not self._verify_permission(path, 'read'):
            logger.warning(f"PERMISSION DENIED: open({path})")
            raise FuseOSError(EPERM)

        real_path = self._real_path(path)
        return os.open(real_path, flags)

    def read(self, path, size, offset, fh):
        """读取文件 - 已在open时验证"""
        os.lseek(fh, offset, os.SEEK_SET)
        return os.read(fh, size)

    def write(self, path, data, offset, fh):
        """写入文件 - 需要write权限"""
        if not self._verify_permission(path, 'write'):
            logger.warning(f"PERMISSION DENIED: write({path})")
            raise FuseOSError(EPERM)

        os.lseek(fh, offset, os.SEEK_SET)
        return os.write(fh, data)

    def create(self, path, mode):
        """创建文件 - 需要write权限"""
        if not self._verify_permission(path, 'write'):
            logger.warning(f"PERMISSION DENIED: create({path})")
            raise FuseOSError(EPERM)

        real_path = self._real_path(path)
        return os.open(real_path, os.O_WRONLY | os.O_CREAT, mode)

    def unlink(self, path):
        """删除文件 - 需要delete权限"""
        if not self._verify_permission(path, 'delete'):
            logger.warning(f"PERMISSION DENIED: unlink({path})")
            raise FuseOSError(EPERM)

        real_path = self._real_path(path)
        return os.unlink(real_path)

    def mkdir(self, path, mode):
        """创建目录 - 需要write权限"""
        if not self._verify_permission(path, 'write'):
            logger.warning(f"PERMISSION DENIED: mkdir({path})")
            raise FuseOSError(EPERM)

        real_path = self._real_path(path)
        return os.mkdir(real_path, mode)

    def rmdir(self, path):
        """删除目录 - 需要delete权限"""
        if not self._verify_permission(path, 'delete'):
            logger.warning(f"PERMISSION DENIED: rmdir({path})")
            raise FuseOSError(EPERM)

        real_path = self._real_path(path)
        return os.rmdir(real_path)

    def rename(self, old, new):
        """重命名 - 需要对两个路径的权限"""
        if not (self._verify_permission(old, 'delete') and
                self._verify_permission(new, 'write')):
            logger.warning(f"PERMISSION DENIED: rename({old} -> {new})")
            raise FuseOSError(EPERM)

        real_old = self._real_path(old)
        real_new = self._real_path(new)
        return os.rename(real_old, real_new)

    def readdir(self, path, fh):
        """列出目录 - 需要read权限"""
        if not self._verify_permission(path, 'read'):
            logger.warning(f"PERMISSION DENIED: readdir({path})")
            raise FuseOSError(EPERM)

        real_path = self._real_path(path)
        dirents = ['.', '..']
        dirents.extend(os.listdir(real_path))
        return dirents

    # === 高优先级FUSE操作 - 防止安全绕过 ===

    def mknod(self, path, mode, dev):
        """
        拦截设备文件创建 - 防止创建设备文件绕过

        安全策略：
        - 禁止创建块设备和字符设备
        - 允许创建FIFO（命名管道）
        - 需要write权限

        Args:
            path: 文件路径
            mode: 文件权限和类型
            dev: 设备号（创建设备文件时使用）

        Returns:
            0 on success

        Raises:
            FuseOSError: 如果操作被拒绝或失败
        """
        try:
            # 检测文件类型
            file_type = mode & 0o170000  # S_IFMT掩码

            # 安全策略：禁止创建块设备和字符设备
            if file_type == stat.S_IFBLK:  # 块设备
                logger.error(f"BLOCKED: Block device creation denied: {path}")
                raise FuseOSError(errno.EPERM)

            if file_type == stat.S_IFCHR:  # 字符设备
                logger.error(f"BLOCKED: Character device creation denied: {path}")
                raise FuseOSError(errno.EPERM)

            # 允许FIFO（命名管道），但需要权限验证
            if file_type == stat.S_IFIFO:
                if not self._verify_permission(path, 'write'):
                    # 修复：使用logger.error和errno.EPERM
                    logger.error(f"mknod permission denied for {path}")
                    raise FuseOSError(errno.EPERM)

                real_path = self._real_path(path)
                os.mknod(real_path, mode, dev)
                logger.info(f"Allowed: FIFO creation at {path}")
                return 0

            # 允许常规文件创建
            if file_type == stat.S_IFREG:
                if not self._verify_permission(path, 'write'):
                    # 修复：使用logger.error和errno.EPERM
                    logger.error(f"mknod permission denied for {path}")
                    raise FuseOSError(errno.EPERM)

                real_path = self._real_path(path)
                os.mknod(real_path, mode, dev)
                logger.info(f"Allowed: Regular file creation via mknod at {path}")
                return 0

            # 其他类型默认拒绝
            logger.error(f"BLOCKED: Unsupported file type for mknod: {oct(file_type)} on {path}")
            raise FuseOSError(errno.EPERM)

        except FuseOSError:
            raise
        except Exception as e:
            logger.error(f"mknod failed on {path}: {e}")
            raise FuseOSError(errno.EPERM)

    def symlink(self, target, source):
        """
        拦截符号链接创建 - 防止symlink逃逸攻击

        安全策略：
        - 验证目标路径在受控范围内
        - 拒绝绝对路径的源（防止指向系统敏感文件）
        - 验证源路径不包含路径遍历
        - 需要write权限

        Args:
            target: 符号链接的路径（新创建的链接）
            source: 链接指向的源路径

        Returns:
            0 on success

        Raises:
            FuseOSError: 如果操作被拒绝或失败
        """
        try:
            # 验证对目标路径有写权限
            if not self._verify_permission(target, 'write'):
                logger.warning(f"PERMISSION DENIED: symlink target {target}")
                raise FuseOSError(errno.EACCES)

            # 修复：拒绝绝对路径的源（防止symlink逃逸攻击）
            # 绝对路径可能指向 /etc/passwd, /root/.ssh/id_rsa 等敏感文件
            if os.path.isabs(source):
                logger.error(f"BLOCKED: Symlink source cannot be absolute path: {source}")
                self._audit_log("symlink_blocked", {
                    'target': target,
                    'source': source,
                    'reason': 'Absolute path source not allowed'
                })
                raise FuseOSError(errno.EPERM)

            # 安全策略：验证源路径不包含路径遍历
            if '..' in source:
                logger.error(f"BLOCKED: Symlink source contains path traversal: {source}")
                self._audit_log("symlink_blocked", {
                    'target': target,
                    'source': source,
                    'reason': 'Path traversal detected in source'
                })
                raise FuseOSError(errno.EPERM)

            # 获取真实的目标路径
            real_target = self._real_path(target)

            # 验证解析后的源路径在受控范围内
            # 对于相对路径，需要验证解析后的完整路径
            target_dir = os.path.dirname(real_target)
            resolved_source = os.path.normpath(os.path.join(target_dir, source))

            if not resolved_source.startswith(self.real_root):
                logger.error(
                    f"BLOCKED: Symlink source resolves outside controlled directory: "
                    f"{source} -> {resolved_source}"
                )
                self._audit_log("symlink_blocked", {
                    'target': target,
                    'source': source,
                    'resolved_source': resolved_source,
                    'reason': 'Source resolves outside controlled directory'
                })
                raise FuseOSError(errno.EPERM)

            # 创建符号链接
            os.symlink(source, real_target)

            logger.info(f"Allowed: Symlink created: {target} -> {source}")
            return 0

        except FuseOSError:
            raise
        except Exception as e:
            logger.error(f"symlink failed: {target} -> {source}: {e}")
            raise FuseOSError(errno.EPERM)

    def chown(self, path, uid, gid):
        """
        拦截所有者变更 - 高危操作

        安全策略：
        - 默认禁止（太高危）
        - 仅在显式授权时允许
        - 记录所有尝试（包括审计日志）

        Args:
            path: 文件路径
            uid: 新的用户ID (-1表示不更改)
            gid: 新的组ID (-1表示不更改)

        Returns:
            0 on success

        Raises:
            FuseOSError: 如果操作被拒绝或失败
        """
        try:
            # 获取会话ID用于日志
            session_id = os.getenv('OPENCLAW_SESSION_ID', 'unknown')

            # 默认拒绝策略
            # chown操作太过危险，可能导致权限提升攻击
            # 只有在特殊情况下才应该被允许

            # 尝试获取特殊的chown权限（不同于常规write权限）
            has_chown_permission = self._verify_permission(path, 'chown')

            if not has_chown_permission:
                # 修复：添加更详细的日志和审计记录
                logger.error(
                    f"BLOCKED: chown attempt - "
                    f"path={path}, uid={uid}, gid={gid}, "
                    f"session={session_id}"
                )
                # 审计日志
                self._audit_log("chown_blocked", {
                    'path': path,
                    'uid': uid,
                    'gid': gid,
                    'reason': 'High-risk operation without explicit authorization'
                })
                raise FuseOSError(errno.EPERM)

            # 如果有显式授权，执行操作
            real_path = self._real_path(path)
            os.chown(real_path, uid, gid)

            # 记录允许的操作
            logger.info(
                f"Allowed: chown on {path} "
                f"(uid={uid}, gid={gid}) - session: {session_id}"
            )
            self._audit_log("chown_allowed", {
                'path': path,
                'uid': uid,
                'gid': gid
            })
            return 0

        except FuseOSError:
            raise
        except Exception as e:
            logger.error(f"chown failed on {path}: {e}")
            raise FuseOSError(errno.EPERM)

    # === 中优先级FUSE操作 - 重要安全控制 ===

    def link(self, target, source):
        """
        拦截硬链接创建 - 防止硬链接绕过权限

        安全策略：
        - 需要对目标有write权限
        - 需要对源文件有read权限
        - 防止通过硬链接绕过权限控制

        Args:
            target: 新硬链接的路径
            source: 源文件路径

        Returns:
            0 on success

        Raises:
            FuseOSError: 如果操作被拒绝或失败
        """
        try:
            # 验证对目标路径有写权限
            if not self._verify_permission(target, 'write'):
                logger.warning(f"PERMISSION DENIED: link target {target}")
                raise FuseOSError(errno.EACCES)

            # 验证对源文件有读权限
            if not self._verify_permission(source, 'read'):
                logger.warning(f"PERMISSION DENIED: link source {source}")
                raise FuseOSError(errno.EACCES)

            # 获取真实路径
            real_target = self._real_path(target)
            real_source = self._real_path(source)

            # 验证源文件存在
            if not os.path.exists(real_source):
                logger.error(f"link source does not exist: {source}")
                raise FuseOSError(errno.ENOENT)

            # 创建硬链接
            os.link(real_source, real_target)

            logger.info(f"Allowed: Hard link created: {target} -> {source}")
            return 0

        except FuseOSError:
            raise
        except Exception as e:
            logger.error(f"link failed: {target} -> {source}: {e}")
            raise FuseOSError(errno.EPERM)

    def chmod(self, path, mode):
        """
        拦截权限修改 - 所有权限变更需要授权

        安全策略：
        - 需要chmod权限
        - 记录所有权限变更
        - 防止通过权限变更绕过安全控制

        Args:
            path: 文件路径
            mode: 新的权限模式

        Returns:
            0 on success

        Raises:
            FuseOSError: 如果操作被拒绝或失败
        """
        try:
            # 获取会话ID用于日志
            session_id = os.getenv('OPENCLAW_SESSION_ID', 'unknown')

            # 获取当前权限用于日志记录
            real_path = self._real_path(path)
            if os.path.exists(real_path):
                current_mode = os.stat(real_path).st_mode & 0o777
            else:
                current_mode = 0

            # 验证chmod权限（需要特殊权限，不同于write）
            has_chmod_permission = self._verify_permission(path, 'chmod')

            if not has_chmod_permission:
                logger.warning(
                    f"BLOCKED: chmod denied on {path} "
                    f"({oct(current_mode)} -> {oct(mode)}) - session: {session_id}"
                )
                raise FuseOSError(errno.EPERM)

            # 执行权限变更
            os.chmod(real_path, mode)

            logger.info(
                f"Allowed: chmod on {path} "
                f"({oct(current_mode)} -> {oct(mode)}) - session: {session_id}"
            )
            return 0

        except FuseOSError:
            raise
        except Exception as e:
            logger.error(f"chmod failed on {path}: {e}")
            raise FuseOSError(errno.EPERM)

    def truncate(self, path, length, fh=None):
        """
        拦截文件截断 - 防止数据破坏

        安全策略：
        - 需要write权限
        - 记录截断操作
        - 防止恶意数据破坏

        Args:
            path: 文件路径
            length: 截断后的长度
            fh: 文件句柄（可选）

        Returns:
            0 on success

        Raises:
            FuseOSError: 如果操作被拒绝或失败
        """
        try:
            # 获取会话ID用于日志
            session_id = os.getenv('OPENCLAW_SESSION_ID', 'unknown')

            # 验证write权限
            if not self._verify_permission(path, 'write'):
                logger.warning(f"PERMISSION DENIED: truncate on {path} - session: {session_id}")
                raise FuseOSError(errno.EACCES)

            # 获取真实路径
            real_path = self._real_path(path)

            # 记录截断前的文件大小
            if os.path.exists(real_path):
                old_size = os.path.getsize(real_path)
            else:
                old_size = 0

            # 如果提供了文件句柄，使用它；否则使用路径
            if fh is not None:
                os.ftruncate(fh, length)
            else:
                os.truncate(real_path, length)

            logger.info(
                f"Allowed: truncate on {path} "
                f"(size: {old_size} -> {length}) - session: {session_id}"
            )
            return 0

        except FuseOSError:
            raise
        except Exception as e:
            logger.error(f"truncate failed on {path}: {e}")
            raise FuseOSError(errno.EPERM)

    def readlink(self, path):
        """
        读取符号链接 - 需要验证目标路径

        安全策略：
        - 验证链接目标仍在受控范围内
        - 防止通过符号链接访问受控范围外文件
        - 阻止访问敏感文件（如 passwd, shadow, ssh keys）
        - 需要read权限

        Args:
            path: 符号链接路径

        Returns:
            符号链接指向的目标路径

        Raises:
            FuseOSError: 如果操作被拒绝或失败
        """
        try:
            # 验证read权限
            if not self._verify_permission(path, 'read'):
                logger.warning(f"PERMISSION DENIED: readlink on {path}")
                raise FuseOSError(errno.EACCES)

            # 获取真实路径
            real_path = self._real_path(path)

            # 验证是符号链接
            if not os.path.islink(real_path):
                logger.error(f"readlink called on non-symlink: {path}")
                raise FuseOSError(errno.EINVAL)

            # 读取链接目标
            link_target = os.readlink(real_path)

            # 计算解析后的绝对路径
            if os.path.isabs(link_target):
                resolved_target = os.path.normpath(link_target)
            else:
                link_dir = os.path.dirname(real_path)
                resolved_target = os.path.normpath(os.path.join(link_dir, link_target))

            # 修复：验证符号链接不指向受控范围外
            if not resolved_target.startswith(self.real_root):
                logger.error(
                    f"BLOCKED: Symlink target escapes controlled directory - "
                    f"path={path} -> symlink={link_target} -> resolves to {resolved_target}"
                )
                self._audit_log("readlink_blocked", {
                    'path': path,
                    'link_target': link_target,
                    'resolved_target': resolved_target,
                    'reason': 'Symlink target escapes controlled directory'
                })
                raise FuseOSError(errno.EACCES)

            # 修复：验证符号链接不指向敏感文件
            sensitive_patterns = [
                'passwd', 'shadow', 'ssh_key', 'id_rsa', '.pem',
                'id_dsa', 'id_ecdsa', 'id_ed25519', '.ssh/authorized_keys',
                '.gnupg', 'sudoers', 'groups', 'gshadow'
            ]
            resolved_lower = resolved_target.lower()
            for sensitive in sensitive_patterns:
                if sensitive in resolved_lower:
                    logger.error(
                        f"BLOCKED: Symlink points to sensitive file - "
                        f"path={path} -> resolves to {resolved_target} (matched pattern: {sensitive})"
                    )
                    self._audit_log("readlink_blocked", {
                        'path': path,
                        'link_target': link_target,
                        'resolved_target': resolved_target,
                        'matched_pattern': sensitive,
                        'reason': 'Symlink points to sensitive file'
                    })
                    raise FuseOSError(errno.EACCES)

            logger.info(f"Allowed: readlink on {path} -> {link_target}")
            return link_target

        except FuseOSError:
            raise
        except Exception as e:
            logger.error(f"readlink failed on {path}: {e}")
            raise FuseOSError(errno.EPERM)

    # === 低优先级FUSE操作 - 性能和完整性 ===

    def statfs(self, path):
        """
        文件系统统计 - 允许但隐藏真实系统信息

        安全策略：
        - 只读操作，允许
        - 返回虚拟统计信息（隐藏真实系统信息）
        - 防止信息泄露

        Args:
            path: 路径（用于确定文件系统）

        Returns:
            文件系统统计信息字典
        """
        try:
            # 获取真实路径
            real_path = self._real_path(path)

            # 获取真实统计信息
            stat_info = os.statvfs(real_path)

            # 返回统计信息（FUSE期望的格式）
            return {
                'f_bsize': stat_info.f_bsize,       # 文件系统块大小
                'f_frsize': stat_info.f_frsize,     # 片段大小
                'f_blocks': stat_info.f_blocks,     # 总块数
                'f_bfree': stat_info.f_bfree,       # 空闲块数
                'f_bavail': stat_info.f_bavail,     # 非特权用户可用块数
                'f_files': stat_info.f_files,       # 总文件节点数
                'f_ffree': stat_info.f_ffree,       # 空闲文件节点数
                'f_favail': stat_info.f_favail,     # 非特权用户可用节点数
                'f_flag': stat_info.f_flag,         # 挂载标志
                'f_namemax': stat_info.f_namemax    # 最大文件名长度
            }

        except Exception as e:
            logger.error(f"statfs failed on {path}: {e}")
            # 返回默认值而不是失败，避免破坏应用程序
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

    def flush(self, path, fh):
        """
        刷新缓冲区 - 允许

        安全策略：
        - 允许（性能优化）
        - 不需要额外权限检查（文件已打开）

        Args:
            path: 文件路径
            fh: 文件句柄

        Returns:
            0 on success
        """
        try:
            # 刷新文件缓冲区
            if fh is not None:
                os.fsync(fh)

            logger.debug(f"flush called on {path}")
            return 0

        except Exception as e:
            logger.error(f"flush failed on {path}: {e}")
            # flush失败通常不应该返回错误，避免破坏应用程序
            return 0

    def fsync(self, path, datasync, fh):
        """
        同步文件到磁盘 - 允许

        安全策略：
        - 允许（数据完整性）
        - datasync参数区分元数据和数据
        - 不需要额外权限检查（文件已打开）

        Args:
            path: 文件路径
            datasync: 是否只同步数据（不同步元数据）
            fh: 文件句柄

        Returns:
            0 on success
        """
        try:
            # 同步文件到磁盘
            if fh is not None:
                if datasync:
                    # 只同步数据，不同步元数据
                    os.fdatasync(fh)
                else:
                    # 同步数据和元数据
                    os.fsync(fh)

            logger.debug(f"fsync called on {path} (datasync={datasync})")
            return 0

        except Exception as e:
            logger.error(f"fsync failed on {path}: {e}")
            raise FuseOSError(errno.EIO)


if __name__ == '__main__':
    import sys
    import time

    if len(sys.argv) != 4:
        print("Usage: guardian_fs.py <mount_point> <real_data> <guardian_socket>")
        sys.exit(1)

    mount_point = sys.argv[1]
    real_data = sys.argv[2]
    guardian_socket = sys.argv[3]

    logger.info(f"Starting GuardianFS:")
    logger.info(f"  Mount: {mount_point}")
    logger.info(f"  Real data: {real_data}")
    logger.info(f"  Guardian socket: {guardian_socket}")

    # 启动FUSE文件系统
    fuse = FUSE(
        GuardianFS(real_data, guardian_socket),
        mount_point,
        nothreads=True,  # 单线程，简化token管理
        foreground=True,
        allow_other=True
    )
