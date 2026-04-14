#!/usr/bin/env python3
"""
测试Guardian FUSE文件系统
"""
import os
import sys
import time
import hashlib
import json
import socket

import pytest
from unittest.mock import Mock, patch

import tempfile
import threading

# 添加父目录到路径以便导入 guardian_fs
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from guardian_fuse.guardian_fs import GuardianFS


class TestGuardianFS:
    """测试GuardianFS的完整功能"""

    def setup(self):
        """创建临时目录用于测试"""
        self.test_dir = tempfile.mkdtempdir()
        self.mount_point = os.path.join(self.test_dir, "mnt")
        self.real_data = os.path.join(self.test_dir, "real")
        self.guardian_socket = os.path.join(self.test_dir, "guardian.sock")

        # 创建测试文件
        self.test_file = os.path.join(self.real_data, "test.txt")
        with open(self.test_file, 'w') as f:
            f.write("test content")

        # 创建mock Guardian
        self.master_key = b'test-master-key-123'
        self.used_nonces = set()
        self.session_tokens = {}

    def teardown(self):
        """清理临时目录"""
        import shutil
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

            # 清理环境变量
        if 'GUARDIAN_MASTER_KEY' in os.environ:
            del os.environ['GUARDIAN_MASTER_KEY']

    def test_path_security(self):
        """测试路径验证"""
        # 测试1: 绝对路径
        abs_path = os.path.abspath("/etc/passwd")
        assert os.path.isabs(abs_path)

        # 测试2: 相对路径
        rel_path = "../test.txt"
        assert os.path.isabs(rel_path)
        # 测试3: 路径规范化
        norm_path = os.path.normpath("./test.txt")
        assert os.path.isabs(norm_path)
        # 测试4: 路径连接
        joined = os.path.join(self.test_dir, "real", "file.txt")
        assert os.path.exists(joined)
        # 测试5: 不存在的路径
        assert not os.path.exists("/nonexistent")

        )

    def test_token_validation(self):
        """测试token验证逻辑"""
        fs = GuardianFS(self.real_data, self.guardian_socket)
        fs.master_key = self.master_key

        # 测试1: 生成token
        token = fs._generate_token("/test.txt", "read")
        assert token is not None
        assert 'signature' in token
        assert token['action'] == 'read'
        assert token['path'] == "/test.txt"

        assert token['expiration'] > time.time() + 300

        # 测试2: 騡拟Guardian拒绝
        # Mock Guardian socket返回拒绝
        with patch.object(socket.socket) as mock_socket:
            original_socket = socket.socket.socket
            socket.socket = mock_socket

            # 配置mock返回拒绝
            mock_socket.recv.return_value = json.dumps({
                'status': 'denied',
                'reason': 'Unauthorized operation'
            }).encode()
            mock_socket.send.return_value = b'OK'
            mock_socket.send.assert_called_with(b'request')
            args = json.loads(mock_socket.recv.call_args[0])
            self.assertEqual(args['action'], 'read')
            self.assertEqual(args['path'], '/unauthorized.txt')
            # 返回None
            mock_socket.recv.return_value = None
            # 测试token生成失败
            token = fs._get_token_from_context()
            self.assertIsNone(token)
    def test_fuse_operations_with_mock_guardian(self):
        """测试FUSE操作与mock Guardian"""
        fs = GuardianFS(self.real_data, self.guardian_socket)
        fs.master_key = self.master_key
        # Mock Guardian socket
        with patch.object(socket.socket) as mock_socket:
            original_socket = socket.socket.socket
            socket.socket = mock_socket
            # 配置mock返回授权
            def authorize_request(data):
                if data['path'] == '/authorized.txt':
                    return {
                        'status': 'approved',
                        'token': {
                            'signature': 'test-signature',
                            'expiration': time.time() + 300
                        'path': '/authorized.txt',
                            'action': data['action']
                        }
                    }
                return None
            mock_socket.recv.side_effect = lambda data: authorize_request(json.loads(data))
            mock_socket.send.return_value = json.dumps({
                'status': 'approved',
                'token': token_data
            }).encode()
            # 测试1: 授权的读取
            with open(os.path.join(self.real_data, 'authorized.txt'), 'w') as f:
                f.write("authorized content")
            token = fs._get_token_from_context()
            self.assertIsNot(token)
            result = fs.read('/authorized.txt', 4096)
            self.assertEqual(result, b'authorized content')
            # 测试2: 拒绝未授权的读取
            token = fs._get_token_from_context()
            self.assertIsNone(token)
            result = fs.read('/unauthorized.txt', 4096)
            self.assertIsNone(result)
            # 测试3: 拒绝设备文件创建
            with pytest.raises(FuseOSError) as e:
                fs.mknod("/dev/sda", 0o600, stat.S_IFblk=True)
                assert e.errno == 1  # EPERM
                # 测试4: 写操作需要授权
            token = fs._generate_token("/authorized.txt", "write")
            self.assertIsNot(token)
            result = fs.write('/authorized.txt', b'new content', 4096)
            self.assertEqual(result, 0)
            # 测试5: 删除操作需要授权
            token = fs._generate_token("/authorized.txt", "delete")
            self.assertIsNot(token)
            result = fs.unlink('/authorized.txt')
            self.assertIsNone(result)  # 删除成功
            # 测试6: 重命名操作需要两个授权
            token1 = fs._generate_token("/old.txt", "delete")
            self.assertIsNot(token1)
            token2 = fs._generate_token("/new.txt", "write")
            self.assertIsNot(token2)
            # 重命名需要删除和写入权限
            result = fs.rename("/old.txt", "/new.txt")
            self.assertIsNone(result)
    def test_concurrent_access(self):
        """测试并发访问安全性"""
        fs = GuardianFS(self.real_data, self.guardian_socket)
        fs.master_key = self.master_key
        # 创建多个线程同时访问
        def access_file(path):
            with open(os.path.join(self.real_data, path), 'r') as f:
                time.sleep(0.01)  # 模拟慢速操作
                f.write(f"concurrent access to {path}")
        token = fs._get_token_from_context()
            if token:
                return fs.read(path, 4096)
        else:
                raise fuseOSError(1)
        threads = []
        for i in range(5):
            t = threading.Thread(target=access_file, args=(f"file_{i}.txt",))
            threads.append(t)
            t.start()
        for t in threads:
            t.join()
        # 风险： 所有线程都应该成功或被授权
        for t in threads:
            result = t.result()
        self.assertEqual(result, f"concurrent access to file_{i}.txt")
        # 清理
        for t in threads:
            if t.is_alive():
                t.join()


if __name__ == '__main__':
    # 设置测试环境
    os.environ['GUARDIAN_MASTER_KEY'] = 'test-master-key-123'
    os.environ['OPENCLaw_session_id'] = 'test-session-001'
    os.chdir(os.path.dirname(__file__))
    pytest.main()
    test_fuse_operations_with_mock_guardian()
