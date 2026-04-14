#!/usr/bin/env python3
"""
Guardian Interceptor - MVP Version
拦截 OpenClaw 的文件操作,通过 Guardian API 进行授权检查

Author: Guardian Integration Team
Version: Sprint 2 MVP
"""

import requests
from datetime import datetime
from typing import Dict, Optional
import json


class GuardianInterceptor:
    """
    Guardian 中间件, 拦截 OpenClaw 的文件操作
    MVP 版本: 专注核心授权流程
    """

    def __init__(self, guardian_api_url: str = "http://localhost:8000"):
        """
        初始化 Guardian Interceptor

        Args:
            guardian_api_url: Guardian API 服务器地址
        """
        self.guardian_api_url = guardian_api_url.rstrip('/')
        self.session_cache: Dict[str, bool] = {}
        print(f"[GuardianInterceptor] Initialized with API: {self.guardian_api_url}")

    def check_authorization(
        self,
        resource: str,
        operation: str,
        session_id: str,
        user_prompt: str
    ) -> bool:
        """
        检查是否已授权

        Args:
            resource: 资源路径
            operation: 操作类型 (read, write, delete)
            session_id: 会话 ID
            user_prompt: 用户原始提示

        Returns:
            bool: 是否已授权
        """
        # 1. 检查缓存
        cache_key = f"{session_id}:{operation}:{resource}"
        if cache_key in self.session_cache:
            print(f"[GuardianInterceptor] Cache hit for {cache_key}")
            return True

        # 2. 调用 Guardian API 检查授权
        try:
            response = requests.get(
                f"{self.guardian_api_url}/authorizations",
                params={
                    "session_id": session_id,
                    "resource": resource,
                    "operation": operation
                },
                timeout=5
            )

            if response.status_code == 200:
                auth_data = response.json()
                if auth_data.get("authorized"):
                    # 缓存授权
                    self.session_cache[cache_key] = True
                    print(f"[GuardianInterceptor] Authorization found and cached for {cache_key}")
                    return True
            else:
                print(f"[GuardianInterceptor] Authorization check failed: {response.status_code}")

        except requests.exceptions.RequestException as e:
            print(f"[GuardianInterceptor] API request error: {e}")

        return False

    def request_authorization(
        self,
        resource: str,
        operation: str,
        session_id: str,
        user_prompt: str
    ) -> dict:
        """
        请求用户授权

        Args:
            resource: 资源路径
            operation: 操作类型
            session_id: 会话 ID
            user_prompt: 用户原始提示

        Returns:
            dict: 授权结果
        """
        try:
            response = requests.post(
                f"{self.guardian_api_url}/authorize",
                json={
                    "resource": resource,
                    "operation": operation,
                    "session_id": session_id,
                    "user_prompt": user_prompt,
                    "risk_level": self._assess_risk(resource, operation)
                },
                timeout=5
            )

            if response.status_code in [200, 201]:  # Accept both 200 and 201
                result = response.json()
                print(f"[GuardianInterceptor] Authorization request result: {result.get('authorized')}")
                return result
            else:
                print(f"[GuardianInterceptor] Authorization request failed: {response.status_code}")
                return {"authorized": False, "error": f"HTTP {response.status_code}"}

        except requests.exceptions.RequestException as e:
            print(f"[GuardianInterceptor] Authorization request error: {e}")
            return {"authorized": False, "error": str(e)}

    def log_audit(
        self,
        resource: str,
        operation: str,
        session_id: str,
        decision: str,
        reason: str = ""
    ):
        """
        记录审计日志

        Args:
            resource: 资源路径
            operation: 操作类型
            session_id: 会话 ID
            decision: 决策 (allowed, denied)
            reason: 原因说明
        """
        try:
            response = requests.post(
                f"{self.guardian_api_url}/audit",
                json={
                    "timestamp": datetime.utcnow().isoformat(),
                    "operation": operation,
                    "resource": resource,
                    "session_id": session_id,
                    "decision": decision,
                    "reason": reason,
                    "user_prompt": "",  # MVP: Add default
                    "risk_level": self._assess_risk(resource, operation)  # Add risk level
                },
                timeout=5
            )

            if response.status_code in [200, 201]:
                print(f"[GuardianInterceptor] Audit logged: {operation} on {resource} - {decision}")
            else:
                print(f"[GuardianInterceptor] Audit logging failed: {response.status_code}")
                # Log the error response for debugging
                try:
                    error_detail = response.json()
                    print(f"[GuardianInterceptor] Error detail: {error_detail}")
                except:
                    pass

        except requests.exceptions.RequestException as e:
            print(f"[GuardianInterceptor] Audit logging error: {e}")

    def _assess_risk(self, resource: str, operation: str) -> str:
        """
        评估风险等级

        Args:
            resource: 资源路径
            operation: 操作类型

        Returns:
            str: 风险等级 (low, medium, high, critical)
        """
        if operation == "delete":
            return "critical"
        elif operation == "write":
            return "high"
        elif "/etc/" in resource or "/root/" in resource or "C:\\Windows\\" in resource:
            return "high"
        elif ".env" in resource or "credentials" in resource or "password" in resource.lower():
            return "high"
        else:
            return "low"

    def read_file_with_guard(
        self,
        path: str,
        session_id: str,
        user_prompt: str
    ) -> str:
        """
        通过 Guardian 读取文件

        Args:
            path: 文件路径
            session_id: 会话 ID
            user_prompt: 用户原始提示

        Returns:
            str: 文件内容

        Raises:
            PermissionError: 当操作被拒绝时
        """
        print(f"[GuardianInterceptor] Reading file: {path}")

        # 检查是否已授权
        if self.check_authorization(path, "read", session_id, user_prompt):
            self.log_audit(path, "read", session_id, "allowed", "Pre-authorized")
            return self._execute_read(path)
        else:
            # 请求授权
            auth_result = self.request_authorization(path, "read", session_id, user_prompt)
            if auth_result.get("authorized"):
                self.log_audit(path, "read", session_id, "allowed", "User authorized")
                return self._execute_read(path)
            else:
                self.log_audit(path, "read", session_id, "denied", "User denied")
                raise PermissionError(f"Read operation denied for {path}")

    def write_file_with_guard(
        self,
        path: str,
        content: str,
        session_id: str,
        user_prompt: str
    ) -> bool:
        """
        通过 Guardian 写入文件

        Args:
            path: 文件路径
            content: 文件内容
            session_id: 会话 ID
            user_prompt: 用户原始提示

        Returns:
            bool: 是否成功

        Raises:
            PermissionError: 当操作被拒绝时
        """
        print(f"[GuardianInterceptor] Writing file: {path}")

        # 检查是否已授权
        if self.check_authorization(path, "write", session_id, user_prompt):
            self.log_audit(path, "write", session_id, "allowed", "Pre-authorized")
            return self._execute_write(path, content)
        else:
            # 请求授权
            auth_result = self.request_authorization(path, "write", session_id, user_prompt)
            if auth_result.get("authorized"):
                self.log_audit(path, "write", session_id, "allowed", "User authorized")
                return self._execute_write(path, content)
            else:
                self.log_audit(path, "write", session_id, "denied", "User denied")
                raise PermissionError(f"Write operation denied for {path}")

    def _execute_read(self, path: str) -> str:
        """
        实际执行文件读取

        Args:
            path: 文件路径

        Returns:
            str: 文件内容
        """
        try:
            with open(path, 'r', encoding='utf-8') as f:
                content = f.read()
                print(f"[GuardianInterceptor] Successfully read {len(content)} bytes from {path}")
                return content
        except Exception as e:
            print(f"[GuardianInterceptor] Read error: {e}")
            raise

    def _execute_write(self, path: str, content: str) -> bool:
        """
        实际执行文件写入

        Args:
            path: 文件路径
            content: 文件内容

        Returns:
            bool: 是否成功
        """
        try:
            with open(path, 'w', encoding='utf-8') as f:
                f.write(content)
                print(f"[GuardianInterceptor] Successfully wrote {len(content)} bytes to {path}")
                return True
        except Exception as e:
            print(f"[GuardianInterceptor] Write error: {e}")
            raise

    def clear_cache(self):
        """清除授权缓存"""
        self.session_cache.clear()
        print("[GuardianInterceptor] Cache cleared")


# 装饰器版本 - 用于函数拦截
def guardian_protected(operation: str, resource_param: str = "path"):
    """
    装饰器: 为函数添加 Guardian 保护

    Args:
        operation: 操作类型
        resource_param: 资源参数名

    Usage:
        @guardian_protected("read", "path")
        def read_file(path: str, session_id: str, user_prompt: str):
            ...
    """
    def decorator(func):
        def wrapper(*args, **kwargs):
            # MVP: 简化实现,直接调用原函数
            # 完整版本应该提取参数并调用 Guardian API
            print(f"[guardian_protected] Protecting {func.__name__} for {operation}")
            return func(*args, **kwargs)
        return wrapper
    return decorator


if __name__ == "__main__":
    # 测试代码
    print("=" * 60)
    print("Guardian Interceptor - MVP Test")
    print("=" * 60)

    interceptor = GuardianInterceptor("http://localhost:8000")

    # 测试风险评估
    print("\n[TEST] Risk Assessment:")
    print(f"  delete file.txt -> {interceptor._assess_risk('file.txt', 'delete')}")
    print(f"  write /etc/passwd -> {interceptor._assess_risk('/etc/passwd', 'write')}")
    print(f"  read /home/user/file.txt -> {interceptor._assess_risk('/home/user/file.txt', 'read')}")
    print(f"  read .env -> {interceptor._assess_risk('.env', 'read')}")

    print("\n[TEST] Interceptor initialized successfully!")
