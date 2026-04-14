#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sprint 4: OpenClaw API 验证和集成测试
基于研究报告的正确 API 调用方式
"""
import requests
import json
import time
import sys
import os

# 配置
OPENCLAW_URL = "http://localhost:18789"
GUARDIAN_URL = "http://localhost:8000"
TOKEN = os.environ.get("OPENCLAW_TOKEN", "your-token-here")

# 测试结果
results = {"passed": [], "failed": [], "total": 0}

def test_openclaw_health():
    """测试 OpenClaw 健康检查"""
    print("\n" + "="*60)
    print("Test 1: OpenClaw Health Check")
    print("="*60)

    try:
        response = requests.get(f"{OPENCLAW_URL}/healthz", timeout=10)
        print(f"Status: {response.status_code}")
        print(f"Response: {response.text}")

        if response.status_code == 200 and "ok" in response.text.lower():
            print("[SUCCESS] OpenClaw is healthy")
            results["passed"].append("OpenClaw Health")
            return True
        else:
            print("[FAILED] OpenClaw health check failed")
            results["failed"].append("OpenClaw Health")
            return False
    except Exception as e:
        print(f"[ERROR] {e}")
        results["failed"].append("OpenClaw Health")
        return False

def test_openclaw_chat_completions():
    """测试 OpenClaw Chat Completions API"""
    print("\n" + "="*60)
    print("Test 2: OpenClaw Chat Completions API")
    print("="*60)

    try:
        print("Calling OpenClaw /v1/chat/completions...")
        response = requests.post(
            f"{OPENCLAW_URL}/v1/chat/completions",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {TOKEN}"
            },
            json={
                "model": "minimax-cn/MiniMax-M2.7",
                "messages": [
                    {"role": "user", "content": "Hello, this is a test from Sprint 4. Please reply briefly."}
                ],
                "max_tokens": 100
            },
            timeout=45
        )

        print(f"Status: {response.status_code}")

        if response.status_code == 200:
            data = response.json()
            print("Response received!")
            print(f"Preview: {str(data)[:300]}...")

            # 检查响应格式
            choices = data.get("choices", [])
            if choices:
                message = choices[0].get("message", {})
                content = message.get("content", "")
                print(f"\nAI Response: {content[:200]}...")

            print("\n[SUCCESS] OpenClaw Chat Completions API works!")
            results["passed"].append("Chat Completions")
            return True
        else:
            print(f"Error Response: {response.text[:200]}")
            print("\n[FAILED] Chat Completions API failed")
            results["failed"].append("Chat Completions")
            return False
    except Exception as e:
        print(f"[ERROR] {e}")
        import traceback
        traceback.print_exc()
        results["failed"].append("Chat Completions")
        return False

def test_openclaw_file_operation():
    """测试 OpenClaw 文件操作"""
    print("\n" + "="*60)
    print("Test 3: OpenClaw File Operation")
    print("="*60)

    # 创建测试文件
    test_file = "sprint4_test_file.txt"
    test_content = f"Sprint 4 test file created at {time.time()}"

    try:
        with open(test_file, "w") as f:
            f.write(test_content)
        print(f"Test file created: {test_file}")
    except Exception as e:
        print(f"[ERROR] Could not create test file: {e}")
        results["failed"].append("File Operation")
        return False

    try:
        abs_path = os.path.abspath(test_file)
        print(f"Asking OpenClaw to read: {abs_path}")

        response = requests.post(
            f"{OPENCLAW_URL}/v1/chat/completions",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {TOKEN}"
            },
            json={
                "model": "minimax-cn/MiniMax-M2.7",
                "messages": [
                    {"role": "user", "content": f"Please read the file at {abs_path} and tell me what it contains."}
                ],
                "max_tokens": 200
            },
            timeout=45
        )

        if response.status_code == 200:
            data = response.json()
            choices = data.get("choices", [])
            if choices:
                message = choices[0].get("message", {})
                content = message.get("content", "")
                print(f"\nAI Response: {content[:200]}...")

            print("\n[SUCCESS] OpenClaw processed file operation request")
            results["passed"].append("File Operation")
            return True
        else:
            print(f"[FAILED] File operation failed: {response.status_code}")
            results["failed"].append("File Operation")
            return False
    except Exception as e:
        print(f"[ERROR] {e}")
        results["failed"].append("File Operation")
        return False
    finally:
        # Clean up
        try:
            if os.path.exists(test_file):
                os.remove(test_file)
        except:
            pass

def test_guardian_integration():
    """测试 Guardian 集成"""
    print("\n" + "="*60)
    print("Test 4: Guardian Integration Check")
    print("="*60)

    try:
        # 测试 Guardian 健康检查
        response = requests.get(f"{GUARDIAN_URL}/health", timeout=10)

        if response.status_code == 200:
            print("[SUCCESS] Guardian is running")
        else:
            print(f"[WARNING] Guardian health check returned: {response.status_code}")
    except Exception as e:
        print(f"[INFO] Guardian not running: {e}")
        print("[INFO] This is expected if Guardian hasn't been started")
        results["failed"].append("Guardian Integration")
        return False

    # 测试 Guardian 审计日志
    try:
        response = requests.get(
            f"{GUARDIAN_URL}/audit/query",
            params={"limit": 5},
            timeout=10
        )

        if response.status_code == 200:
            data = response.json()
            logs = data.get("logs", [])
            print(f"Guardian has {len(logs)} audit logs")

            if len(logs) > 0:
                print("Recent audit logs:")
                for log in logs[:3]:
                    print(f"  - {log.get('operation')}: {log.get('resource')}")

            print("\n[SUCCESS] Guardian integration working")
            results["passed"].append("Guardian Integration")
            return True
        else:
            print(f"[FAILED] Guardian audit query failed: {response.status_code}")
            results["failed"].append("Guardian Integration")
            return False
    except Exception as e:
        print(f"[ERROR] {e}")
        results["failed"].append("Guardian Integration")
        return False

def run_sprint4_tests():
    """运行 Sprint 4 所有测试"""
    print("="*70)
    print("Sprint 4: OpenClaw API Validation and Integration Tests")
    print("="*70)
    print()

    tests = [
        ("OpenClaw Health", test_openclaw_health),
        ("Chat Completions", test_openclaw_chat_completions),
        ("File Operation", test_openclaw_file_operation),
        ("Guardian Integration", test_guardian_integration),
    ]

    results["total"] = len(tests)

    for name, test_func in tests:
        try:
            test_func()
        except Exception as e:
            print(f"\n[EXCEPTION] Test '{name}' raised exception: {e}")
            results["failed"].append(name)

    # Summary
    print("\n" + "="*70)
    print("Sprint 4 Test Summary")
    print("="*70)
    print(f"Total Tests: {results['total']}")
    print(f"Passed: {len(results['passed'])}")
    print(f"Failed: {len(results['failed'])}")
    print(f"Success Rate: {len(results['passed'])/results['total']*100:.1f}%")
    print("="*70)

    # Show results
    if results["passed"]:
        print("\nPassed tests:")
        for test in results["passed"]:
            print(f"  [PASS] {test}")

    if results["failed"]:
        print("\nFailed tests:")
        for test in results["failed"]:
            print(f"  [FAIL] {test}")

    # Save report
    report = {
        "timestamp": time.time(),
        "results": results,
        "summary": {
            "total": results["total"],
            "passed": len(results["passed"]),
            "failed": len(results["failed"]),
            "success_rate": f"{len(results['passed'])/results['total']*100:.1f}%"
        }
    }

    report_file = f"sprint4_test_report_{int(time.time())}.json"
    with open(report_file, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\nReport saved: {report_file}")

    return len(results["failed"]) == 0

if __name__ == "__main__":
    print("\n" + "!"*70)
    print("Sprint 4: OpenClaw API Validation")
    print("Based on comprehensive API architecture research")
    print("!"*70)
    print()

    success = run_sprint4_tests()

    print("\n" + "="*70)
    if success:
        print("SPRINT 4 VALIDATION SUCCESSFUL!")
        print("OpenClaw API works correctly")
    else:
        print("SPRINT 4 VALIDATION PARTIAL")
        print("Some tests need attention")
    print("="*70)

    sys.exit(0 if success else 1)
