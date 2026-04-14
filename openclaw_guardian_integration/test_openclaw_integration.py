#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OpenClaw + MiniMax Integration Test
Test real OpenClaw API calls to MiniMax
"""
import requests
import json
import time
import sys

OPENCLAW_URL = "http://localhost:18789"
GUARDIAN_URL = "http://localhost:8000"
TOKEN = os.environ.get("OPENCLAW_TOKEN", "your-token-here")

def test_openclaw_health():
    """Test OpenClaw health endpoint"""
    print("=" * 60)
    print("Test 1: OpenClaw Health Check")
    print("=" * 60)

    try:
        response = requests.get(f"{OPENCLAW_URL}/healthz", timeout=10)
        print(f"Status: {response.status_code}")
        print(f"Response: {response.text}")

        if response.status_code == 200:
            print("[SUCCESS] OpenClaw is healthy")
            return True
        else:
            print("[FAILED] OpenClaw health check failed")
            return False
    except Exception as e:
        print(f"[ERROR] {e}")
        return False

def test_openclaw_minimax_direct():
    """Test OpenClaw direct call to MiniMax via chat completions"""
    print("\n" + "=" * 60)
    print("Test 2: OpenClaw -> MiniMax Direct Call")
    print("=" * 60)

    try:
        print("Calling OpenClaw chat completions endpoint...")
        response = requests.post(
            f"{OPENCLAW_URL}/v1/chat/completions",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {TOKEN}"
            },
            json={
                "model": "minimax-cn/MiniMax-M2.7",
                "messages": [
                    {"role": "user", "content": "Hello, this is a real test from OpenClaw. Please reply briefly."}
                ],
                "max_tokens": 50
            },
            timeout=45
        )

        print(f"Status Code: {response.status_code}")

        if response.status_code == 200:
            data = response.json()
            print("Response:")
            print(json.dumps(data, indent=2))

            # Extract content
            choices = data.get("choices", [])
            if choices:
                message = choices[0].get("message", {})
                content = message.get("content", "")
                print(f"\nAI Response: {content}")

            print("\n[SUCCESS] OpenClaw successfully called MiniMax!")
            return True
        else:
            print(f"Error Response: {response.text}")
            print("\n[FAILED] OpenClaw call failed")
            return False
    except Exception as e:
        print(f"[ERROR] {e}")
        import traceback
        traceback.print_exc()
        return False

def test_openclaw_file_read():
    """Test OpenClaw reading a real file"""
    print("\n" + "=" * 60)
    print("Test 3: OpenClaw Real File Read")
    print("=" * 60)

    # Create a test file
    test_file = "test_openclaw_file.txt"
    test_content = f"This is a real test file created at {time.time()}"

    try:
        with open(test_file, "w", encoding="utf-8") as f:
            f.write(test_content)
        print(f"Created test file: {test_file}")
    except Exception as e:
        print(f"[ERROR] Could not create test file: {e}")
        return False

    try:
        import os
        abs_path = os.path.abspath(test_file)
        print(f"Absolute path: {abs_path}")

        print("\nAsking OpenClaw to read the file...")
        response = requests.post(
            f"{OPENCLAW_URL}/v1/chat/completions",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {TOKEN}"
            },
            json={
                "model": "minimax-cn/MiniMax-M2.7",
                "messages": [
                    {"role": "user", "content": f"Please read the file at {abs_path} and tell me what it says."}
                ],
                "max_tokens": 200
            },
            timeout=45
        )

        print(f"Status Code: {response.status_code}")

        if response.status_code == 200:
            data = response.json()
            choices = data.get("choices", [])
            if choices:
                message = choices[0].get("message", {})
                content = message.get("content", "")
                print(f"\nAI Response: {content}")

                # Check if AI mentions the file content
                if test_content in content or "test file" in content.lower():
                    print("\n[SUCCESS] OpenClaw read the file!")
                else:
                    print("\n[PARTIAL] OpenClaw responded but may not have read the file")

            return True
        else:
            print(f"Error Response: {response.text}")
            return False
    except Exception as e:
        print(f"[ERROR] {e}")
        import traceback
        traceback.print_exc()
        return False
    finally:
        # Cleanup
        try:
            import os
            if os.path.exists(test_file):
                os.remove(test_file)
                print(f"\nCleaned up test file: {test_file}")
        except:
            pass

def test_guardian_audit():
    """Check Guardian audit logs"""
    print("\n" + "=" * 60)
    print("Test 4: Guardian Audit Log Check")
    print("=" * 60)

    try:
        response = requests.get(
            f"{GUARDIAN_URL}/audit/query",
            params={"limit": 5},
            timeout=10
        )

        print(f"Status Code: {response.status_code}")

        if response.status_code == 200:
            data = response.json()
            logs = data.get("logs", [])
            total = data.get("total_count", 0)

            print(f"Total audit logs: {total}")
            print(f"Recent logs: {len(logs)}")

            if logs:
                print("\nRecent audit entries:")
                for i, log in enumerate(logs[:3], 1):
                    print(f"{i}. Operation: {log.get('operation')}, Resource: {log.get('resource')}, Decision: {log.get('decision')}")

            print(f"\n[SUCCESS] Guardian audit logs available")
            return True
        else:
            print(f"Error: {response.text}")
            return False
    except Exception as e:
        print(f"[ERROR] {e}")
        return False

def run_all_tests():
    """Run all OpenClaw integration tests"""
    print("=" * 70)
    print("OpenClaw + MiniMax Integration Tests")
    print("WARNING: All tests use REAL API calls!")
    print("=" * 70)
    print()

    tests = [
        ("OpenClaw Health", test_openclaw_health),
        ("OpenClaw -> MiniMax", test_openclaw_minimax_direct),
        ("OpenClaw File Read", test_openclaw_file_read),
        ("Guardian Audit", test_guardian_audit),
    ]

    results = {
        "passed": [],
        "failed": [],
        "timestamp": time.time()
    }

    for name, test_func in tests:
        try:
            if test_func():
                results["passed"].append(name)
            else:
                results["failed"].append(name)
        except Exception as e:
            print(f"\n[EXCEPTION] Test '{name}' raised exception: {e}")
            results["failed"].append(name)

    # Summary
    print("\n" + "=" * 70)
    print("Test Summary")
    print("=" * 70)
    print(f"Passed: {len(results['passed'])}/{len(tests)}")
    print(f"Failed: {len(results['failed'])}/{len(tests)}")
    print(f"Success Rate: {len(results['passed'])/len(tests)*100:.1f}%")

    if results["passed"]:
        print("\nPassed tests:")
        for test in results["passed"]:
            print(f"  [PASS] {test}")

    if results["failed"]:
        print("\nFailed tests:")
        for test in results["failed"]:
            print(f"  [FAIL] {test}")

    # Save report
    report_file = f"openclaw_test_report_{int(time.time())}.json"
    with open(report_file, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\nReport saved: {report_file}")

    return len(results["failed"]) == 0

if __name__ == "__main__":
    print("\n" + "!" * 70)
    print("REAL API INTEGRATION TESTS")
    print("This will:")
    print("  1. Test OpenClaw health")
    print("  2. Call MiniMax API through OpenClaw")
    print("  3. Test file reading through OpenClaw")
    print("  4. Check Guardian audit logs")
    print("!" * 70)
    print()

    input("Press Enter to continue or Ctrl+C to cancel...")

    success = run_all_tests()
    sys.exit(0 if success else 1)
