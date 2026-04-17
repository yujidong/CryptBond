#!/usr/bin/env python3
"""
CryptBond Intent Parser Demo

Demonstrates the rule-based intent parser that extracts resource paths
and operation types from natural language prompts.

Usage:
    # After installing: pip install -e .
    python -m cryptbond.examples.intent_parser_demo
"""

from cryptbond.cli import IntentParser


def demo_intent_parser():
    """Demonstrate Intent Parser capabilities."""
    parser = IntentParser()

    print("=" * 70)
    print("CryptBond Intent Parser Demo")
    print("=" * 70)
    print()

    examples = [
        ("read the file /tmp/data.txt", "read"),
        ("view the document /home/user/report.pdf", "read"),
        ("list files in downloads", "read"),
        ("write to the file /tmp/output.txt", "write"),
        ("create a new file /tmp/newfile.txt", "write"),
        ("delete the file /tmp/old_cache.tmp", "delete"),
        ("organize my downloads folder", "organize"),
        ("move file /tmp/source.txt to /home/user/dest.txt", "move"),
    ]

    for prompt, expected_op in examples:
        result = parser.parse(prompt)
        print(f"  Prompt:   {prompt}")
        if result:
            resource, operation = result[0]
            status = "PASS" if operation == expected_op else "FAIL"
            print(f"  Parsed:   op={operation}, resource={resource}")
            print(f"  Status:   {status}")
        else:
            print(f"  Status:   FAIL (no match)")
        print()

    # Edge cases
    print("-" * 70)
    print("Edge Cases")
    print("-" * 70)
    print()

    edge_cases = [
        ("", "empty string"),
        ("   ", "whitespace only"),
        ("do something", "ambiguous"),
        ("ORGANIZE MY DOWNLOADS FOLDER", "uppercase"),
    ]
    for prompt, description in edge_cases:
        result = parser.parse(prompt)
        print(f"  {description}: '{prompt}' -> {result}")
        print()

    print("=" * 70)
    print("Demo Complete")
    print("=" * 70)


if __name__ == "__main__":
    demo_intent_parser()
