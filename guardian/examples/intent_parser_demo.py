#!/usr/bin/env python3
"""
CryptBond CLI - Intent Parser Demo

Demonstrates the capabilities of the Intent Parser for extracting
resources and operations from natural language prompts.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from guardian.cli import IntentParser


def demo_intent_parser():
    """Demonstrate Intent Parser capabilities."""
    parser = IntentParser()

    print("=" * 70)
    print("CryptBond Intent Parser Demo")
    print("=" * 70)
    print()

    # Example prompts to test
    examples = [
        # Read operations
        ("read the file /tmp/data.txt", "read"),
        ("view the document /home/user/report.pdf", "read"),
        ("list files in downloads", "read"),
        ("show me what's in documents", "read"),
        ("open the config file /etc/nginx/nginx.conf", "read"),

        # Write operations
        ("write to the file /tmp/output.txt", "write"),
        ("save the data to ~/backup.tar.gz", "write"),
        ("create a new file /tmp/newfile.txt", "write"),
        ("update the configuration file settings.json", "write"),

        # Delete operations
        ("delete the file /tmp/old_cache.tmp", "delete"),
        ("remove file /home/user/unwanted.log", "delete"),
        ("erase the temporary file /tmp/temp.txt", "delete"),

        # Organize operations
        ("organize my downloads folder", "organize"),
        ("sort my documents", "organize"),
        ("arrange the pictures folder", "organize"),
        ("tidy up desktop", "organize"),
        ("clean up my music folder", "organize"),

        # Move operations
        ("move file /tmp/source.txt to /home/user/dest.txt", "move"),
        ("transfer /data/old to /backup/new", "move"),
        ("relocate file ~/Downloads/file.zip to ~/Documents", "move"),
    ]

    # Test each example
    for prompt, expected_op in examples:
        result = parser.parse(prompt)
        print(f"Prompt:     {prompt}")
        print(f"Expected:   {expected_op}")

        if result:
            resource, operation = result[0]
            print(f"Parsed:     operation=\"{operation}\", resource=\"{resource}\"")
            status = "[PASS]" if operation == expected_op else "[FAIL]"
            print(f"Status:     {status}")
        else:
            print("Parsed:     (no match)")
            print("Status:     [FAIL]")

        print()

    # Test edge cases
    print("-" * 70)
    print("Edge Cases")
    print("-" * 70)
    print()

    edge_cases = [
        ("", "empty string"),
        ("   ", "whitespace only"),
        ("do something", "ambiguous prompt"),
        ("read /home/user/projects", "path with common folder name"),
        ("ORGANIZE MY DOWNLOADS FOLDER", "uppercase prompt"),
        ("ReAd ThE fIlE /tmp/test.txt", "mixed case"),
    ]

    for prompt, description in edge_cases:
        result = parser.parse(prompt)
        print(f"Description: {description}")
        print(f"Prompt:      '{prompt}'")
        print(f"Result:      {result}")
        print()

    # Show available operations
    print("-" * 70)
    print("Available Operations and Keywords")
    print("-" * 70)
    print()

    operations = ["read", "write", "delete", "organize", "move"]
    for op in operations:
        keywords = parser.get_operation_keywords(op)
        print(f"{op:10s}: {', '.join(keywords)}")

    print()

    # Show folder mappings
    print("-" * 70)
    print("Folder Name Mappings")
    print("-" * 70)
    print()

    mappings = parser.get_folder_mappings()
    for name, path in sorted(mappings.items()):
        print(f"{name:15s} -> {path}")

    print()
    print("=" * 70)
    print("Demo Complete")
    print("=" * 70)


if __name__ == "__main__":
    demo_intent_parser()
