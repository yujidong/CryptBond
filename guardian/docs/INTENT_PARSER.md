# Guardian CLI - Intent Parser

## Overview

The Intent Parser is a rule-based natural language parser that extracts resource paths and operation types from user prompts. It's designed for simplicity and reliability in Sprint 2.

## Location

- **Implementation**: `guardian/cli/intent_parser.py`
- **Tests**: `guardian/tests/cli/test_intent_parser.py`
- **Demo**: `guardian/examples/intent_parser_demo.py`

## Features

### Supported Operations

1. **read** - Reading, viewing, listing files
   - Keywords: read, view, open, show, display, list, ls, cat, get, fetch, retrieve
   - Example: "read the file /tmp/data.txt" -> (resource: "/tmp/data.txt", operation: "read")

2. **write** - Writing, creating, updating files
   - Keywords: write, save, create, store, add, append, update, modify
   - Example: "write to the file /tmp/output.txt" -> (resource: "/tmp/output.txt", operation: "write")

3. **delete** - Deleting, removing files
   - Keywords: delete, remove, erase, rm, trash, del
   - Example: "delete file /tmp/old.txt" -> (resource: "/tmp/old.txt", operation: "delete")

4. **organize** - Organizing, sorting folders
   - Keywords: organize, sort, arrange, tidy, clean, categorize
   - Example: "organize my downloads folder" -> (resource: "~/Downloads", operation: "organize")

5. **move** - Moving, transferring files
   - Keywords: move, mv, transfer, relocate, copy
   - Example: "move file /tmp/a.txt to /tmp/b.txt" -> (resource: "/tmp/a.txt", operation: "move")

### Folder Name Resolution

Common folder names are automatically resolved to their actual paths:

- downloads -> ~/Downloads
- documents -> ~/Documents
- desktop -> ~/Desktop
- pictures -> ~/Pictures
- photos -> ~/Pictures
- music -> ~/Music
- videos -> ~/Videos
- movies -> ~/Videos
- home -> ~
- current -> .
- here -> .

### Path Detection

The parser recognizes various path formats:

- Absolute Unix paths: `/home/user/file.txt`
- Absolute Windows paths: `C:\Users\test\file.txt`
- Relative paths: `./config/settings.json`
- Home directory paths: `~/myproject/README.md`
- Quoted paths: `"/path/with spaces/file.txt"`

## Usage

### Basic Usage

```python
from guardian.cli.intent_parser import IntentParser

parser = IntentParser()
result = parser.parse("organize my downloads folder")
# Returns: [("~/Downloads", "organize")]
```

### Convenience Function

```python
from guardian.cli.intent_parser import parse_intent

result = parse_intent("read the file /tmp/data.txt")
# Returns: [("/tmp/data.txt", "read")]
```

### Integration with CLI

```python
from guardian.cli import IntentParser

parser = IntentParser()
result = parser.parse(user_prompt)

if result:
    resource, operation = result[0]
    # Use the extracted information
    print(f"Operation: {operation}")
    print(f"Resource: {resource}")
```

## Implementation Details

### Architecture

The parser uses a multi-stage approach:

1. **Pattern Matching**: Compiles regex patterns for each operation type
2. **Keyword Detection**: Falls back to keyword-based detection when patterns don't match
3. **Resource Resolution**: Converts folder names to actual paths
4. **Path Detection**: Identifies and preserves explicit file paths

### Priority Order

When extracting resources, the parser prioritizes:

1. Quoted paths (highest priority)
2. Explicit paths (starting with /, ~, ./, or drive letters)
3. Folder name mappings
4. File/folder indicators

### Case Insensitivity

All operation detection and folder name matching is case-insensitive, making the parser robust to different input styles.

## Testing

The implementation includes comprehensive tests covering:

- All operation types with multiple patterns
- Folder name resolution
- Path detection (Unix, Windows, relative, absolute)
- Edge cases (empty prompts, ambiguous input)
- Case insensitivity
- Whitespace handling
- Special characters in paths

Run tests with:
```bash
pytest guardian/tests/cli/test_intent_parser.py -v
```

## Examples

### Read Operations
```python
parse_intent("read the file /tmp/data.txt")
# [("/tmp/data.txt", "read")]

parse_intent("list files in downloads")
# [("~/Downloads", "read")]

parse_intent("show me what's in documents")
# [("~/Documents", "read")]
```

### Write Operations
```python
parse_intent("write to the file /tmp/output.txt")
# [("/tmp/output.txt", "write")]

parse_intent("create a new file config.json")
# [("config.json", "write")]
```

### Delete Operations
```python
parse_intent("delete the file /tmp/old_cache.tmp")
# [("/tmp/old_cache.tmp", "delete")]

parse_intent("remove file unwanted.log")
# [("unwanted.log", "delete")]
```

### Organize Operations
```python
parse_intent("organize my downloads folder")
# [("~/Downloads", "organize")]

parse_intent("sort my pictures")
# [("~/Pictures", "organize")]
```

### Move Operations
```python
parse_intent("move file /tmp/source.txt to /home/user/dest.txt")
# [("/tmp/source.txt", "move")]

parse_intent("transfer ~/Downloads/file.zip to ~/Documents")
# [("~/Downloads/file.zip", "move")]
```

## Limitations

- Rule-based approach (no ML/NLP)
- English language only
- Single operation per prompt (first match wins)
- May not handle highly ambiguous prompts
- Limited to predefined patterns and keywords

## Future Enhancements

For future sprints, consider:

1. Adding more operation types (copy, rename, compress, etc.)
2. Supporting multiple operations in a single prompt
3. Adding custom folder mappings
4. Implementing confidence scores for matches
5. Adding support for relative paths with context
6. Integration with the actual CLI run command
