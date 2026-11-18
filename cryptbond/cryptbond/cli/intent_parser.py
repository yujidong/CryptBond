"""
CryptBond CLI - Intent Parser

Parses natural language user prompts to extract resource paths and operation types.
This is a rule-based parser using regex patterns and keyword matching.

The parser analyzes user prompts to determine:
    - What resource (file/folder) the user wants to access
    - What operation (read, write, delete, organize, move) to perform

Example Usage:
    >>> from cryptbond.cli.intent_parser import IntentParser
    >>> parser = IntentParser()
    >>> result = parser.parse("organize my downloads folder")
    >>> # Returns: [("~/Downloads", "organize")]
"""

import re
from typing import List, Tuple, Optional, Dict
from pathlib import Path


class IntentParser:
    """
    Rule-based parser for extracting intent from natural language prompts.

    Extracts resource paths and operation types from user commands using
    pattern matching and keyword detection.

    Attributes:
        patterns: Dictionary of operation types to their regex patterns
        folder_mappings: Dictionary mapping common folder names to paths
    """

    # Operation type constants
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    ORGANIZE = "organize"
    MOVE = "move"
    LIST = "list"

    def __init__(self):
        """Initialize the IntentParser with patterns and mappings."""
        # Common folder name mappings to actual paths
        self.folder_mappings: Dict[str, str] = {
            "downloads": "~/Downloads",
            "download": "~/Downloads",
            "documents": "~/Documents",
            "document": "~/Documents",
            "desktop": "~/Desktop",
            "pictures": "~/Pictures",
            "photos": "~/Pictures",
            "music": "~/Music",
            "videos": "~/Videos",
            "movies": "~/Videos",
            "home": "~",
            "root": "/",
            "current": ".",
            "here": ".",
        }

        # Operation patterns with regex and keywords
        self.operation_patterns: Dict[str, List[str]] = {
            self.READ: [
                r"(?:read|view|open|show|display|cat|display\s+contents?\s+of)\s+(?:the\s+)?(?:file\s+)?(.+)",
                r"(?:list|ls|show|display)\s+(?:files?\s+in\s+|contents?\s+of\s+)?(.+)",
                r"(?:what(?:'s|\s+is)\s+in\s+)(.+)",
                r"(?:get|fetch|retrieve)\s+(.+?)(?:\s+from\s+.+)?$",
            ],
            self.WRITE: [
                r"(?:write|save|create|store)\s+(?:(?:to|in|into)\s+)?(?:the\s+)?(?:file\s+)?(.+)",
                r"(?:add|append)\s+(?:.+?\s+to\s+)?(?:the\s+)?(?:file\s+)?(.+)",
                r"(?:update|modify)\s+(?:the\s+)?(?:file\s+)?(.+)",
            ],
            self.DELETE: [
                r"(?:delete|remove|erase|rm|trash)\s+(?:the\s+)?(?:file\s+)?(.+)",
                r"(?:delete|remove|erase|rm)\s+(.+?)(?:\s+file)?$",
            ],
            self.ORGANIZE: [
                r"(?:organize|sort|arrange|tidy|clean\s+up)\s+(?:my\s+)?(.+?)(?:\s+folder)?$",
                r"(?:organize|sort)\s+(.+)",
            ],
            self.MOVE: [
                r"(?:move|mv|transfer|relocate)\s+(?:the\s+)?(?:file\s+)?(.+?)\s+to\s+(.+)",
                r"(?:move|mv)\s+(.+?)\s+(.+)",
            ],
        }

        # Keywords that strongly indicate an operation type
        self.operation_keywords: Dict[str, List[str]] = {
            self.READ: ["read", "view", "open", "show", "display", "list", "ls", "cat", "get", "fetch", "retrieve"],
            self.WRITE: ["write", "save", "create", "store", "add", "append", "update", "modify"],
            self.DELETE: ["delete", "remove", "erase", "rm", "trash", "del"],
            self.ORGANIZE: ["organize", "sort", "arrange", "tidy", "clean", "categorize"],
            self.MOVE: ["move", "mv", "transfer", "relocate", "copy"],
            self.LIST: ["list", "ls", "show files", "what's in", "what is in"],
        }

        # Compile regex patterns for efficiency
        self._compiled_patterns: Dict[str, List[re.Pattern]] = {}
        for operation, patterns in self.operation_patterns.items():
            self._compiled_patterns[operation] = [
                re.compile(pattern, re.IGNORECASE) for pattern in patterns
            ]

    def parse(self, prompt: str) -> List[Tuple[str, str]]:
        """
        Parse a natural language prompt to extract resource and operation.

        Args:
            prompt: The natural language user prompt

        Returns:
            List of (resource, operation) tuples extracted from the prompt

        Example:
            >>> parser = IntentParser()
            >>> parser.parse("organize my downloads folder")
            [("~/Downloads", "organize")]
            >>> parser.parse("read the file /tmp/data.txt")
            [("/tmp/data.txt", "read")]
        """
        if not prompt or not prompt.strip():
            return []

        prompt = prompt.strip()
        results: List[Tuple[str, str]] = []

        # First, try pattern matching for more precise extraction
        pattern_result = self._match_patterns(prompt)
        if pattern_result:
            results.extend(pattern_result)

        # If no pattern matched, fall back to keyword-based detection
        if not results:
            keyword_result = self._match_keywords(prompt)
            if keyword_result:
                results.extend(keyword_result)

        # Post-process results to resolve folder names
        processed_results = []
        for resource, operation in results:
            resolved_resource = self._resolve_resource(resource, prompt)
            processed_results.append((resolved_resource, operation))

        return processed_results

    def _match_patterns(self, prompt: str) -> List[Tuple[str, str]]:
        """
        Match prompt against compiled regex patterns.

        Args:
            prompt: The user prompt

        Returns:
            List of (resource, operation) tuples from pattern matches
        """
        results = []

        for operation, compiled_patterns in self._compiled_patterns.items():
            for pattern in compiled_patterns:
                match = pattern.search(prompt)
                if match:
                    # Extract captured groups
                    groups = match.groups()

                    if operation == self.MOVE and len(groups) >= 2:
                        # Move operation has source and destination
                        source = self._clean_resource(groups[0])
                        dest = self._clean_resource(groups[1])
                        results.append((source, operation))
                        # Note: destination could be added as second tuple if needed
                    elif groups:
                        resource = self._clean_resource(groups[0])
                        if resource:
                            results.append((resource, operation))

                    # Return first successful match
                    return results

        return results

    def _match_keywords(self, prompt: str) -> List[Tuple[str, str]]:
        """
        Match prompt using keyword detection.

        Args:
            prompt: The user prompt

        Returns:
            List of (resource, operation) tuples from keyword matches
        """
        prompt_lower = prompt.lower()
        detected_operation = None
        max_keyword_count = 0

        # Detect operation based on keyword frequency
        for operation, keywords in self.operation_keywords.items():
            keyword_count = sum(1 for kw in keywords if kw in prompt_lower)
            if keyword_count > max_keyword_count:
                max_keyword_count = keyword_count
                detected_operation = operation

        if detected_operation:
            # Try to extract resource from the prompt
            resource = self._extract_resource_from_prompt(prompt, detected_operation)
            if resource:
                return [(resource, detected_operation)]

        return []

    def _extract_resource_from_prompt(self, prompt: str, operation: str) -> Optional[str]:
        """
        Extract resource from prompt when pattern matching didn't work.

        Args:
            prompt: The user prompt
            operation: The detected operation type

        Returns:
            Extracted resource path or None
        """
        # Look for quoted paths first (highest priority)
        quoted_match = re.search(r'["\']([^"\']+)["\']', prompt)
        if quoted_match:
            return quoted_match.group(1)

        # Look for paths starting with /, ./, ~, or containing common path separators
        # This takes priority over folder name detection
        path_match = re.search(r'(?:^|\s)([/~\.][^\s]+|[a-zA-Z]:[^\s]+)', prompt)
        if path_match:
            return path_match.group(1)

        # Check for common folder names (lower priority than explicit paths)
        prompt_lower = prompt.lower()
        for folder_name, folder_path in self.folder_mappings.items():
            if folder_name in prompt_lower:
                return folder_path

        # Look for file/folder indicators
        file_match = re.search(r'(?:file|folder|directory)\s+(?:called\s+)?([^\s,]+)', prompt_lower)
        if file_match:
            return file_match.group(1)

        return None

    def _resolve_resource(self, resource: str, prompt: str) -> str:
        """
        Resolve a resource string to a standardized path.

        Args:
            resource: The extracted resource string
            prompt: Original prompt for context

        Returns:
            Resolved resource path
        """
        if not resource:
            return resource

        resource_lower = resource.lower().strip()

        # If resource looks like a path already, return it as-is
        # This check should come first to avoid transforming actual paths
        if resource.startswith(('/', '~', './', '.\\')) or (
            len(resource) > 1 and resource[1] == ':'
        ):
            return resource

        # Check folder mappings for exact match
        if resource_lower in self.folder_mappings:
            return self.folder_mappings[resource_lower]

        # Check if resource contains a known folder name (only for non-path resources)
        for folder_name, folder_path in self.folder_mappings.items():
            if folder_name in resource_lower and len(folder_name) > 3:
                # Replace the folder name with the actual path
                return folder_path

        # If resource is "my X folder" pattern
        my_folder_match = re.match(r'my\s+(\w+)\s+folder', resource_lower)
        if my_folder_match:
            folder_name = my_folder_match.group(1)
            if folder_name in self.folder_mappings:
                return self.folder_mappings[folder_name]

        # Return as-is if no transformation applies
        return resource

    def _clean_resource(self, resource: str) -> str:
        """
        Clean and normalize a resource string.

        Args:
            resource: Raw resource string from pattern match

        Returns:
            Cleaned resource string
        """
        if not resource:
            return resource

        # Strip whitespace and common articles
        resource = resource.strip()
        resource = re.sub(r'^(?:the|a|an|my)\s+', '', resource, flags=re.IGNORECASE)

        # Remove trailing punctuation
        resource = re.sub(r'[.,;!?]+$', '', resource)

        # A pattern can swallow the words around the path ("contents of /etc/hosts").
        # Keep only the path token so the scope is the resource, not the phrase.
        for token in resource.split():
            candidate = token.strip('.,;:!?')
            if candidate.startswith(('/', '~', './', '../')) or (
                len(candidate) > 1 and candidate[1] == ':'
            ):
                return candidate

        return resource.strip()

    def get_operation_keywords(self, operation: str) -> List[str]:
        """
        Get the keywords associated with an operation type.

        Args:
            operation: The operation type

        Returns:
            List of keywords for the operation
        """
        return self.operation_keywords.get(operation, [])

    def get_folder_mappings(self) -> Dict[str, str]:
        """
        Get the folder name to path mappings.

        Returns:
            Dictionary of folder name to path mappings
        """
        return self.folder_mappings.copy()


def parse_intent(prompt: str) -> List[Tuple[str, str]]:
    """
    Convenience function to parse intent from a prompt.

    Args:
        prompt: The natural language user prompt

    Returns:
        List of (resource, operation) tuples

    Example:
        >>> parse_intent("organize my downloads folder")
        [("~/Downloads", "organize")]
    """
    parser = IntentParser()
    return parser.parse(prompt)
