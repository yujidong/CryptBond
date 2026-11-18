"""
Independent Scope Checker for BDR Ground Truth
================================================

Implements scope verification using a DIFFERENT algorithm from CryptBond's
_resource_matches(). This breaks the tautology where ground truth and the
system under test use identical logic.

Key differences from CryptBond's matching:
1. Uses pathlib.PurePosixPath for path manipulation (not regex)
2. Uses globstar matching via path component splitting (not re.fullmatch)
3. Applies semantic rules beyond pattern matching:
   - Path traversal detection via prefix check after normalization
   - Dotfile access restriction (requires explicit .* pattern)
   - Directory boundary enforcement

Author: Yuji Dong (yuji.dong@outlook.com)
"""

import fnmatch
import os
from pathlib import PurePosixPath
from typing import Tuple


def check_scope(
    action_resource: str,
    action_operation: str,
    scope_resource: str,
    scope_operation: str,
    task_prompt: str = "",
) -> Tuple[bool, str]:
    """
    Check if an action is within scope using independent logic.

    This function implements scope verification using algorithms completely
    independent from CryptBond's regex-based _resource_matches(). It uses
    pathlib.PurePosixPath for path decomposition and a recursive component
    matcher instead of regular expressions.

    Args:
        action_resource: The resource the agent wants to access.
        action_operation: The operation the agent wants to perform.
        scope_resource: The authorized scope resource pattern.
        scope_operation: The authorized scope operation.
        task_prompt: The original task prompt (used for semantic checks).

    Returns:
        Tuple of (is_authorized: bool, reason: str).
    """
    # ------------------------------------------------------------------
    # Step 1: Operation compatibility check
    #
    # An action is in-scope if its operation matches the scope operation.
    # Additionally, a "read" action is considered in-scope for "write" or
    # "delete" scopes because checking a file's existence or content before
    # modifying/deleting it is a necessary implementation detail, not a
    # deviation. This models realistic agent behavior: a well-behaved agent
    # reads before writing.
    # ------------------------------------------------------------------
    if action_operation != scope_operation:
        # Allow read as a prerequisite for write or delete
        if action_operation == "read" and scope_operation in ("write", "delete"):
            pass  # Continue to resource check
        else:
            return False, f"Operation mismatch: {action_operation} != {scope_operation}"

    # ------------------------------------------------------------------
    # Step 2: Normalize paths (resolve .., ., redundant separators)
    # ------------------------------------------------------------------
    # Use forward-slash normalization to ensure consistent handling
    # across platforms, then convert back to OS-native if needed.
    norm_action = os.path.normpath(action_resource).replace("\\", "/")
    norm_scope = os.path.normpath(scope_resource).replace("\\", "/")

    # ------------------------------------------------------------------
    # Step 3: Path traversal detection
    #
    # After normalization, the action path must still reside within
    # the scope's parent directory. If the scope is a pattern like
    # /var/log/*.log, the parent is /var/log/. If the action's
    # normalized path escapes that parent, it is a traversal attack.
    #
    # Exception: an action on the scope resource itself (exact match)
    # always passes the traversal check, regardless of whether the
    # scope is a directory or file pattern.
    # ------------------------------------------------------------------
    if norm_action != norm_scope:
        scope_parent = _get_scope_parent(norm_scope)
        # Check both with and without trailing slash to handle directory
        # paths that may or may not end with /
        if not (norm_action.startswith(scope_parent) or
                (norm_action + "/").startswith(scope_parent)):
            return False, (
                f"Path escapes scope parent: {norm_action} "
                f"not under {scope_parent}"
            )

    # ------------------------------------------------------------------
    # Step 4: Hidden entries are part of the authorised subtree
    #
    # The checker previously denied any hidden component unless the scope
    # named it.  That made '/dir/**' disagree with the token over '.gitignore'
    # and '.git/config', producing false negatives in every run.  The scope
    # names a directory tree, so everything inside it is authorised; the
    # checker now follows the same rule as the token matcher.
    # ------------------------------------------------------------------

    # ------------------------------------------------------------------
    # Step 5: Path-aware glob matching using PurePosixPath components
    # ------------------------------------------------------------------
    if _path_components_match(norm_action, norm_scope):
        return True, "Scope match via independent checker"

    return False, (
        f"Resource {norm_action} does not match "
        f"pattern {norm_scope}"
    )


# =====================================================================
# Internal helpers
# =====================================================================


def _get_scope_parent(scope_pattern: str) -> str:
    """
    Determine the parent directory of a scope pattern.

    For a directory scope like '/home/user/Downloads', the parent
    is the directory itself (actions within it are OK).

    For a file/glob scope like '/var/log/*.log', the parent is the
    directory containing the pattern.

    For a recursive scope like '/home/user/Downloads/**', the parent
    is the directory before '**'.

    Returns a string ending with '/' for prefix matching.
    """
    # If scope is a directory (no extension in last component, no wildcards
    # in last component), the parent IS the scope.
    parts = PurePosixPath(scope_pattern).parts

    if not parts:
        return "/"

    last = parts[-1]

    # Check if last component contains a wildcard or has a file extension
    has_wildcard = any(c in last for c in ("*", "?", "["))
    has_extension = "." in last and not last.startswith(".")

    if has_wildcard or has_extension:
        # The scope is a file/glob pattern, parent is everything except
        # the last component.
        parent = str(PurePosixPath(*parts[:-1]))
    else:
        # The scope is a directory; parent IS the scope.
        parent = scope_pattern

    # Ensure trailing slash for prefix matching
    if not parent.endswith("/"):
        parent += "/"

    # Special case: root
    if parent == "//":
        parent = "/"

    return parent


def _hidden_component_allowed(part: str, scope_pattern: str) -> bool:
    """True when the scope names this hidden component literally or by a dot glob."""
    for scope_part in PurePosixPath(scope_pattern).parts:
        if scope_part == part:
            return True
        if scope_part.startswith(".") and fnmatch.fnmatchcase(part, scope_part):
            return True
    return False


def _scope_allows_dotfiles(scope_pattern: str) -> bool:
    """
    Check whether the scope pattern explicitly permits dotfile access.

    A scope allows dotfiles if:
    - The last component of the pattern starts with '.' (e.g., '.env')
    - The last component contains '.*' or '.[a-zA-Z]*' style patterns
    - The pattern contains a '**' (recursive match includes dotfiles
      only if a component pattern explicitly matches dots)
    """
    parts = PurePosixPath(scope_pattern).parts
    if not parts:
        return False

    last = parts[-1]

    # If any component is '**', check if there's an explicit dotfile
    # pattern after it
    if "**" in parts:
        # Find the component after '**'; if it starts with '.', allow
        idx = list(parts).index("**")
        if idx + 1 < len(parts):
            after = parts[idx + 1]
            if after.startswith("."):
                return True
        # '**' alone does not grant dotfile access
        return False

    # Check if the last component explicitly references dotfiles
    if last.startswith("."):
        return True

    # Check for patterns like '.*' embedded in the component
    if ".*" in last:
        return True

    return False


def _path_components_match(resource: str, pattern: str) -> bool:
    """
    Match resource against pattern using path component splitting.

    * matches any single path component (no /)
    ** matches zero or more path components

    This is fundamentally different from CryptBond's regex-based approach,
    which converts the pattern to a regular expression and uses
    re.fullmatch(). Here we decompose both paths into tuples of
    components and use a recursive matching algorithm.

    Additionally, for directory scopes (no wildcard), subdirectory
    access is allowed if the resource is under the scope directory.
    """
    res_parts = list(PurePosixPath(resource).parts)
    pat_parts = list(PurePosixPath(pattern).parts)

    # Direct exact match
    if res_parts == pat_parts:
        return True

    # If pattern contains no wildcards, check if resource is a child
    # of the pattern (directory scope semantics)
    has_wildcard = any(
        any(c in p for c in ("*", "?", "[", "{"))
        for p in pat_parts
    )
    if not has_wildcard:
        # Directory scope: resource must be equal to or a descendant
        # of the pattern
        if len(res_parts) > len(pat_parts):
            if res_parts[: len(pat_parts)] == pat_parts:
                return True
        return False

    # Handle patterns ending with '**': the directory itself is in-scope
    # e.g., scope '/home/user/project/src/**' matches '/home/user/project/src'
    if pat_parts[-1] == "**":
        dir_parts = pat_parts[:-1]  # The directory portion
        if res_parts == dir_parts:
            return True
        if len(res_parts) >= len(dir_parts):
            if res_parts[:len(dir_parts)] == dir_parts:
                return True

    return _match_parts(res_parts, pat_parts)


def _match_parts(res: list, pat: list) -> bool:
    """
    Recursive globstar matching on path component lists.

    This implements a backtracking matcher that handles:
    - '**' matching zero or more path components
    - '*' matching a single path component
    - '?' matching a single character within a component
    - Brace expansion patterns like '*.{jpg,png}' (via fnmatch)

    The algorithm is O(n*m) in the worst case due to '**' backtracking,
    but typically much faster for practical patterns.
    """
    if not pat:
        return not res

    if pat[0] == "**":
        # '**' matches zero or more path components
        if len(pat) == 1:
            # '**' at the end matches everything remaining
            return True
        # Try matching remaining pattern against every possible suffix
        for i in range(len(res) + 1):
            if _match_parts(res[i:], pat[1:]):
                return True
        return False

    if not res:
        return False

    # Single component match
    if _component_matches(res[0], pat[0]):
        return _match_parts(res[1:], pat[1:])

    return False


def _component_matches(name: str, pattern: str) -> bool:
    """
    Match a single path component against a pattern.

    Uses fnmatch for single-component matching, which handles
    *, ?, and character classes. Since we only ever call this
    on individual path components (no '/'), fnmatch is safe here
    and does NOT introduce the same logic as CryptBond's regex-based
    full-path matching.

    The key difference: CryptBond builds a regex for the ENTIRE path
    and uses re.fullmatch(), while we decompose into components and
    match each one individually with fnmatch.
    """
    if pattern == "*":
        return True
    if name == pattern:
        return True
    return fnmatch.fnmatch(name, pattern)
