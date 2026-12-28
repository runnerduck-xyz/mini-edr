"""Conservative lint for user-supplied cmdline regexes (catastrophic backtracking).

We do not try to be a complete regex static analyzer. We reject the two classic
exponential-backtracking shapes: quantified groups that already contain a quantifier,
and alternations whose branches obviously overlap (duplicate/prefix/same first char).
The rule engine also caps the input string before matching as a second line of defense.
"""

from __future__ import annotations

import re
from typing import Any

try:  # CPython >= 3.11 implementation module; available on all supported runtimes.
    from re import _parser as _re_parser
except ImportError:  # pragma: no cover - fallback for alternative re implementations
    _re_parser = None


def _ast_reason(pattern: str) -> str | None:
    if _re_parser is None:  # pragma: no cover
        return None
    parser = _re_parser
    try:
        tree = parser.parse(pattern)
    except re.error:
        return None  # compile() reports syntax errors separately
    repeat_ops = {
        parser.MAX_REPEAT,
        parser.MIN_REPEAT,
        getattr(parser, "POSSESSIVE_REPEAT", parser.MAX_REPEAT),
    }

    def walk(seq: Any, inside_repeat: bool) -> str | None:
        for op, av in seq:
            if op in repeat_ops:
                if inside_repeat:
                    return "nested quantifiers"
                body = av[2]
                problem = walk(body, True)
                if problem:
                    return problem
            elif op == parser.SUBPATTERN:
                body = av[3] if len(av) > 3 else av[-1]
                problem = walk(body, inside_repeat)
                if problem:
                    return problem
            elif op == parser.BRANCH:
                for branch in av[1]:
                    problem = walk(branch, inside_repeat)
                    if problem:
                        return problem
            elif op in (getattr(parser, "ATOMIC_GROUP", None),):
                body = av if isinstance(av, list) else []
                problem = walk(body, inside_repeat)
                if problem:
                    return problem
        return None

    return walk(tree, False)


def _matching_groups(pattern: str) -> list[tuple[int, int]]:
    groups: list[tuple[int, int]] = []
    stack: list[int] = []
    in_class = False
    escaped = False
    for index, char in enumerate(pattern):
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if in_class:
            if char == "]":
                in_class = False
            continue
        if char == "[":
            in_class = True
        elif char == "(":
            stack.append(index)
        elif char == ")" and stack:
            groups.append((stack.pop(), index))
    return groups


def _split_branches(content: str) -> list[str]:
    branches: list[str] = []
    start = 0
    depth = 0
    in_class = False
    escaped = False
    for index, char in enumerate(content):
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if in_class:
            if char == "]":
                in_class = False
            continue
        if char == "[":
            in_class = True
        elif char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        elif char == "|" and depth == 0:
            branches.append(content[start:index])
            start = index + 1
    branches.append(content[start:])
    return branches


def _strip_group_prefix(content: str) -> str:
    if content.startswith("?:"):
        return content[2:]
    if content.startswith("?P<"):
        closing = content.find(">")
        if closing != -1:
            return content[closing + 1 :]
    if content.startswith("?") and ":" in content:
        # inline flags such as (?i:...)
        head, _, rest = content.partition(":")
        if head[1:].replace("-", "").isalpha():
            return rest
    return content


def _leading_literal(branch: str) -> str:
    chars: list[str] = []
    index = 0
    while index < len(branch):
        char = branch[index]
        if char == "\\" and index + 1 < len(branch):
            nxt = branch[index + 1]
            if nxt.isalnum():
                break
            chars.append(nxt)
            index += 2
            continue
        if char in "^$.*+?{}[]()|":
            break
        chars.append(char)
        index += 1
    return "".join(chars)


def _is_literal_branch(branch: str) -> bool:
    return _leading_literal(branch) == branch and bool(branch)


def _single_token_set(token: str) -> set[int] | None:
    """ASCII character set for a single-char branch, or None if not single-char."""
    if len(token) == 1:
        return {ord(token)}
    if len(token) == 2 and token.startswith("\\"):
        classes = {
            "d": {ord(c) for c in "0123456789"},
            "w": {ord(c) for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"},
            "s": {ord(c) for c in " \t\n\r\f\v"},
            "D": {c for c in range(32, 127) if not chr(c).isdigit()},
            "W": {c for c in range(32, 127) if not (chr(c).isalnum() or chr(c) == "_")},
            "S": {c for c in range(32, 127) if chr(c) not in " \t\n\r\f\v"},
        }
        if token[1] in classes:
            return classes[token[1]]
        if not token[1].isalnum():
            return {ord(token[1])}
        return None
    if token == ".":
        return set(range(32, 127))
    if token.startswith("[") and token.endswith("]") and len(token) >= 3:
        body = token[1:-1]
        negate = body.startswith("^")
        if negate:
            body = body[1:]
        chars: set[int] = set()
        index = 0
        while index < len(body):
            char = body[index]
            if char == "\\" and index + 1 < len(body):
                nxt = body[index + 1]
                escaped = _single_token_set("\\" + nxt)
                if escaped is None:
                    return None
                chars |= escaped
                index += 2
                continue
            if index + 2 < len(body) and body[index + 1] == "-":
                start, end = ord(char), ord(body[index + 2])
                if start <= end:
                    chars.update(range(start, end + 1))
                index += 3
                continue
            chars.add(ord(char))
            index += 1
        if negate:
            return set(range(32, 127)) - chars
        return chars
    return None


def _alternation_reason(pattern: str) -> str | None:
    for start, end in _matching_groups(pattern):
        content = _strip_group_prefix(pattern[start + 1 : end])
        branches = _split_branches(content)
        if len(branches) < 2:
            continue
        for i in range(len(branches)):
            for j in range(i + 1, len(branches)):
                left, right = branches[i], branches[j]
                if left and left == right:
                    return f"overlapping alternation branches {left!r} and {right!r}"
                left_prefix = _leading_literal(left)
                right_prefix = _leading_literal(right)
                if left_prefix and right_prefix:
                    if _is_literal_branch(left) and right_prefix.startswith(left_prefix):
                        return f"overlapping alternation branches {left!r} and {right!r}"
                    if _is_literal_branch(right) and left_prefix.startswith(right_prefix):
                        return f"overlapping alternation branches {left!r} and {right!r}"
                left_set = _single_token_set(left)
                right_set = _single_token_set(right)
                if left_set is not None and right_set is not None and (left_set & right_set):
                    return f"overlapping alternation branches {left!r} and {right!r}"
    return None


def unsafe_regex_reason(pattern: str) -> str | None:
    """Return a short reason when a regex looks vulnerable to catastrophic backtracking."""
    reason = _ast_reason(pattern)
    if reason is not None:
        return reason
    return _alternation_reason(pattern)
