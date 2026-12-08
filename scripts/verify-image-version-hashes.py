#!/usr/bin/env python3
"""Verify ImageVersion hashes and canonical app_compose bytes."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any


class DuplicateJsonKey(ValueError):
    """Raised when JSON object pairs contain the same key more than once."""


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJsonKey(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def load_json(text: str, source: str) -> Any:
    try:
        return json.loads(text, object_pairs_hook=reject_duplicate_keys)
    except (json.JSONDecodeError, DuplicateJsonKey) as error:
        raise ValueError(f"{source}: {error}") from error


def rust_tokens(source: str) -> list[tuple[str, str]]:
    """Tokenize enough Rust syntax to ignore comments and preserve literals."""
    tokens: list[tuple[str, str]] = []
    index = 0
    while index < len(source):
        char = source[index]
        if char.isspace():
            index += 1
            continue
        if source.startswith("//", index):
            newline = source.find("\n", index + 2)
            index = len(source) if newline == -1 else newline + 1
            continue
        if source.startswith("/*", index):
            depth = 1
            index += 2
            while depth and index < len(source):
                if source.startswith("/*", index):
                    depth += 1
                    index += 2
                elif source.startswith("*/", index):
                    depth -= 1
                    index += 2
                else:
                    index += 1
            if depth:
                raise ValueError("unterminated Rust block comment")
            continue

        raw_prefix_end = index
        if source.startswith("br", index):
            raw_prefix_end += 2
        elif char == "r":
            raw_prefix_end += 1
        else:
            raw_prefix_end = -1
        if raw_prefix_end >= 0:
            quote_index = raw_prefix_end
            while quote_index < len(source) and source[quote_index] == "#":
                quote_index += 1
            if quote_index < len(source) and source[quote_index] == '"':
                hashes = source[raw_prefix_end:quote_index]
                end_marker = '"' + hashes
                end = source.find(end_marker, quote_index + 1)
                if end == -1:
                    raise ValueError("unterminated Rust raw string")
                tokens.append(("string", source[quote_index + 1 : end]))
                index = end + len(end_marker)
                continue

        if char == '"':
            start = index + 1
            index = start
            while index < len(source):
                if source[index] == "\\":
                    index += 2
                elif source[index] == '"':
                    break
                else:
                    index += 1
            if index >= len(source):
                raise ValueError("unterminated Rust string")
            tokens.append(("string", source[start:index]))
            index += 1
            continue

        if char == "'":
            # Keep character literals opaque so braces inside them cannot
            # affect #[cfg(test)] scope matching. Lifetimes remain punctuation.
            end = index + 1
            if end < len(source) and source[end] == "\\":
                end += 1
                if end < len(source) and source[end] == "u" and end + 1 < len(source) and source[end + 1] == "{":
                    closing_brace = source.find("}", end + 2)
                    end = len(source) if closing_brace == -1 else closing_brace + 1
                else:
                    end += 1
            else:
                end += 1
            if end < len(source) and source[end] == "'":
                tokens.append(("char", source[index : end + 1]))
                index = end + 1
                continue

        if char == "_" or char.isalpha():
            end = index + 1
            while end < len(source) and (source[end] == "_" or source[end].isalnum()):
                end += 1
            tokens.append(("ident", source[index:end]))
            index = end
            continue

        tokens.append(("punct", char))
        index += 1
    return tokens


def matching_group_end(tokens: list[tuple[str, str]], start: int, opening: str, closing: str) -> int:
    depth = 0
    for index in range(start, len(tokens)):
        if tokens[index] == ("punct", opening):
            depth += 1
        elif tokens[index] == ("punct", closing):
            depth -= 1
            if depth == 0:
                return index
    raise ValueError(f"unclosed Rust {opening} group")


def cfg_test_token_ranges(tokens: list[tuple[str, str]]) -> set[int]:
    """Return token positions belonging to #[cfg(test)] items and bodies."""
    values = [value for _kind, value in tokens]
    skipped: set[int] = set()
    cfg_test = ["#", "[", "cfg", "(", "test", ")", "]"]
    body_items = {"enum", "extern", "fn", "impl", "mod", "struct", "trait", "union"}

    for start in range(len(tokens) - len(cfg_test) + 1):
        if values[start : start + len(cfg_test)] != cfg_test:
            continue
        cursor = start + len(cfg_test)
        while cursor + 1 < len(tokens) and values[cursor : cursor + 2] == ["#", "["]:
            cursor = matching_group_end(tokens, cursor + 1, "[", "]") + 1

        item_kind = next(
            (
                values[position]
                for position in range(cursor, len(tokens))
                if values[position] in body_items
                or values[position] in {"const", "static", "type", "use", ";", "{"}
            ),
            None,
        )
        if item_kind is None:
            continue

        if item_kind in body_items:
            boundary = next(
                (
                    position
                    for position in range(cursor, len(tokens))
                    if values[position] in {"{", ";"}
                ),
                None,
            )
            if boundary is None:
                item_end = len(tokens) - 1
            elif values[boundary] == "{":
                item_end = matching_group_end(tokens, boundary, "{", "}")
            else:
                item_end = boundary
        else:
            item_end = next(
                (position for position in range(cursor, len(tokens)) if values[position] == ";"),
                len(tokens) - 1,
            )
        skipped.update(range(start, item_end + 1))
    return skipped


def pinned_os_image_hash() -> str:
    repo_root = Path(__file__).resolve().parent.parent
    source = repo_root / "cli/src/compose_hash.rs"
    contents = source.read_text(encoding="utf-8")
    tokens = rust_tokens(contents)
    skipped = cfg_test_token_ranges(tokens)
    matches: list[str] = []
    for index, token in enumerate(tokens):
        if token != ("ident", "PINNED_OS_IMAGE_HASH") or index in skipped:
            continue
        if index == 0 or tokens[index - 1] != ("ident", "const"):
            continue
        declaration = tokens[index + 1 : index + 7]
        if (
            len(declaration) != 6
            or declaration[0] != ("punct", ":")
            or declaration[1] != ("punct", "&")
            or declaration[2] != ("ident", "str")
            or declaration[3] != ("punct", "=")
            or declaration[4][0] != "string"
            or declaration[5] != ("punct", ";")
        ):
            raise ValueError(f"PINNED_OS_IMAGE_HASH declaration in {source} has an unexpected form")
        value = declaration[4][1]
        if re.fullmatch(r"[0-9a-f]{64}", value) is None:
            raise ValueError(f"PINNED_OS_IMAGE_HASH in {source} is not a lowercase SHA-256")
        matches.append(value)

    if len(matches) != 1:
        raise ValueError(
            f"expected exactly one active PINNED_OS_IMAGE_HASH declaration in {source}, found {len(matches)}"
        )
    return matches[0]


def canonical_app_compose(compose: Any) -> str:
    """Mirror serde_json::to_string over the Rust builder's sorted BTreeMap."""
    return json.dumps(
        compose,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )


def verify_request_file(path: Path) -> None:
    requests = load_json(path.read_text(encoding="utf-8"), str(path))
    if not isinstance(requests, list) or not requests:
        raise ValueError(f"{path}: expected a non-empty array of requests")

    expected_os_hash = pinned_os_image_hash()
    for index, request in enumerate(requests):
        if not isinstance(request, dict):
            raise ValueError(f"{path}: request {index} must be an object")

        app_compose = request.get("app_compose")
        if not isinstance(app_compose, str):
            raise ValueError(f"{path}: request {index} app_compose must be a string")

        compose = load_json(app_compose, f"{path}: request {index} app_compose")
        if not isinstance(compose, dict):
            raise ValueError(f"{path}: request {index} app_compose must encode an object")
        if canonical_app_compose(compose) != app_compose:
            raise ValueError(
                f"{path}: request {index} app_compose is not canonical compact sorted JSON"
            )

        actual_compose_hash = hashlib.sha256(app_compose.encode("utf-8")).hexdigest()
        if request.get("compose_hash") != actual_compose_hash:
            raise ValueError(
                f"{path}: request {index} compose_hash does not match app_compose bytes"
            )
        if request.get("os_image_hash") != expected_os_hash:
            raise ValueError(
                f"{path}: request {index} os_image_hash does not match PINNED_OS_IMAGE_HASH"
            )


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <request-json>", file=sys.stderr)
        return 2

    try:
        verify_request_file(Path(sys.argv[1]))
    except (OSError, UnicodeError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
