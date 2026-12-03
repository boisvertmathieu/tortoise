"""YAML loader/dumper with PyYAML preference and a stdlib-only subset fallback.

This keeps Tortoise runnable with zero third-party dependencies in restricted or
air-gapped environments while transparently using PyYAML when available.
"""

from __future__ import annotations

import json
import re
from typing import Any

try:
    import yaml as _pyyaml  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - exercised in stdlib-only mode
    _pyyaml = None


def has_pyyaml() -> bool:
    """Return True if PyYAML is installed."""
    return _pyyaml is not None


def safe_load(text: str) -> Any:
    """Parse YAML text into Python objects."""
    if _pyyaml is not None:
        return _pyyaml.safe_load(text)
    return _fallback_load(text)


def safe_dump(data: Any) -> str:
    """Serialize Python objects into clean YAML."""
    if _pyyaml is not None:
        return _pyyaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    return _fallback_dump(data)


def split_frontmatter(markdown_text: str) -> tuple[dict[str, Any] | None, str, str | None]:
    """Extract YAML frontmatter from a Markdown document.

    Returns (frontmatter_dict_or_none, body_text, parse_error_or_none).
    """
    normalized = markdown_text.replace("\r\n", "\n")
    if not normalized.startswith("---\n"):
        return None, normalized, None

    end_match = re.search(r"\n---[ \t]*(?:\n|$)", normalized[4:])
    if not end_match:
        return None, normalized, "Unclosed YAML frontmatter delimiter ('---')."

    raw_fm = normalized[4 : 4 + end_match.start()]
    body = normalized[4 + end_match.end() :]
    try:
        parsed = safe_load(raw_fm)
    except Exception as exc:  # noqa: BLE001
        return None, body, f"Invalid YAML frontmatter: {exc}"

    if parsed is None:
        return {}, body, None
    if not isinstance(parsed, dict):
        return None, body, "YAML frontmatter must be a key-value mapping."
    return parsed, body, None


# ---------------------------------------------------------------------------
# Stdlib-only YAML subset parser (covers Tortoise configs, profiles, frontmatter)
# ---------------------------------------------------------------------------

def _strip_inline_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if val in ("null", "Null", "NULL", "~"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False

    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        if val.startswith('"'):
            try:
                return json.loads(val)
            except json.JSONDecodeError:
                return val[1:-1]
        return val[1:-1].replace("''", "'")

    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in _split_flow_items(inner)]

    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in _split_flow_items(inner):
            if ":" in part:
                k, v = part.split(":", 1)
                out[str(_parse_scalar(k))] = _parse_scalar(v)
        return out

    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if re.fullmatch(r"-?\d+\.\d+", val):
        return float(val)
    return val


def _split_flow_items(text: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    depth = 0
    escaped = False
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
            elif ch == "," and depth == 0:
                items.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    if buf:
        items.append("".join(buf).strip())
    return items


def _preprocess_lines(text: str) -> list[tuple[int, str, str]]:
    """Return list of (indent, stripped_without_comment, raw_line) for non-empty lines."""
    result: list[tuple[int, str, str]] = []
    for raw_line in text.replace("\r\n", "\n").split("\n"):
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if raw_line.strip() in ("---", "..."):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        cleaned = _strip_inline_comment(raw_line.lstrip(" "))
        if not cleaned:
            continue
        result.append((indent, cleaned, raw_line))
    return result


def _split_key_value(line: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(line) or line[idx + 1].isspace():
                key = line[:idx].strip()
                if (key.startswith('"') and key.endswith('"')) or (
                    key.startswith("'") and key.endswith("'")
                ):
                    key = str(_parse_scalar(key))
                val = line[idx + 1 :].strip()
                return key, val
    return None


def _fallback_load(text: str) -> Any:
    raw_lines = text.replace("\r\n", "\n").split("\n")
    # Build indexed non-comment lines while retaining raw line index for block scalars
    entries: list[tuple[int, str, int]] = []
    for line_no, raw_line in enumerate(raw_lines):
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if raw_line.strip() in ("---", "..."):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        cleaned = _strip_inline_comment(raw_line.lstrip(" "))
        if cleaned:
            entries.append((indent, cleaned, line_no))

    if not entries:
        return None

    def read_block_scalar(start_raw_idx: int, parent_indent: int, style: str) -> tuple[str, int]:
        collected: list[str] = []
        block_indent: int | None = None
        raw_idx = start_raw_idx + 1
        while raw_idx < len(raw_lines):
            rl = raw_lines[raw_idx]
            if not rl.strip():
                collected.append("")
                raw_idx += 1
                continue
            cur_indent = len(rl) - len(rl.lstrip(" "))
            if cur_indent <= parent_indent:
                break
            if block_indent is None:
                block_indent = cur_indent
            collected.append(rl[min(block_indent, len(rl)) :])
            raw_idx += 1

        while collected and collected[-1] == "":
            collected.pop()
        if style.startswith(">"):
            joined = " ".join(part.strip() for part in collected)
        else:
            joined = "\n".join(collected)
        return joined, raw_idx - 1

    def parse_node(pos: int, expected_indent: int) -> tuple[Any, int]:
        indent, content, _ = entries[pos]
        if content == "-" or content.startswith("- "):
            return parse_list(pos, indent)
        if _split_key_value(content) is not None:
            return parse_dict(pos, indent)
        return _parse_scalar(content), pos + 1

    def parse_list(pos: int, list_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while pos < len(entries):
            indent, content, raw_no = entries[pos]
            if indent < list_indent:
                break
            if indent > list_indent or not (content == "-" or content.startswith("- ")):
                break
            rest = content[2:].strip() if content.startswith("- ") else ""
            if not rest:
                pos += 1
                if pos < len(entries) and entries[pos][0] > list_indent:
                    child, pos = parse_node(pos, entries[pos][0])
                    items.append(child)
                else:
                    items.append(None)
                continue

            if rest in ("|", "|-", ">", ">-"):
                block_val, last_raw = read_block_scalar(raw_no, indent, rest)
                items.append(block_val)
                pos += 1
                while pos < len(entries) and entries[pos][2] <= last_raw:
                    pos += 1
                continue

            kv = _split_key_value(rest)
            if kv is not None:
                key, val_str = kv
                obj: dict[str, Any] = {}
                item_indent = indent + 2
                if val_str in ("|", "|-", ">", ">-"):
                    block_val, last_raw = read_block_scalar(raw_no, indent, val_str)
                    obj[key] = block_val
                    pos += 1
                    while pos < len(entries) and entries[pos][2] <= last_raw:
                        pos += 1
                elif val_str:
                    obj[key] = _parse_scalar(val_str)
                    pos += 1
                else:
                    pos += 1
                    if pos < len(entries) and entries[pos][0] > item_indent:
                        child, pos = parse_node(pos, entries[pos][0])
                        obj[key] = child
                    else:
                        obj[key] = None

                while pos < len(entries) and entries[pos][0] >= item_indent:
                    if entries[pos][0] == list_indent and (
                        entries[pos][1] == "-" or entries[pos][1].startswith("- ")
                    ):
                        break
                    sub_kv = _split_key_value(entries[pos][1])
                    if sub_kv is None:
                        break
                    sk, sv = sub_kv
                    s_indent, _, s_raw = entries[pos]
                    if sv in ("|", "|-", ">", ">-"):
                        bval, last_raw = read_block_scalar(s_raw, s_indent, sv)
                        obj[sk] = bval
                        pos += 1
                        while pos < len(entries) and entries[pos][2] <= last_raw:
                            pos += 1
                    elif sv:
                        obj[sk] = _parse_scalar(sv)
                        pos += 1
                    else:
                        pos += 1
                        if pos < len(entries) and entries[pos][0] > s_indent:
                            child, pos = parse_node(pos, entries[pos][0])
                            obj[sk] = child
                        else:
                            obj[sk] = None
                items.append(obj)
            else:
                items.append(_parse_scalar(rest))
                pos += 1
        return items, pos

    def parse_dict(pos: int, dict_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while pos < len(entries):
            indent, content, raw_no = entries[pos]
            if indent < dict_indent:
                break
            if indent > dict_indent:
                break
            kv = _split_key_value(content)
            if kv is None:
                break
            key, val_str = kv
            if val_str in ("|", "|-", ">", ">-"):
                block_val, last_raw = read_block_scalar(raw_no, indent, val_str)
                mapping[key] = block_val
                pos += 1
                while pos < len(entries) and entries[pos][2] <= last_raw:
                    pos += 1
            elif val_str:
                mapping[key] = _parse_scalar(val_str)
                pos += 1
            else:
                pos += 1
                if pos < len(entries) and entries[pos][0] > dict_indent:
                    child, pos = parse_node(pos, entries[pos][0])
                    mapping[key] = child
                else:
                    mapping[key] = None
        return mapping, pos

    value, _ = parse_node(0, entries[0][0])
    return value


def _format_scalar(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    text = str(val)
    if (
        text == ""
        or any(ch in text for ch in (":", "#", "\n", '"', "'", "[", "]", "{", "}"))
        or text.strip() != text
        or text.lower() in ("true", "false", "null", "yes", "no")
    ):
        return json.dumps(text, ensure_ascii=False)
    return text


def _fallback_dump(data: Any, indent: int = 0) -> str:
    prefix = " " * indent
    if isinstance(data, dict):
        lines: list[str] = []
        for k, v in data.items():
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{prefix}{k}:")
                lines.append(_fallback_dump(v, indent + 2))
            else:
                if isinstance(v, list) and not v:
                    lines.append(f"{prefix}{k}: []")
                elif isinstance(v, dict) and not v:
                    lines.append(f"{prefix}{k}: {{}}")
                else:
                    lines.append(f"{prefix}{k}: {_format_scalar(v)}")
        return "\n".join(lines) + ("\n" if indent == 0 else "")
    if isinstance(data, list):
        lines = []
        for item in data:
            if isinstance(item, dict) and item:
                first = True
                for k, v in item.items():
                    lead = f"{prefix}- " if first else f"{prefix}  "
                    first = False
                    if isinstance(v, (dict, list)) and v:
                        lines.append(f"{lead}{k}:")
                        lines.append(_fallback_dump(v, indent + 4))
                    else:
                        lines.append(f"{lead}{k}: {_format_scalar(v)}")
            elif isinstance(item, list) and item:
                lines.append(f"{prefix}-")
                lines.append(_fallback_dump(item, indent + 2))
            else:
                lines.append(f"{prefix}- {_format_scalar(item)}")
        return "\n".join(lines) + ("\n" if indent == 0 else "")
    return f"{prefix}{_format_scalar(data)}\n"
