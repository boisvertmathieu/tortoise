"""Algorithmic validation helpers for financial/identity PII and entropy analysis."""

from __future__ import annotations

import math
import re
from collections import Counter


def digits_only(raw: str) -> str:
    return re.sub(r"\D", "", raw)


def luhn_is_valid(raw: str) -> bool:
    """Validate a numeric string using the Luhn mod-10 checksum algorithm."""
    digits = digits_only(raw)
    if not digits or len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = [int(ch) for ch in reversed(digits)]
    for idx, val in enumerate(reverse_digits):
        if idx % 2 == 1:
            doubled = val * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += val
    return total % 10 == 0


def is_valid_pan(raw: str) -> bool:
    """Validate a payment card PAN (13-19 digits, major IIN prefix, valid Luhn checksum)."""
    digits = digits_only(raw)
    if not (13 <= len(digits) <= 19):
        return False
    if digits[0] == "2":
        if len(digits) < 16 or not (2221 <= int(digits[:4]) <= 2720):
            return False
    elif digits[0] not in ("3", "4", "5", "6"):
        return False
    return luhn_is_valid(digits)


def is_valid_canadian_sin(raw: str) -> bool:
    """Validate a 9-digit Canadian Social Insurance Number (SIN/NAS) via Luhn checksum."""
    digits = digits_only(raw)
    if len(digits) != 9:
        return False
    if digits[0] == "8":
        return False
    return luhn_is_valid(digits)


def is_valid_us_ssn(raw: str) -> bool:
    """Validate a US Social Security Number format against SSA issuance constraints."""
    m = re.fullmatch(r"(\d{3})[-\s](\d{2})[-\s](\d{4})", raw.strip())
    if not m:
        return False
    area, group, serial = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if area in (0, 666) or area >= 900:
        return False
    if group == 0 or serial == 0:
        return False
    return True


def is_valid_iban(raw: str) -> bool:
    """Validate an International Bank Account Number (IBAN) using ISO 13616 MOD-97."""
    cleaned = re.sub(r"[\s-]", "", raw).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", cleaned):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    expanded_parts: list[str] = []
    for ch in rearranged:
        if ch.isdigit():
            expanded_parts.append(ch)
        else:
            expanded_parts.append(str(ord(ch) - ord("A") + 10))
    numeric_str = "".join(expanded_parts)
    # Chunked mod-97 avoids huge intermediate integers
    remainder = 0
    for idx in range(0, len(numeric_str), 9):
        remainder = int(f"{remainder}{numeric_str[idx : idx + 9]}") % 97
    return remainder == 1


def shannon_entropy(token: str) -> float:
    """Calculate Shannon entropy (bits per character) of a string."""
    if not token:
        return 0.0
    length = len(token)
    counts = Counter(token)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())
