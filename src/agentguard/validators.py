"""Value validators used to cut false positives before a finding is reported.

Every validator takes the matched text and returns ``True`` when the match should be
kept as a finding. Checksums are the cheapest way to tell a real card number from a
random 16-digit id, and a real Korean RRN from a timestamp.
"""

from __future__ import annotations

import re
from typing import Callable, Dict

_PLACEHOLDER_TOKENS = (
    "your_",
    "your-",
    "yourkey",
    "example",
    "sample",
    "dummy",
    "changeme",
    "change_me",
    "placeholder",
    "redacted",
    "xxxx",
    "****",
    "abc123",
    "<",
    ">",
    "${",
    "{{",
    "process.env",
    "os.environ",
    "getenv",
    "todo",
    "none",
    "null",
    "undefined",
    "false",
    "true",
)


def always(value: str) -> bool:  # noqa: ARG001 - validator signature
    return True


def luhn(value: str) -> bool:
    """Luhn (mod-10) checksum used by every major card network."""
    digits = [int(ch) for ch in value if ch.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def kr_rrn(value: str) -> bool:
    """Korean resident registration number: birth date + mod-11 check digit."""
    digits = [ch for ch in value if ch.isdigit()]
    if len(digits) != 13:
        return False
    year, month, day = int("".join(digits[0:2])), int("".join(digits[2:4])), int("".join(digits[4:6]))
    if not 1 <= month <= 12 or not 1 <= day <= 31:
        return False
    if digits[6] not in "12345678":
        return False
    weights = (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)
    total = sum(int(digit) * weight for digit, weight in zip(digits[:12], weights))
    check = (11 - (total % 11)) % 10
    if check == int(digits[12]):
        return True
    # 2020-10 이후 발급분은 마지막 자리가 임의값일 수 있어, 구분자가 있는 표기(900101-1234567)는
    # 날짜가 유효하면 주민번호로 본다. 구분자 없는 13자리 숫자는 체크섬을 통과해야만 인정한다.
    return "-" in value or " " in value


def iban(value: str) -> bool:
    """IBAN mod-97 check (ISO 13616)."""
    compact = re.sub(r"\s+", "", value).upper()
    if not 15 <= len(compact) <= 34:
        return False
    rearranged = compact[4:] + compact[:4]
    digits = []
    for char in rearranged:
        if char.isdigit():
            digits.append(char)
        elif "A" <= char <= "Z":
            digits.append(str(ord(char) - 55))
        else:
            return False
    return int("".join(digits)) % 97 == 1


def not_placeholder(value: str) -> bool:
    """Keep the finding only when the value is not an obvious placeholder."""
    lowered = value.lower()
    return not any(token in lowered for token in _PLACEHOLDER_TOKENS)


VALIDATORS: Dict[str, Callable[[str], bool]] = {
    "none": always,
    "luhn": luhn,
    "kr_rrn": kr_rrn,
    "iban": iban,
    "not_placeholder": not_placeholder,
}
