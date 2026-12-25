"""Best-effort accidental-destruction command guard for `run_command`.

Note: This is an accidental-operation guardrail (preventing `rm -rf /`, `diskutil eraseDisk`,
`mkfs`, raw `dd` to block devices, etc.), NOT a security sandbox against arbitrary code.
"""

from __future__ import annotations

import re

_RM_RECURSIVE_FORCE = r"(?:\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)[a-zA-Z]*|\s+-r\s+-f|\s+-f\s+-r|\s+--no-preserve-root)"

DENY_PATTERNS = [
    re.compile(r"(?:^|[;&|]\s*|\bsudo\s+)(?:/\S+/)?(?:shutdown|reboot|halt)\b", re.I),
    re.compile(rf"\brm{_RM_RECURSIVE_FORCE}\s+(?:/\*?|~|\$HOME|\$\{{HOME\}})(?:\s|$)", re.I),
    re.compile(
        rf"\brm{_RM_RECURSIVE_FORCE}\s+/(?:users|system|library|volumes|applications|etc|bin|boot|dev|home|lib|opt|private|root|sbin|srv|sys|usr|var)(?:/|\s|$|\*)",
        re.I,
    ),
    re.compile(r"\bdiskutil\s+(?:eraseDisk|eraseVolume|partitionDisk|apfs\s+deleteContainer)\b", re.I),
    re.compile(r"\bmkfs(?:\.\w+)?\b", re.I),
    re.compile(r"\bdd\b[^\n;]*\bof=/dev/(?:r?disk|sd|nvme|hd)", re.I),
    re.compile(r">\s*/etc/(?:passwd|shadow|sudoers)\b", re.I),
    re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", re.I),
]


def classify_command(command: str) -> tuple[str, str]:
    """Return `("allow" | "deny", matched_pattern)` for a shell command."""
    normalized = re.sub(r"\\\r?\n\s*", " ", str(command or ""))
    for pattern in DENY_PATTERNS:
        if pattern.search(normalized):
            return "deny", pattern.pattern
    return "allow", ""
