"""Hardcoded secrets and API keys.

Two tiers of pattern: high-confidence provider-specific formats (AWS keys,
GitHub/Slack tokens, PEM private key blocks), and a generic
name-looks-like-a-credential heuristic for anything assigned a literal
string. The generic tier is the noisier one, so it's filtered against an
obvious-placeholder list and against lines that are clearly pulling the
value from the environment rather than hardcoding it.
"""

from __future__ import annotations

import re
from pathlib import Path

from scanner.checks.base import Check, make_finding
from scanner.finding import Finding
from scanner.util import iter_text_files, read_text_safe, relative_asset_path

CHECK_ID = "PCAT-SECRET"

_PROVIDER_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")),
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("Private key block", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----")),
]

# No leading \b: real identifiers are routinely underscore-prefixed
# (db_password, admin_secret) and underscore counts as a word character,
# so a leading \b would never see a boundary there and the keyword would
# silently fail to match the common case.
_CREDENTIAL_NAME = r"(?i)(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*"

_GENERIC_CREDENTIAL_RE = re.compile(_CREDENTIAL_NAME + r"['\"]([^'\"\s]{6,})['\"]")

# Unquoted form (KEY=value in .env, key: value in YAML). Only trusted in
# config-style files: in code, an unquoted right-hand side is an expression
# (get_password(), settings.API_KEY), not a literal. The value must start
# with a letter or digit, so $VAR, ${VAR}, <placeholder> and YAML !tags are
# never read as a secret.
_UNQUOTED_CREDENTIAL_RE = re.compile(_CREDENTIAL_NAME + r"([A-Za-z0-9][^\s'\"#]{5,})")

_CONFIG_SUFFIXES = {".env", ".yml", ".yaml", ".ini", ".cfg", ".conf", ".sh"}

_PLACEHOLDER_RE = re.compile(
    r"(?i)^(changeme|change_me|xxx+|todo|example|placeholder|your[_-]?\w+[_-]?here|"
    r"<.*>|\$\{.*\}|none|null|true|false|yes|no|enabled|disabled)$"
)

_ENV_LOOKUP_HINTS = ("os.environ", "os.getenv", "process.env", "ENV[", "getenv(")


class HardcodedSecretsCheck(Check):
    check_id = CHECK_ID

    def run(self, target: Path) -> list[Finding]:
        findings: list[Finding] = []
        for path in iter_text_files(target):
            text = read_text_safe(path)
            if text is None:
                continue
            rel = relative_asset_path(path, target)
            for lineno, line in enumerate(text.splitlines(), start=1):
                if any(hint in line for hint in _ENV_LOOKUP_HINTS):
                    continue

                for label, pattern in _PROVIDER_PATTERNS:
                    match = pattern.search(line)
                    if match:
                        findings.append(
                            make_finding(
                                CHECK_ID,
                                affected_asset=str(rel),
                                evidence=f"{label} pattern matched: {_redact(match.group(0))}",
                                line=lineno,
                            )
                        )

                value = _literal_credential_value(line, path)
                if value is not None:
                    if not _PLACEHOLDER_RE.match(value):
                        findings.append(
                            make_finding(
                                CHECK_ID,
                                affected_asset=str(rel),
                                evidence=f"Literal value assigned to a credential-shaped name: {_redact(value)}",
                                line=lineno,
                            )
                        )
        return findings


def _is_config_file(path: Path) -> bool:
    name = path.name.lower()
    return (
        path.suffix.lower() in _CONFIG_SUFFIXES
        or name.startswith(".env")
        or name == "dockerfile"
        or name.startswith("dockerfile.")
        or name.endswith(".dockerfile")
    )


def _literal_credential_value(line: str, path: Path) -> str | None:
    """The literal value assigned to a credential-shaped name on this line,
    quoted anywhere or unquoted in a config-style file; None if neither."""
    match = _GENERIC_CREDENTIAL_RE.search(line)
    if match is None and _is_config_file(path):
        match = _UNQUOTED_CREDENTIAL_RE.search(line)
    return match.group(2) if match else None


def _redact(value: str) -> str:
    """Show enough of a matched secret to confirm the finding without
    reproducing the full credential in the report."""
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}{'*' * (len(value) - 8)}{value[-4:]}"
