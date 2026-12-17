"""Credentials written to logs.

A token, password or API key that reaches a log is a leaked credential:
anyone with log access (support staff, a log vendor, whoever reads a
crash dump) can use it. That's why this is its own check rather than part
of PCAT-PII-LOG: the fix is to rotate the credential and scrub the logs,
not to mask a personal field.

Flags a credential-shaped variable interpolated into a logging/print call.
Only values count: the same word inside the message text ("token
refreshed") is not a leak, so string literals are dropped before matching,
keeping just the {expressions} of f-strings.
"""

from __future__ import annotations

import re
from pathlib import Path

from scanner.checks.base import Check, make_finding
from scanner.checks.pii_logs import LOG_CALL_RE
from scanner.finding import Finding
from scanner.util import iter_text_files, read_text_safe, relative_asset_path

CHECK_ID = "PCAT-SECRET-LOG"

# The credential word has to END the identifier: access_token and
# client_secret match, token_count and password_hash don't.
_CREDENTIAL_VAR_RE = re.compile(
    r"(?i)\b\w*(token|secret|password|passwd|api_?key|authorization)\b"
)

_STRING_LITERAL_RE = re.compile(r"""(['"])(.*?)\1""")
_FSTRING_EXPR_RE = re.compile(r"\{([^{}]*)\}")


def _values_only(call_args: str) -> str:
    """Replace each string literal with the {expressions} it contains."""
    return _STRING_LITERAL_RE.sub(
        lambda m: " ".join(_FSTRING_EXPR_RE.findall(m.group(2))), call_args
    )


class SecretInLogsCheck(Check):
    check_id = CHECK_ID

    def run(self, target: Path) -> list[Finding]:
        findings: list[Finding] = []
        for path in iter_text_files(target, include_docs=False):
            text = read_text_safe(path)
            if text is None:
                continue
            rel = relative_asset_path(path, target)
            for lineno, line in enumerate(text.splitlines(), start=1):
                call = LOG_CALL_RE.search(line)
                if not call:
                    continue
                var_match = _CREDENTIAL_VAR_RE.search(_values_only(line[call.end():]))
                if var_match:
                    findings.append(
                        make_finding(
                            CHECK_ID,
                            affected_asset=str(rel),
                            evidence=(
                                f"A credential-shaped value (`{var_match.group(0)}`) is "
                                "interpolated into a logging call."
                            ),
                            line=lineno,
                        )
                    )
        return findings
