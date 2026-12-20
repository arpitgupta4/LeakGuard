import hashlib
import math
import re
from collections import Counter

RULES = [
    ("AWS Access Key", "CRITICAL", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", "CRITICAL", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("OpenAI / API Key", "HIGH", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("Slack Token", "HIGH", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    (
        "Private Key Header",
        "CRITICAL",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ),
]

TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{24,}")
ENTROPY_THRESHOLD = 4.3


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def mask_secret(value: str) -> str:
    if len(value) <= 6:
        return "*" * len(value)
    return f"{value[:3]}{'*' * (len(value) - 5)}{value[-2:]}"


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def scan_text(text: str) -> list:
    findings = []
    seen = set()

    for line_no, line in enumerate(text.splitlines(), start=1):
        matched_spans = []

        # 1. Exact regex signature matches
        for rule_name, severity, pattern in RULES:
            for match in pattern.finditer(line):
                raw = match.group(0)
                matched_spans.append(match.span())
                digest = fingerprint(raw)
                key = (line_no, digest)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    {
                        "line": line_no,
                        "rule": rule_name,
                        "severity": severity,
                        "masked_value": mask_secret(raw),
                        "sha256_hash": digest,
                        "entropy": round(shannon_entropy(raw), 3),
                    }
                )

        # 2. Catch unknown high-entropy tokens (skip anything overlapping a regex match)
        for match in TOKEN_RE.finditer(line):
            start, end = match.span()
            if any(start < m_end and end > m_start for m_start, m_end in matched_spans):
                continue
            raw = match.group(0)
            digest = fingerprint(raw)
            key = (line_no, digest)
            if key in seen:
                continue
            ent = shannon_entropy(raw)
            if ent >= ENTROPY_THRESHOLD:
                seen.add(key)
                findings.append(
                    {
                        "line": line_no,
                        "rule": "High-Entropy Secret",
                        "severity": "MEDIUM",
                        "masked_value": mask_secret(raw),
                        "sha256_hash": digest,
                        "entropy": round(ent, 3),
                    }
                )

    return findings
