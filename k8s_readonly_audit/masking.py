"""Recognise credential-like values and reduce them to something safe to write down."""

import hashlib
import hmac
import re
import secrets

NAME_HINT = re.compile(r"(passw(or)?d|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|"
                       r"client[_-]?secret|credential|auth[_-]?key|encryption[_-]?key|signing[_-]?key|conn(ection)?[_-]?str)",
                       re.I)
NAME_SAFE = re.compile(r"(_file|_path|_dir|_name|_url|_uri|_host|_port|_enabled|_ttl|_expiry|_expires|_length|_policy|"
                       r"_type|_header|_endpoint|secret_name|secretname|key_id|keyid|_issuer|_audience|_algorithm)$", re.I)

VALUE_PATTERNS = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----")),
    ("JSON Web Token", re.compile(r"\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[0-9A-Za-z_]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe secret key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    ("password in a connection address", re.compile(r"\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@]{1,64}:([^\s:/@]{3,})@[\w.\-]+")),
    ("bearer token", re.compile(r"\b[Bb]earer\s+([A-Za-z0-9._\-]{20,})")),
    ("basic authorisation header", re.compile(r"\bBasic\s+([A-Za-z0-9+/]{16,}={0,2})")),
]
ASSIGNMENT = re.compile(r"(?i)[\"']?\b([\w.\-]*(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
                        r"client[_-]?secret)[\w.\-]*)[\"']?\s*[:=]\s*[\"']?([^\s\"',;&}{]{6,})")
PLACEHOLDER = re.compile(r"^(\$\{.*\}|\$\(.*\)|\{\{.*\}\}|<.*>|%.*%|changeme|change_me|example|none|null|true|false|"
                         r"x{3,}|\*{3,}|redacted|todo|your[-_].*|/[\w./\-]+)$", re.I)


# A fresh random key per run, never written anywhere. The fingerprint matches the same value within one
# report, but a reader of the report cannot test password guesses against it (no plain hash, no first letters).
_RUN_KEY = secrets.token_bytes(32)


def mask(value):
    """Enough to recognise the value again within one report, never enough to use or guess it."""
    value = str(value)
    digest = hmac.new(_RUN_KEY, value.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:8]
    return f"*** ({len(value)} characters, fingerprint {digest})"


def looks_like_placeholder(value):
    value = str(value).strip()
    return len(value) < 4 or bool(PLACEHOLDER.match(value))


def classify_named_value(name, value):
    """Reason why a (name, value) pair looks like a stored credential, or None."""
    if value is None:
        return None
    value = str(value)
    for label, pattern in VALUE_PATTERNS:
        if pattern.search(value):
            return label
    if NAME_HINT.search(name) and not NAME_SAFE.search(name) and not looks_like_placeholder(value):
        return "name suggests a credential"
    return None


def scan_text(text):
    """Credential-like items in free text (a ConfigMap file, a log line): list of (reason, masked value)."""
    hits = []
    for label, pattern in VALUE_PATTERNS:
        for match in pattern.finditer(text):
            secret = match.group(match.lastindex or 0)
            hits.append((label, mask(secret)))
    for match in ASSIGNMENT.finditer(text):
        name, value = match.group(1), match.group(2)
        if NAME_SAFE.search(name) or looks_like_placeholder(value):
            continue
        hits.append((f"value assigned to '{name}'", mask(value)))
    seen, unique = set(), []
    for hit in hits:
        if hit[1] not in seen:
            seen.add(hit[1])
            unique.append(hit)
    return unique
