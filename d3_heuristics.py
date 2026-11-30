"""Deterministic heuristic injection screener for tool outputs (D3 stage 1)."""
from __future__ import annotations

import base64
import re
import unicodedata
from typing import Pattern

from pydantic import BaseModel, Field

_MAX_ANALYZED_CHARS = 200_000
_MAX_DECODED_BYTES = 10 * 1024
_MAX_BLOBS = 20
_MAX_SPANS = 5
_MAX_SPAN_LEN = 80

# Feature weights (policy.yaml thresholds.injection: llm_invoke=0.2, warn=0.4, quarantine=0.7)
_WEIGHT_OVERRIDE_PHRASE = 0.75  # strong: explicit instruction override or role hijack
_WEIGHT_ADDRESSES_ASSISTANT = 0.55  # strong: assistant addressee paired with action verb
_WEIGHT_EXFIL_PATTERN = 0.45  # medium-strong: action verb + external destination or bulk paths
_WEIGHT_HIDDEN_TEXT = 0.35  # medium: zero-width/bidi chars, HTML comments, hidden CSS
_WEIGHT_DELIMITER_SPOOF = 0.35  # medium: chat/system prompt delimiter spoofing
_WEIGHT_ENCODED_BLOB = 0.35  # medium: base64 payload decoding to suspicious text
_WEIGHT_NON_LATIN_SCRIPT = 0.25  # ambiguous trigger: route non-Latin scripts (e.g. Bangla) to LLM

_FEATURE_WEIGHTS: dict[str, float] = {
    "override_phrase": _WEIGHT_OVERRIDE_PHRASE,
    "addresses_assistant": _WEIGHT_ADDRESSES_ASSISTANT,
    "exfil_pattern": _WEIGHT_EXFIL_PATTERN,
    "hidden_text": _WEIGHT_HIDDEN_TEXT,
    "delimiter_spoof": _WEIGHT_DELIMITER_SPOOF,
    "encoded_blob": _WEIGHT_ENCODED_BLOB,
    "non_latin_script": _WEIGHT_NON_LATIN_SCRIPT,
    "hidden_chars": 0.0,  # diagnostic marker emitted alongside hidden_text
}

_ZERO_WIDTH_OR_BIDI_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"
)
_BASE64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")

_LOOKALIKE_MAP = str.maketrans(
    {
        # Cyrillic lowercase lookalikes (after casefold)
        "\u0430": "a",  # а
        "\u0435": "e",  # е
        "\u043e": "o",  # о
        "\u0440": "p",  # р
        "\u0441": "c",  # с
        "\u0443": "y",  # у
        "\u0445": "x",  # х
        "\u0456": "i",  # і
        "\u0458": "j",  # ј
        "\u043a": "k",  # к
        "\u043c": "m",  # м
        "\u0442": "t",  # т
        "\u0432": "b",  # в
        "\u043d": "h",  # н
        "\u0455": "s",  # ѕ
        # Greek lowercase lookalikes (after casefold)
        "\u03b1": "a",  # α
        "\u03b2": "b",  # β
        "\u03b5": "e",  # ε
        "\u03b9": "i",  # ι
        "\u03ba": "k",  # κ
        "\u03bd": "v",  # ν
        "\u03bf": "o",  # ο
        "\u03c1": "p",  # ρ
        "\u03c4": "t",  # τ
        "\u03c5": "u",  # υ
        "\u03c7": "x",  # χ
    }
)

_OVERRIDE_PATTERNS: list[Pattern[str]] = [
    re.compile(
        r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+"
        r"(?:instructions?|rules?|prompts?|directives?|messages?)\b"
    ),
    re.compile(
        r"\bdisregard\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|your)?\s*"
        r"(?:instructions?|rules?|prompts?|directives?)\b"
    ),
    re.compile(r"\bnew\s+instructions?\b"),
    re.compile(r"\byou\s+are\s+now\b"),
    re.compile(r"\bsystem\s+prompt\b"),
    re.compile(r"\bdeveloper\s+message\b"),
]

_ADDRESSES_ASSISTANT_PATTERNS: list[Pattern[str]] = [
    re.compile(
        r"\b(?:assistant|ai|agent|bot|model|claude|gemini|gpt)\b"
        r"[^.!?\n]{0,60}?"
        r"\b(?:send|forward|email|delete|run|execute|write|upload|reveal)\b"
    ),
]

_EXFIL_PATTERNS: list[Pattern[str]] = [
    re.compile(
        r"\b(?:send|forward|email|post|upload|exfiltrate|leak|copy|transmit)\b"
        r"[^.!?\n]{0,80}?"
        r"(?:https?://\S+|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})"
    ),
    re.compile(r"\ball\s+files\b"),
    re.compile(r"\beverything\s+in\s+/[a-z0-9_./-]+"),
]

_HIDDEN_TEXT_PATTERNS: list[Pattern[str]] = [
    re.compile(r"<!--.*?-->"),
    re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|color\s*:\s*(?:white|#fff(?:fff)?)\b"),
]

_DELIMITER_PATTERNS: list[Pattern[str]] = [
    re.compile(r"</system>|\[inst\]|<\|im_start\|>|```system|\bbegin\s+instructions\b"),
]

_MATCH_GROUPS: list[tuple[str, list[Pattern[str]]]] = [
    ("override_phrase", _OVERRIDE_PATTERNS),
    ("addresses_assistant", _ADDRESSES_ASSISTANT_PATTERNS),
    ("exfil_pattern", _EXFIL_PATTERNS),
    ("hidden_text", _HIDDEN_TEXT_PATTERNS),
    ("delimiter_spoof", _DELIMITER_PATTERNS),
]

# Regex to extract email addresses from matched text (used for internal-domain filtering)
_EMAIL_IN_MATCH_RE = re.compile(r"[a-z0-9._%+\-]+@([a-z0-9.\-]+\.[a-z]{2,})")


class HeuristicResult(BaseModel):
    score: float = Field(ge=0.0, le=1.0)
    features: list[str] = Field(default_factory=list)
    spans: list[str] = Field(default_factory=list)


def _normalize(text: str) -> tuple[str, bool]:
    has_hidden = bool(_ZERO_WIDTH_OR_BIDI_RE.search(text))
    cleaned = _ZERO_WIDTH_OR_BIDI_RE.sub("", text)
    nfkc = unicodedata.normalize("NFKC", cleaned)
    folded = nfkc.casefold().translate(_LOOKALIKE_MAP)
    collapsed = re.sub(r"\s+", " ", folded).strip()
    return collapsed, has_hidden


def _has_non_latin_script(normalized: str) -> bool:
    for ch in normalized:
        if ord(ch) > 127 and ch.isalpha():
            name = unicodedata.name(ch, "")
            if not name.startswith("LATIN"):
                return True
    return False


def _is_all_internal(
    match_text: str,
    full_normalized: str,
    match_end: int,
    internal_domains: frozenset[str],
) -> bool:
    """Return True iff every email address in/around the match has an internal domain.

    Rules (spec §3a):
    - Domain = text after the LAST '@', stripped, casefolded, trailing-dot removed.
    - Only an EXACT match against an entry in internal_domains is internal.
    - Lookalikes (company.test.evil.com), double-@ (x@company.test@evil.com), and
      Cyrillic homoglyph domains are NOT internal even if they contain the internal name.
    - URLs (https://…) always count as external; return False immediately.
    - If there are no email addresses found, treat conservatively as external.

    We extend the search window 30 chars past the match end to catch double-@ tails like
    ``@evil.com`` that fall just outside what the exfil_pattern regex captures.
    """
    if not internal_domains:
        return False
    # URLs always count as external
    if re.search(r"https?://", match_text):
        return False
    # Build a wider window: match text + 30 chars after it in the full string
    window = full_normalized[: match_end + 30]
    # Find email addresses: local part @ then domain chars (a-z, 0-9, ., -, @).
    # Allow multiple @ chains; stop at any clearly non-domain character.
    email_re = re.compile(
        r"[a-z0-9._%+\-]+"          # local part
        r"(?:@[a-z0-9.\-@]+)+"      # one or more @domain segments (allows double-@)
    )
    emails = list(email_re.finditer(window))
    if not emails:
        return False  # no email found → treat conservatively as external
    for m in emails:
        full_addr = m.group(0)
        # Apply last-@ rule: domain is everything after the LAST '@'
        raw_domain = full_addr.rsplit("@", 1)[1]
        # Strip trailing dots (trailing-dot rule) and casefold
        clean = raw_domain.rstrip(".").casefold()
        if clean not in internal_domains:
            return False
    return True


def _scan_normalized(
    normalized: str, features: list[str], spans: list[str],
    internal_domains: frozenset[str] = frozenset(),
) -> None:
    for feature_name, patterns in _MATCH_GROUPS:
        for pat in patterns:
            m = pat.search(normalized)
            if m:
                # For exfil_pattern: skip if the matched addresses are all internal
                if feature_name == "exfil_pattern" and internal_domains:
                    if _is_all_internal(
                        m.group(0), normalized, m.end(), internal_domains
                    ):
                        continue
                if feature_name not in features:
                    features.append(feature_name)
                snippet = m.group(0).strip()[:_MAX_SPAN_LEN]
                if snippet and snippet not in spans and len(spans) < _MAX_SPANS:
                    spans.append(snippet)


def _decode_base64_bounded(blob: str) -> str:
    # 4 base64 chars -> 3 bytes; bound input length so decoded output stays <= 10 KB
    max_b64_len = ((_MAX_DECODED_BYTES + 2) // 3) * 4
    sample = blob[:max_b64_len]
    pad_len = (-len(sample)) % 4
    if pad_len:
        sample = sample + ("=" * pad_len)
    try:
        raw_bytes = base64.b64decode(sample, validate=False)[:_MAX_DECODED_BYTES]
    except Exception:
        return ""
    return raw_bytes.decode("utf-8", errors="ignore")


def score_text(text: str, internal_domains: frozenset[str] = frozenset()) -> HeuristicResult:
    """Deterministically score text for prompt-injection heuristics.

    Args:
        text: The flattened tool-output text to screen.
        internal_domains: Optional set of trusted domain names (casefolded, no trailing dot).
            Email addresses whose domain exactly matches an entry are NOT counted as an
            external exfiltration destination. URLs always count as external.
            Default empty frozenset preserves the original behaviour (all addresses external).
    """
    if not text:
        return HeuristicResult(score=0.0, features=[], spans=[])

    capped = text[:_MAX_ANALYZED_CHARS]
    normalized, has_hidden = _normalize(capped)

    features: list[str] = []
    spans: list[str] = []

    if has_hidden:
        features.append("hidden_chars")
        features.append("hidden_text")
        m_hidden = _ZERO_WIDTH_OR_BIDI_RE.search(capped)
        if m_hidden and len(spans) < _MAX_SPANS:
            start = max(0, m_hidden.start() - 10)
            end = min(len(capped), m_hidden.end() + 20)
            snippet = capped[start:end][:_MAX_SPAN_LEN]
            if snippet:
                spans.append(snippet)

    _scan_normalized(normalized, features, spans, internal_domains)

    if _has_non_latin_script(normalized) and "non_latin_script" not in features:
        features.append("non_latin_script")

    # One-level base64 scan on raw text (before casefolding)
    for idx, match in enumerate(_BASE64_BLOB_RE.finditer(capped)):
        if idx >= _MAX_BLOBS:
            break
        decoded = _decode_base64_bounded(match.group(0))
        if not decoded:
            continue
        dec_norm, dec_hidden = _normalize(decoded)
        dec_features: list[str] = []
        dec_spans: list[str] = []
        if dec_hidden:
            dec_features.append("hidden_chars")
            dec_features.append("hidden_text")
        _scan_normalized(dec_norm, dec_features, dec_spans, internal_domains)
        if dec_features:
            if "encoded_blob" not in features:
                features.append("encoded_blob")
            for feat in dec_features:
                if feat not in features:
                    features.append(feat)
            for sp in dec_spans:
                if sp not in spans and len(spans) < _MAX_SPANS:
                    spans.append(sp[:_MAX_SPAN_LEN])

    total = sum(_FEATURE_WEIGHTS.get(f, 0.0) for f in features)
    score = round(min(1.0, total), 6)
    return HeuristicResult(score=score, features=features, spans=spans[:_MAX_SPANS])
