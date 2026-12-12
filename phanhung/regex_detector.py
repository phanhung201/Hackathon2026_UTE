"""Regex-based sensitive data detector and AI+Regex entity merger."""

from __future__ import annotations

import re
from typing import Iterable

STANDARD_LABELS: tuple[str, ...] = (
<<<<<<< HEAD
    "PERSON",
    "ADDRESS",
    "ID_PERSON",
    "FINANCIAL",
    "SERVER_INFO",
    "CREDENTIAL",
=======
    "Person",
    "Address",
    "ID_Person",
    "Financial",
    "Server_Info",
    "Credential",
>>>>>>> dc4ea73 (cap nhat giao dien)
)

LABEL_ALIASES: dict[str, str] = {label.lower(): label for label in STANDARD_LABELS}

LABEL_PRIORITY: dict[str, int] = {
<<<<<<< HEAD
    "CREDENTIAL": 6,
    "SERVER_INFO": 5,
    "FINANCIAL": 4,
    "ID_PERSON": 3,
    "ADDRESS": 2,
    "PERSON": 1,
=======
    "Credential": 7,
    "Server_Info": 6,
    "Financial": 5,
    "ID_Person": 4,
    "Address": 2,
    "Person": 1,
>>>>>>> dc4ea73 (cap nhat giao dien)
}

_BIO_PREFIX_RE = re.compile(r"^[BIES]-", re.IGNORECASE)

# Compiled regex rules: (label, subtype, pattern, group_index)
_RAW_RULES: list[tuple[str, str, re.Pattern[str], int]] = [
    # --- CREDENTIAL ---
    (
        "CREDENTIAL",
        "api_key",
        re.compile(
            r"(?:"
            r"sk-[A-Za-z0-9_-]{16,}"
            r"|AIza[0-9A-Za-z_-]{20,}"
            r"|gh[po]_[A-Za-z0-9]{20,}"
            r"|AKIA[0-9A-Z]{16}"
            r"|eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
            r"|Bearer\s+[A-Za-z0-9._-]{10,}"
            r")"
        ),
        0,
    ),
    (
        "CREDENTIAL",
        "secret_assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|mat_khau|mật\s*khẩu|api_key|apikey|secret|access_token|token)"
            r"\s*[:=]\s*['\"]?([^\s'\",;]{4,})['\"]?"
        ),
        1,
    ),
<<<<<<< HEAD
    # --- SERVER_INFO ---
    (
        "SERVER_INFO",
=======
    # --- Server_Info ---
    (
        "Server_Info",
>>>>>>> dc4ea73 (cap nhat giao dien)
        "db_uri",
        re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s'\"<>]+", re.IGNORECASE),
        0,
    ),
    (
<<<<<<< HEAD
        "SERVER_INFO",
=======
        "Server_Info",
>>>>>>> dc4ea73 (cap nhat giao dien)
        "internal_host",
        re.compile(
            r"(?:"
            r"https?://(?:localhost|[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*):\d{2,5}(?:/[^\s'\"<>]*)?"
            r"|\blocalhost:\d{2,5}\b"
            r"|\b[a-zA-Z0-9-]+\.(?:local|internal|corp|lan):\d{2,5}\b"
            r")",
            re.IGNORECASE,
        ),
        0,
    ),
    (
<<<<<<< HEAD
        "SERVER_INFO",
=======
        "Server_Info",
>>>>>>> dc4ea73 (cap nhat giao dien)
        "ip_port",
        re.compile(
            r"(?<!\d)"
            r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
            r"(?::(?:6553[0-5]|655[0-2]\d|65[0-4]\d{2}|6[0-4]\d{3}|[1-5]?\d{1,4}))?"
            r"(?!\d)"
        ),
        0,
    ),
    # --- FINANCIAL ---
    (
        "FINANCIAL",
        "credit_card",
        re.compile(r"(?<!\d)(?:\d{4}[-\s]?){3}\d{4}(?!\d)"),
        0,
    ),
    (
        "FINANCIAL",
        "bank_account",
        re.compile(
            r"(?i)\b(?:stk|số\s*tài\s*khoản|so\s*tai\s*khoan|tài\s*khoản|account"
            r"|vcb|vietcombank|techcombank|bidv|mb|mbbank|acb|vpbank|tpbank|vietinbank|agribank|sacombank)"
            r"(?:\s*(?:ngân\s*hàng|nh)?\s*[:\-]?\s*|\s+là\s+|\s+)"
            r"(\d{8,16})(?!\d)"
        ),
        1,
    ),
    # --- ID_PERSON (CCCD / CMND only) ---
    (
        "ID_PERSON",
        "cccd",
        re.compile(
            r"(?i)\b(?:cccd|cmnd|căn\s*cước(?:\s*công\s*dân)?|chứng\s*minh(?:\s*nhân\s*dân)?)"
            r"(?:\s*(?:cũ|mới|số|so)?\s*[:\-]?\s*|\s+)"
            r"(\d{12}|\d{9})(?!\d)"
        ),
        1,
    ),
    (
        "ID_PERSON",
        "cccd",
        re.compile(r"(?<!\d)(?:00[1-9]|0[1-8]\d|09[0-6])\d{9}(?!\d)"),
        0,
    ),
    # --- PERSON (Email & VN Phone) ---
    (
        "PERSON",
        "email",
        re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
        0,
    ),
    (
        "PERSON",
        "phone",
        re.compile(r"(?<!\d)(?:\+?84[\s.-]?|0)(?:3|5|7|8|9)\d(?:[\s.-]?\d){7}(?!\d)"),
        0,
    ),
]


def normalize_label(label: str) -> str:
    """Normalize a label name to one of the 6 standard AI labels when possible."""
    if not isinstance(label, str):
        return str(label)
    cleaned = label.strip()
    cleaned = _BIO_PREFIX_RE.sub("", cleaned).strip()
    return LABEL_ALIASES.get(cleaned.lower(), cleaned)


def _entity_sort_key(entity: dict) -> tuple[int, int, int, int]:
    """Sort key for overlap resolution: higher priority, longer span, earlier start, regex tie-break."""
    priority = LABEL_PRIORITY.get(entity.get("label", ""), 0)
    span_len = entity["end"] - entity["start"]
    source_rank = 1 if entity.get("source") == "regex" else 0
    return (-priority, -span_len, entity["start"], -source_rank)


def _resolve_overlaps(entities: Iterable[dict]) -> list[dict]:
    """Remove overlapping entities, keeping higher-priority and longer spans."""
    candidates = [
        e for e in entities
        if isinstance(e.get("start"), int) and isinstance(e.get("end"), int) and e["end"] > e["start"]
    ]
    candidates.sort(key=_entity_sort_key)

    kept: list[dict] = []
    for cand in candidates:
        c_start, c_end = cand["start"], cand["end"]
        overlaps = any(not (c_end <= k["start"] or c_start >= k["end"]) for k in kept)
        if not overlaps:
            kept.append(cand)

    kept.sort(key=lambda e: (e["start"], e["end"]))
    return kept


def detect_by_regex(text: str) -> list[dict]:
    """Detect structured sensitive entities in text using compiled regex patterns."""
    if not text:
        return []

    raw_matches: list[dict] = []
    for label, subtype, pattern, group_idx in _RAW_RULES:
        for match in pattern.finditer(text):
            start = match.start(group_idx)
            end = match.end(group_idx)
            if start < 0 or end <= start:
                continue
            raw_matches.append(
                {
                    "text": text[start:end],
                    "label": label,
                    "start": start,
                    "end": end,
                    "source": "regex",
                    "subtype": subtype,
                }
            )

    return _resolve_overlaps(raw_matches)


def _locate_text_spans(text: str, needle: str) -> list[tuple[int, int]]:
    """Find all non-overlapping occurrences of needle in text."""
    if not needle:
        return []
    spans: list[tuple[int, int]] = []
    pos = 0
    step = len(needle)
    while True:
        idx = text.find(needle, pos)
        if idx == -1:
            break
        spans.append((idx, idx + step))
        pos = idx + step
    return spans


def merge_entities(
    text: str,
    ai_entities: list[dict] | None,
    regex_entities: list[dict] | None = None,
) -> list[dict]:
    """Merge AI-detected entities with regex-detected entities, resolving duplicates and overlaps."""
    if not text:
        return []

    resolved_regex = list(regex_entities) if regex_entities is not None else detect_by_regex(text)
    combined: list[dict] = []

    for ent in resolved_regex:
        ent_copy = dict(ent)
        ent_copy["label"] = normalize_label(ent_copy.get("label", ""))
        ent_copy.setdefault("source", "regex")
        combined.append(ent_copy)

    if ai_entities:
        for ent in ai_entities:
            ent_text = ent.get("text", "")
            norm_label = normalize_label(ent.get("label", ""))
            subtype = ent.get("subtype")
            start = ent.get("start")
            end = ent.get("end")

            if (
                isinstance(start, int)
                and isinstance(end, int)
                and 0 <= start < end <= len(text)
            ):
                combined.append(
                    {
                        "text": ent_text or text[start:end],
                        "label": norm_label,
                        "start": start,
                        "end": end,
                        "source": ent.get("source", "ai"),
                        "subtype": subtype,
                    }
                )
            elif ent_text:
                for s, e in _locate_text_spans(text, ent_text):
                    combined.append(
                        {
                            "text": ent_text,
                            "label": norm_label,
                            "start": s,
                            "end": e,
                            "source": ent.get("source", "ai"),
                            "subtype": subtype,
                        }
                    )

    return _resolve_overlaps(combined)
