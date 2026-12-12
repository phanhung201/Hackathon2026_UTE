"""Text masker and unmasker for anonymizing sensitive entities."""

from __future__ import annotations

import re
from typing import Iterable

from .regex_detector import normalize_label

VALID_MODES = frozenset({"placeholder", "stars", "partial"})


def _partial_mask(value: str, label: str = "", subtype: str | None = None) -> str:
    """Partially mask a sensitive string while preserving format-specific recognizable hints."""
    if not value:
        return "***"

    if subtype == "email" or ("@" in value and "." in value.split("@", 1)[-1] and "://" not in value):
        local, domain = value.split("@", 1)
        prefix = local[0] if local else ""
        return f"{prefix}***@{domain}"

    if subtype == "credit_card":
        digits = re.sub(r"\D", "", value)
        last4 = digits[-4:] if len(digits) >= 4 else value[-4:]
        if "-" in value:
            return f"****-****-****-{last4}"
        if " " in value:
            return f"**** **** **** {last4}"
        return f"************{last4}"

    if subtype == "bank_account":
        if len(value) <= 4:
            return "***"
        return f"{'*' * (len(value) - 4)}{value[-4:]}"

    if subtype == "phone":
        if len(value) <= 6:
            return "***"
        return f"{value[:3]}****{value[-3:]}"

    if subtype in {"cccd", "passport", "tax_id", "mssv"}:
        if len(value) <= 4:
            return "***"
        if len(value) <= 7:
            return f"{value[:2]}***{value[-2:]}"
        return f"{value[:3]}{'*' * (len(value) - 6)}{value[-3:]}"

    if subtype in {"api_key", "secret_assignment", "private_key"}:
        if len(value) <= 4:
            return "***"
        return f"{value[:4]}***"

    if subtype == "db_uri" and "://" in value:
        scheme, rest = value.split("://", 1)
        if "@" in rest:
            _, host_part = rest.split("@", 1)
            return f"{scheme}://***:***@{host_part}"
        return f"{scheme}://***"

    if subtype == "ip_port":
        parts = value.split(".")
        if len(parts) == 4:
            last = parts[3]
            return f"{parts[0]}.*.*.{last}"

    length = len(value)
    if length <= 4:
        return "***"
    if length <= 7:
        return f"{value[0]}***{value[-1]}"
    return f"{value[:3]}****{value[-3:]}"


def _resolve_target_entities(
    text: str,
    entities: list[dict],
    selected_labels: Iterable[str] | None,
    selected_indices: Iterable[int] | None,
) -> list[dict]:
    """Filter entities by user selection and normalize spans to non-overlapping sorted order."""
    label_filter: set[str] | None = None
    if selected_labels is not None:
        label_filter = {normalize_label(lbl) for lbl in selected_labels}

    index_filter: set[int] | None = set(selected_indices) if selected_indices is not None else None

    selected: list[dict] = []
    for idx, ent in enumerate(entities or []):
        if index_filter is not None and idx not in index_filter:
            continue

        norm_label = normalize_label(ent.get("label", ""))
        if label_filter is not None and norm_label not in label_filter:
            continue

        start = ent.get("start")
        end = ent.get("end")
        ent_text = ent.get("text", "")

        if isinstance(start, int) and isinstance(end, int) and 0 <= start < end <= len(text):
            selected.append(
                {
                    "start": start,
                    "end": end,
                    "text": ent_text or text[start:end],
                    "label": norm_label,
                    "subtype": ent.get("subtype"),
                }
            )
        elif ent_text:
            pos = 0
            step = len(ent_text)
            while True:
                found = text.find(ent_text, pos)
                if found == -1:
                    break
                selected.append(
                    {
                        "start": found,
                        "end": found + step,
                        "text": ent_text,
                        "label": norm_label,
                        "subtype": ent.get("subtype"),
                    }
                )
                pos = found + step

    # Sort by start ascending, longer span first on tie, then drop overlaps
    selected.sort(key=lambda e: (e["start"], -(e["end"] - e["start"])))
    non_overlapping: list[dict] = []
    last_end = 0
    for ent in selected:
        if ent["start"] >= last_end:
            non_overlapping.append(ent)
            last_end = ent["end"]

    return non_overlapping


def mask_text(
    text: str,
    entities: list[dict],
    mode: str = "placeholder",
    selected_labels: Iterable[str] | None = None,
    selected_indices: Iterable[int] | None = None,
    star_replacement: str = "***",
) -> dict:
    """Mask selected entities in text using 'placeholder', 'stars', or 'partial' mode."""
    if mode not in VALID_MODES:
        raise ValueError(f"Unsupported mask mode '{mode}'. Expected one of {sorted(VALID_MODES)}.")

    if not text or not entities:
        return {"masked_text": text, "mapping": {}, "masked_count": 0}

    targets = _resolve_target_entities(text, entities, selected_labels, selected_indices)
    if not targets:
        return {"masked_text": text, "mapping": {}, "masked_count": 0}

    label_counters: dict[str, int] = {}
    value_to_placeholder: dict[tuple[str, str], str] = {}
    mapping: dict[str, str] = {}

    parts: list[str] = []
    cursor = 0

    for ent in targets:
        start, end = ent["start"], ent["end"]
        original = text[start:end]
        label = ent["label"]

        parts.append(text[cursor:start])

        if mode == "placeholder":
            key = (label, original)
            if key not in value_to_placeholder:
                count = label_counters.get(label, 0) + 1
                label_counters[label] = count
                tag = f"[{label.upper()}_{count}]"
                value_to_placeholder[key] = tag
                mapping[tag] = original
            replacement = value_to_placeholder[key]
        elif mode == "stars":
            replacement = star_replacement
        else:  # partial
            replacement = _partial_mask(original, label=label, subtype=ent.get("subtype"))

        parts.append(replacement)
        cursor = end

    parts.append(text[cursor:])

    return {
        "masked_text": "".join(parts),
        "mapping": mapping,
        "masked_count": len(targets),
    }


def unmask_text(masked_text: str, mapping: dict[str, str]) -> str:
    """Restore placeholder tokens in masked_text back to their original values."""
    if not masked_text or not mapping:
        return masked_text

    # Sort longest placeholder first so [PERSON_10] is matched before [PERSON_1]
    escaped = [re.escape(key) for key in sorted(mapping.keys(), key=len, reverse=True)]
    pattern = re.compile("|".join(escaped))
    return pattern.sub(lambda m: mapping[m.group(0)], masked_text)
