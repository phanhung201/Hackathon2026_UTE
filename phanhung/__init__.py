"""Role 2 package: Regex detection, risk analysis, and text masking/unmasking."""

from __future__ import annotations

from typing import Iterable

from .regex_detector import (
    DOMAIN_LABELS_VI,
    LABEL_PRIORITY,
    STANDARD_LABELS,
    SUBTYPE_DOMAINS,
    detect_by_regex,
    merge_entities,
    normalize_label,
)
from .risk_analyzer import analyze_risk
from .text_masker import mask_text, unmask_text

__all__ = [
    "STANDARD_LABELS",
    "SUBTYPE_DOMAINS",
    "DOMAIN_LABELS_VI",
    "LABEL_PRIORITY",
    "normalize_label",
    "detect_by_regex",
    "merge_entities",
    "analyze_risk",
    "mask_text",
    "unmask_text",
    "analyze_and_mask",
]


def analyze_and_mask(
    text: str,
    ai_entities: list[dict] | None = None,
    mode: str = "placeholder",
    selected_labels: Iterable[str] | None = None,
    selected_indices: Iterable[int] | None = None,
) -> dict:
    """Run the full Role 2 pipeline: detect/merge -> analyze risk -> mask text."""
    entities = merge_entities(text, ai_entities)
    risk = analyze_risk(entities)
    masked = mask_text(
        text,
        entities,
        mode=mode,
        selected_labels=selected_labels,
        selected_indices=selected_indices,
    )
    return {
        "entities": entities,
        "risk": risk,
        "masked_text": masked["masked_text"],
        "mapping": masked["mapping"],
        "masked_count": masked["masked_count"],
    }
