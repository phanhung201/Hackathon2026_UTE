"""Risk analyzer: counts sensitive labels and determines warning severity."""

from __future__ import annotations

from .regex_detector import STANDARD_LABELS, normalize_label

_CRITICAL_LABELS = frozenset({"CREDENTIAL", "SERVER_INFO"})


def analyze_risk(entities: list[dict]) -> dict:
    """Count entities by standard label and classify overall leakage risk."""
    all_label_counts: dict[str, int] = {label: 0 for label in STANDARD_LABELS}
    extra_counts: dict[str, int] = {}

    for ent in entities or []:
        label = normalize_label(ent.get("label", ""))
        if label in all_label_counts:
            all_label_counts[label] += 1
        elif label:
            extra_counts[label] = extra_counts.get(label, 0) + 1

    counts: dict[str, int] = {k: v for k, v in all_label_counts.items() if v > 0}
    counts.update(extra_counts)

    total_entities = sum(counts.values())
    distinct_labels = len(counts)

    if total_entities == 0:
        return {
            "level": "SAFE",
            "level_vi": "An toàn",
            "total_entities": 0,
            "counts": {},
            "all_label_counts": all_label_counts,
            "distinct_labels": 0,
            "reasons": ["Không phát hiện dữ liệu nhạy cảm hoặc thông tin nội bộ."],
            "recommendation": "Bạn có thể gửi nội dung này lên nền tảng AI công cộng.",
        }

    reasons: list[str] = []
    has_credential = counts.get("CREDENTIAL", 0) > 0
    has_server_info = counts.get("SERVER_INFO", 0) > 0

    if has_credential:
        reasons.append(
            f"Phát hiện {counts['CREDENTIAL']} thông tin xác thực/bí mật (CREDENTIAL) có nguy cơ lộ quyền truy cập."
        )
    if has_server_info:
        reasons.append(
<<<<<<< HEAD
            f"Phát hiện {counts['SERVER_INFO']} thông tin hạ tầng/máy chủ (SERVER_INFO) có thể làm lộ hệ thống nội bộ."
=======
            f"Phát hiện {counts['Server_Info']} thông tin hạ tầng/máy chủ (server_info) có thể làm lộ hệ thống nội bộ."
>>>>>>> dc4ea73 (cap nhat giao dien)
        )
    if distinct_labels >= 3:
        reasons.append(
            f"Nội dung chứa đồng thời {distinct_labels} nhóm dữ liệu nhạy cảm khác nhau, làm tăng rủi ro rò rỉ tổng hợp."
        )

    for label, count in counts.items():
        if label not in _CRITICAL_LABELS:
            reasons.append(f"Phát hiện {count} mục thuộc nhóm {label}.")

    if has_credential or has_server_info or distinct_labels >= 3:
        level = "DANGER"
        level_vi = "Nguy hiểm"
        recommendation = (
            "Không nên gửi nguyên văn lên AI công cộng. Hãy mã hóa hoặc ẩn danh các mục được cảnh báo trước khi gửi."
        )
    else:
        level = "WARNING"
        level_vi = "Cảnh báo"
        recommendation = (
            "Nội dung có chứa thông tin cá nhân/tài chính/nội bộ. Nên che hoặc ẩn danh trước khi gửi lên AI công cộng."
        )

    return {
        "level": level,
        "level_vi": level_vi,
        "total_entities": total_entities,
        "counts": counts,
        "all_label_counts": all_label_counts,
        "distinct_labels": distinct_labels,
        "reasons": reasons,
        "recommendation": recommendation,
    }
