"""Risk analyzer: counts sensitive labels/subtypes and determines warning severity."""

from __future__ import annotations

from .regex_detector import STANDARD_LABELS, normalize_label

_CRITICAL_LABELS = frozenset({"CREDENTIAL", "SERVER_INFO"})

_LABEL_WEIGHTS: dict[str, int] = {
    "CREDENTIAL": 45,
    "SERVER_INFO": 35,
    "FINANCIAL": 25,
    "ID_PERSON": 20,
    "ADDRESS": 12,
    "PERSON": 10,
}

_SUBTYPE_LABELS_VI: dict[str, str] = {
    "api_key": "API Key / Token",
    "private_key": "Private Key",
    "secret_assignment": "Mật khẩu / Secret",
    "db_uri": "Chuỗi kết nối CSDL",
    "internal_host": "Host/URL nội bộ",
    "ip_port": "Địa chỉ IP",
    "mac_address": "Địa chỉ MAC",
    "credit_card": "Số thẻ thanh toán",
    "bank_account": "Số tài khoản ngân hàng",
    "cccd": "CCCD / CMND",
    "passport": "Hộ chiếu",
    "tax_id": "MST / BHXH",
    "mssv": "Mã số sinh viên (MSSV)",
    "vn_address": "Địa chỉ cụ thể",
    "email": "Email",
    "phone": "Số điện thoại",
}


def analyze_risk(entities: list[dict]) -> dict:
    """Count entities by standard label & subtype and classify overall leakage risk."""
    all_label_counts: dict[str, int] = {label: 0 for label in STANDARD_LABELS}
    extra_counts: dict[str, int] = {}
    subtype_counts: dict[str, int] = {}

    for ent in entities or []:
        label = normalize_label(ent.get("label", ""))
        if label in all_label_counts:
            all_label_counts[label] += 1
        elif label:
            extra_counts[label] = extra_counts.get(label, 0) + 1

        subtype = ent.get("subtype")
        if subtype:
            subtype_counts[subtype] = subtype_counts.get(subtype, 0) + 1

    counts: dict[str, int] = {k: v for k, v in all_label_counts.items() if v > 0}
    counts.update(extra_counts)

    total_entities = sum(counts.values())
    distinct_labels = len(counts)

    if total_entities == 0:
        return {
            "level": "SAFE",
            "level_vi": "An toàn",
            "score": 0,
            "total_entities": 0,
            "counts": {},
            "all_label_counts": all_label_counts,
            "subtype_counts": {},
            "distinct_labels": 0,
            "reasons": ["Không phát hiện dữ liệu nhạy cảm hoặc thông tin nội bộ."],
            "recommendation": "Bạn có thể gửi nội dung này lên nền tảng AI công cộng.",
        }

    reasons: list[str] = []
    has_credential = counts.get("CREDENTIAL", 0) > 0
    has_server_info = counts.get("SERVER_INFO", 0) > 0
    has_credit_card = subtype_counts.get("credit_card", 0) > 0
    has_financial_and_id = counts.get("FINANCIAL", 0) > 0 and counts.get("ID_PERSON", 0) > 0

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
    if has_credit_card:
        reasons.append(
            f"Phát hiện {subtype_counts['credit_card']} số thẻ thanh toán (FINANCIAL) có độ nhạy cảm cao."
        )
    if has_financial_and_id:
        reasons.append(
            "Kết hợp đồng thời thông tin tài chính (FINANCIAL) và giấy tờ định danh (ID_PERSON), tăng nguy cơ giả mạo."
        )
    if distinct_labels >= 3:
        reasons.append(
            f"Nội dung chứa đồng thời {distinct_labels} nhóm dữ liệu nhạy cảm khác nhau, làm tăng rủi ro rò rỉ tổng hợp."
        )

    for label, count in counts.items():
        if label not in _CRITICAL_LABELS:
            reasons.append(f"Phát hiện {count} mục thuộc nhóm {label}.")

    if subtype_counts:
        breakdown = ", ".join(
            f"{_SUBTYPE_LABELS_VI.get(st, st)}: {cnt}"
            for st, cnt in subtype_counts.items()
        )
        reasons.append(f"Chi tiết định dạng cứng: {breakdown}.")

    raw_score = sum(_LABEL_WEIGHTS.get(lbl, 10) * cnt for lbl, cnt in counts.items())
    if distinct_labels >= 3:
        raw_score += 15
    score = min(100, raw_score)

    if (
        has_credential
        or has_server_info
        or has_credit_card
        or has_financial_and_id
        or distinct_labels >= 3
    ):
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
        "score": score,
        "total_entities": total_entities,
        "counts": counts,
        "all_label_counts": all_label_counts,
        "subtype_counts": subtype_counts,
        "distinct_labels": distinct_labels,
        "reasons": reasons,
        "recommendation": recommendation,
    }
