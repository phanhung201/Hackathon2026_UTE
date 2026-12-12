import re

RISK_MAP = {
    "CREDENTIAL": "CRITICAL",
    "SERVER_INFO": "CRITICAL",
    "ID_PERSON": "CRITICAL",
    "INTERNAL": "HIGH",
    "FINANCIAL": "HIGH",
    "PERSON": "MEDIUM",
    "ADDRESS": "MEDIUM",
}

VN_UPPER = "A-ZÀÁÂÃÈÉÊÌÍÒÓÔÕÙÚĂĐĨŨƠƯẠẢẤẦẨẪẬẮẰẲẴẶẸẺẼỀỀỂỄỆỈỊỌỎỐỒỔỖỘỚỜỞỠỢỤỦỨỪỬỮỰỲỴÝỶỸ"
VN_LOWER = "a-zàáâãèéêìíòóôõùúăđĩũơưạảấầẩẫậắằẳẵặẹẻẽềềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵýỷỹ"

SURNAMES = (
    "Nguyễn|Trần|Lê|Phạm|Hoàng|Huỳnh|Phan|Vũ|Võ|Đặng|Bùi|Đỗ|Hồ|Ngô|Dương|Lý|"
    "Trương|Đinh|Hà|Kiều|Mai|Lương|Đoàn|Lâm|Châu|Cao|Thái"
)

# Thứ tự quan trọng: quét ADDRESS & INTERNAL trước để tránh PERSON bắt nhầm tên đường/dự án
REGEX_RULES = [
    # 1. CREDENTIAL: API key, token, webhook, JWT, biến môi trường, mật khẩu
    ("CREDENTIAL", r"\b(?:sk-[a-zA-Z0-9_-]{8,}|sk_live_[a-zA-Z0-9]{8,}|pk_[a-zA-Z0-9]{8,}|ghp_[a-zA-Z0-9]{8,}|glpat-[a-zA-Z0-9_-]{8,}|jnk_[a-zA-Z0-9]{8,}|dpl_[a-zA-Z0-9]{8,}|pypi-[a-zA-Z0-9_-]{8,}|tk_[a-zA-Z0-9]{8,}|stg_[a-zA-Z0-9]{8,}|svc_[a-zA-Z0-9_-]{8,})\b", 0),
    ("CREDENTIAL", r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b", 0),
    ("CREDENTIAL", r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+", 0),
    ("CREDENTIAL", r"\b(?:API_KEY|STRIPE_SECRET|AWS_SECRET_ACCESS_KEY|DB_PASS|DB_PASSWORD|JWT_SECRET|AZURE_CLIENT_SECRET|DEPLOY_TOKEN|STAGING_API_KEY|spring\.datasource\.password|internal\.api\.token)\s*=\s*['\"]?([^\s'\";#]+)['\"]?", 0),
    ("CREDENTIAL", r"://[^:\s/]+:([^@\s]+)@", 0),
    ("CREDENTIAL", r"(?:mật khẩu(?:\s+admin)?(?:\s+hiện\s+tại)?(?:\s+là)?|password(?:\s+là)?|unseal\s+key|secret(?:\s+là)?|dùng\s+key|token\s+Jenkins\s+là|vào\s+ticket:)\s*[:=]?\s*['\"]?([A-Za-z0-9!@#$%^&*_.\-/~]{6,})['\"]?", re.IGNORECASE),

    # 2. SERVER_INFO: IP, port, CIDR, tên miền/URL nội bộ
    ("SERVER_INFO", r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5}|/\d{1,2})?\b", 0),
    ("SERVER_INFO", r"(?:(?:https?|ldap|jdbc:[a-z]+)://)?\b[a-zA-Z0-9.-]+\.(?:internal|local|corp(?:\.vn)?|vn\.corp)(?::\d{2,5})?(?:/[^\s,'\")]+)?", re.IGNORECASE),

    # 3. ID_PERSON: CCCD 12 số, hộ chiếu, mã số thuế cá nhân
    ("ID_PERSON", r"\b0\d{11}\b", 0),
    ("ID_PERSON", r"(?:Hộ chiếu|Passport)\s*[:#]?\s*([A-Z]\d{7,8})\b", re.IGNORECASE),
    ("ID_PERSON", r"(?:MST cá nhân|MST)\s*[:#]?\s*(\d{10}(?:-\d{3})?)\b", re.IGNORECASE),

    # 4. FINANCIAL: Tiền VNĐ/USD (nhiều dấu chấm) và số tài khoản ngân hàng
    ("FINANCIAL", r"\b\d+(?:[.,]\d{3})*(?:[.,]\d+)?\s?(?:tỷ|triệu|VNĐ|VND|USD)(?:\s?(?:đồng|VND|VNĐ))?(?:/(?:tháng|năm))?", re.IGNORECASE),
    ("FINANCIAL", r"(?:tài khoản(?:\s+escrow\s+số|\s+nhận[^0-9\n]{0,25})?|số\s+tài\s+khoản|–)\s*[:#]?\s*(\d{10,15})\b", re.IGNORECASE),

    # 5. ADDRESS: Địa chỉ (chạy trước PERSON để không bắt nhầm tên đường)
    ("ADDRESS", r"(?:Địa chỉ|Nơi ở|Trụ sở|Văn phòng|thường trú tại)\s*[:\-]?\s*([^\n;|]+?)(?=\s+(?:báo|đang|cần|nên)\b|\n|;|\||$)", re.IGNORECASE),
    ("ADDRESS", r"\b(?:Lô\s+[A-Z0-9]+|\d+[A-Z0-9/]*)\s+[^,\n;]+,\s*(?:Khu|Phường|P\.)\s+[^,\n]+,\s*(?:Quận|Q\.|Huyện)\s+[^,\n]+(?:,\s*(?:TP\.?\s*(?:HCM|Hồ\s+Chí\s+Minh)|Hà\s+Nội|Đà\s+Nẵng))?", 0),

    # 6. INTERNAL: Tên dự án, mã tài liệu nội bộ
    ("INTERNAL", rf"\b(?:[Dd]ự án|Project)\s+[{VN_UPPER}][^\n,:;.()|]{{1,35}}", 0),
    ("INTERNAL", r"\b(?:SEC-OPS|SAD)-\d{4}(?:-[A-Za-z0-9]+)*\b", 0),

    # 7. PERSON: Theo ngữ cảnh hoặc theo họ người Việt
    ("PERSON", r"(?:phụ\s*trách|khách\s*hàng|nhân\s*viên|họ\s*tên|người\s+yêu\s+cầu|người\s+thực\s+hiện|bên\s+giao|bên\s+nhận|từ)\s*[:\-]\s*([^\n(\-|;]+)", re.IGNORECASE),
    ("PERSON", r"Thân,\s*([^\n]+)", 0),
    ("PERSON", rf"\b(?:{SURNAMES})(?:\s+[{VN_UPPER}][{VN_LOWER}]+){{1,3}}\b", 0),
]

INTERNAL_KEYWORDS = [
    "Orion Core",
    "Lotus Gateway",
    "Sapphire Monitor",
    "Titan Billing",
    "Atlas HR",
    "Cobalt Vault",
    "ERP Garuda",
    "Portal Kappa",
    "Insight Prism",
    "Payroll Hera",
    "Mercury Ledger",
    "Lạc Hồng Pay",
    "Nova Pay",
    "Helios Analytics",
    "Loyalty Echo",
]


def _overlaps(span: tuple[int, int], occupied: list[tuple[int, int]]) -> bool:
    start, end = span
    return any(not (end <= s or start >= e) for s, e in occupied)


def scan_sensitive_data(text: str):
    findings = []
    seen_texts = set()
    occupied_spans: list[tuple[int, int]] = []

    for label, pattern, flags in REGEX_RULES:
        for m in re.finditer(pattern, text, flags=flags):
            group_idx = 1 if m.lastindex else 0
            raw_val = m.group(group_idx)
            if not raw_val:
                continue

            val = raw_val.strip().rstrip(".,;:")
            if not val:
                continue

            span = (m.start(group_idx), m.start(group_idx) + len(val))
            # Bỏ qua nếu trùng vùng đã gán (vd: Lê Lợi bên trong ADDRESS)
            if _overlaps(span, occupied_spans):
                continue

            occupied_spans.append(span)
            if val not in seen_texts:
                seen_texts.add(val)
                findings.append({"text": val, "label": label, "risk": RISK_MAP[label]})

    for kw in INTERNAL_KEYWORDS:
        for m in re.finditer(re.escape(kw), text, flags=re.IGNORECASE):
            val = m.group()
            span = (m.start(), m.end())
            if not _overlaps(span, occupied_spans):
                occupied_spans.append(span)
                if val not in seen_texts:
                    seen_texts.add(val)
                    findings.append({"text": val, "label": "INTERNAL", "risk": "HIGH"})

    return findings
