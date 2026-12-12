"""Shared heuristics used to reject false positives from both Regex and AI detections."""

from __future__ import annotations

import ipaddress
import re
import unicodedata

# ---------------------------------------------------------------------------
# Text helpers
# ---------------------------------------------------------------------------

def strip_accents(value: str) -> str:
    """Lowercase + bỏ dấu tiếng Việt + gộp khoảng trắng (dùng để so khớp chịu lỗi OCR)."""
    value = value.replace("đ", "d").replace("Đ", "D")
    nfkd = unicodedata.normalize("NFKD", value)
    no_marks = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    return re.sub(r"\s+", " ", no_marks).strip().lower()


# Ký tự hoa (bao gồm chữ hoa tiếng Việt có dấu) để regex nhận diện tên riêng
UPPER_CHARS = "A-Z" + "".join(
    ch for ch in (chr(i) for i in range(0xC0, 0x1EFF)) if ch.isupper()
)

# ---------------------------------------------------------------------------
# Boilerplate / public phrases (so khớp sau khi bỏ dấu)
# ---------------------------------------------------------------------------

BOILERPLATE_PHRASES: tuple[str, ...] = (
    "cong hoa",
    "chu nghia",
    "doc lap",
    "tu do",
    "hanh phuc",
    "bo giao duc",
    "giay chung nhan",
    "hieu truong",
    "pho truong",
    "photruong",
    "truong phong",
    "giam doc",
    "truong dai hoc",
    "truong dh",
    "dai hoc",
    "hoc ky",
    "nam hoc",
    "phong cong tac",
    "uy ban nhan dan",
)

TITLE_WORDS: frozenset[str] = frozenset(
    {
        "hieu truong", "pho hieu truong", "truong phong", "pho truong phong", "giam doc",
        "pho giam doc", "chu tich", "thu ky", "ke toan", "nhan vien", "sinh vien", "khach hang",
        "truong khoa", "giang vien", "ceo", "cto", "admin", "manager", "director",
    }
)

# 63 tỉnh/thành + một số thành phố lớn (đã bỏ dấu) – tên tỉnh đứng 1 mình không phải PERSON/ADDRESS riêng tư
PROVINCES: frozenset[str] = frozenset(
    {
        "an giang", "ba ria vung tau", "bac giang", "bac kan", "bac lieu", "bac ninh", "ben tre",
        "binh dinh", "binh duong", "binh phuoc", "binh thuan", "ca mau", "can tho", "cao bang",
        "da nang", "dak lak", "dak nong", "dien bien", "dong nai", "dong thap", "gia lai", "ha giang",
        "ha nam", "ha noi", "ha tinh", "hai duong", "hai phong", "hau giang", "hoa binh", "hung yen",
        "khanh hoa", "kien giang", "kon tum", "lai chau", "lam dong", "lang son", "lao cai", "long an",
        "nam dinh", "nghe an", "ninh binh", "ninh thuan", "phu tho", "phu yen", "quang binh",
        "quang nam", "quang ngai", "quang ninh", "quang tri", "soc trang", "son la", "tay ninh",
        "thai binh", "thai nguyen", "thanh hoa", "thua thien hue", "hue", "tien giang", "tra vinh",
        "tuyen quang", "vinh long", "vinh phuc", "yen bai", "ho chi minh", "tp hcm", "tphcm", "hcm",
        "sai gon", "thu duc", "viet nam", "nha trang", "vung tau", "da lat", "dong hoi",
    }
)

_PROVINCE_PREFIX_RE = re.compile(r"^(?:tinh|thanh pho|tp\.?|t\.p\.?|quan|huyen)\s*", re.IGNORECASE)


def is_province_only(value: str) -> bool:
    norm = strip_accents(value).strip(" .,;:")
    norm = _PROVINCE_PREFIX_RE.sub("", norm).replace(".", " ").strip()
    norm = re.sub(r"\s+", " ", norm)
    return norm in PROVINCES


def contains_boilerplate(value: str) -> bool:
    norm = strip_accents(value)
    return any(phrase in norm for phrase in BOILERPLATE_PHRASES)


def is_title_only(value: str) -> bool:
    return strip_accents(value).strip(" .,;:") in TITLE_WORDS


# ---------------------------------------------------------------------------
# Credentials
# ---------------------------------------------------------------------------

_PLACEHOLDER_RE = re.compile(
    r"^(?:"
    r"<[^>]*>|\[[^\]]*\]|\{\{.*\}\}|\$\{.*\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_]+%"
    r"|x{3,}|\*{3,}|\.{3,}|#{3,}|-{3,}"
    r"|(?:your|my|enter|insert|put)[_\- ]?\w*"
    r"|change[_\-]?me|changeit|example\w*|sample\w*|dummy\w*|placeholder\w*|redacted|masked"
    r"|password\d{0,3}|passwd|secret|token|api[_\-]?key|null|none|undefined|true|false|todo|tbd"
    r"|(?:process\.env|os\.environ|os\.getenv|env)\b.*"
    r")$",
    re.IGNORECASE,
)


def is_placeholder_secret(value: str) -> bool:
    v = value.strip().strip("'\"`")
    if not v:
        return True
    if _PLACEHOLDER_RE.match(v):
        return True
    # Toàn 1 ký tự lặp lại (aaaa, 0000)
    if len(set(v)) <= 2:
        return True
    return False


def looks_like_secret(value: str) -> bool:
    """Giá trị giống mật khẩu/token thật: không khoảng trắng, không phải placeholder, có số/ký tự đặc biệt hoặc đủ dài."""
    v = value.strip().strip("'\"`")
    if len(v) < 6 or any(ch.isspace() for ch in v):
        return False
    if is_placeholder_secret(v):
        return False
    has_digit = any(ch.isdigit() for ch in v)
    has_symbol = any(not ch.isalnum() for ch in v)
    has_upper = any(ch.isupper() for ch in v)
    has_lower = any(ch.islower() for ch in v)
    if has_digit or has_symbol:
        return True
    # Chỉ có chữ: phải dài và trộn hoa/thường mới giống token
    return len(v) >= 12 and has_upper and has_lower


# ---------------------------------------------------------------------------
# Server / IP
# ---------------------------------------------------------------------------

PUBLIC_WELL_KNOWN_IPS: frozenset[str] = frozenset(
    {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222", "208.67.220.220"}
)

_SERVER_CONTEXT_RE = re.compile(
    r"(?i)(?:server|máy\s*chủ|may\s*chu|host|ip|ssh|db|database|redis|mysql|postgres|mongo|kafka"
    r"|gateway|vpn|nội\s*bộ|noi\s*bo|internal|staging|prod|deploy|kết\s*nối|ket\s*noi|connect|endpoint)"
)


def ip_is_sensitive(ip_with_port: str, text: str = "", start: int = 0) -> bool:
    """IP private luôn nhạy cảm; IP public chỉ nhạy cảm nếu có port hoặc ngữ cảnh server."""
    ip_part, _, port = ip_with_port.partition(":")
    try:
        ip = ipaddress.ip_address(ip_part)
    except ValueError:
        return False

    if ip_part in PUBLIC_WELL_KNOWN_IPS or ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        return False
    if ip_part.startswith("255.") or ip_part.endswith(".255"):
        return False  # subnet mask / broadcast
    if ip.is_private or ip in ipaddress.ip_network("100.64.0.0/10"):
        return True
    if port:
        return True
    context = text[max(0, start - 40) : start]
    return bool(_SERVER_CONTEXT_RE.search(context))


# ---------------------------------------------------------------------------
# Misc
# ---------------------------------------------------------------------------

def luhn_ok(number: str) -> bool:
    digits = [int(ch) for ch in number if ch.isdigit()]
    if len(digits) < 13:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


ADDRESS_KEYWORDS_RE = re.compile(
    r"(?i)\b(?:số|so|đường|duong|phố|pho|phường|phuong|xã|xa|thị\s*trấn|thi\s*tran|quận|quan|huyện|huyen"
    r"|thôn|thon|ấp|ap|tổ|to|khu|ngõ|ngo|ngách|ngach|hẻm|hem|kiệt|kiet|lô|lo|tỉnh|tinh|tp|thành\s*phố"
    r"|thanh\s*pho|street|st|road|rd|ward|district|block|tầng|tang|chung\s*cư|chung\s*cu)\b|\b[pq]\."
)


def looks_like_address(value: str) -> bool:
    """Địa chỉ cụ thể: có số nhà/số tổ, hoặc >=2 thành phần ngăn bởi dấu phẩy và có từ khóa hành chính."""
    v = value.strip()
    if len(v) < 4 or contains_boilerplate(v) or is_province_only(v):
        return False
    if re.search(r"\d", v) and ADDRESS_KEYWORDS_RE.search(v):
        return True
    parts = [p for p in re.split(r"[,\n]", v) if p.strip()]
    if len(parts) >= 2 and ADDRESS_KEYWORDS_RE.search(v):
        return True
    # "25 Lê Lợi" (số nhà + tên đường viết hoa)
    return bool(re.match(rf"^\d+[A-Za-z]?(?:/\d+)*\s+[{UPPER_CHARS}]", v))


_DATE_LIKE_RE = re.compile(
    r"^(?:\d{1,2}[/\-.]\d{1,2}(?:[/\-.]\d{2,4})?|\d{4}\s*[-–]\s*\d{4}|\d{1,2}/\d{4}"
    r"|(?:ngày\s*)?\d{1,2}\s*tháng\s*\d{1,2}(?:\s*năm\s*\d{4})?|\d{1,2}[:h.]\d{2}(?:[:.]\d{2})?)$",
    re.IGNORECASE,
)


def is_date_like(value: str) -> bool:
    return bool(_DATE_LIKE_RE.match(value.strip()))
