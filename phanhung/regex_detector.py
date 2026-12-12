"""Regex-based sensitive data detector, hard-format disambiguator, and AI+Regex merger."""

from __future__ import annotations

import re
from typing import Callable, Iterable

STANDARD_LABELS: tuple[str, ...] = (
    "PERSON",
    "ADDRESS",
    "ID_PERSON",
    "FINANCIAL",
    "SERVER_INFO",
    "CREDENTIAL",
)

LABEL_ALIASES: dict[str, str] = {label.lower(): label for label in STANDARD_LABELS}

LABEL_PRIORITY: dict[str, int] = {
    "CREDENTIAL": 6,
    "SERVER_INFO": 5,
    "FINANCIAL": 4,
    "ID_PERSON": 3,
    "ADDRESS": 2,
    "PERSON": 1,
}

_BIO_PREFIX_RE = re.compile(r"^[BIES]-", re.IGNORECASE)

SUBTYPE_DOMAINS: dict[str, str] = {
    # Personal documents & vehicles
    "cccd_ocr": "personal_doc",
    "passport_mrz": "personal_doc",
    "gplx": "personal_doc",
    "birth_cert": "personal_doc",
    "license_plate": "vehicle",
    "vin_chassis": "vehicle",
    # Financial & business images
    "card_expiry": "financial",
    "card_cvv": "financial",
    "bank_tx_id": "financial",
    "vat_invoice_serial": "financial",
    "vat_invoice_no": "financial",
    "business_tax_id": "financial",
    "bank_account_ocr": "financial",
    # Medical & healthcare
    "bhyt_code": "medical",
    "patient_id": "medical",
    "icd10_code": "medical",
    # Legal & real estate
    "land_cert_serial": "legal",
    "land_book_no": "legal",
    "land_parcel": "legal",
    "legal_doc_no": "legal",
    # Copyright / IP & technical screenshots
    "isbn": "copyright",
    "issn": "copyright",
    "doi": "copyright",
    "patent_trademark": "copyright",
    "copyright_notice": "copyright",
    "wifi_password": "technical",
    "otp_code": "technical",
}

DOMAIN_LABELS_VI: dict[str, str] = {
    "personal_doc": "Giấy tờ cá nhân",
    "vehicle": "Phương tiện / Xe cộ",
    "financial": "Tài chính / Hóa đơn",
    "medical": "Y tế / Bảo hiểm",
    "legal": "Pháp lý / Bất động sản",
    "copyright": "Bản quyền / Sở hữu trí tuệ",
    "technical": "Màn hình kỹ thuật / OTP",
    "general": "Chung (Word/PDF/Text)",
}

# ---------------------------------------------------------------------------
# Hard-format validators & metadata tables
# ---------------------------------------------------------------------------

# Bank specs: alias -> (canonical_name, allowed_digit_lengths)
_BANK_SPECS: dict[str, tuple[str, frozenset[int]]] = {
    "vcb": ("Vietcombank", frozenset({10, 13})),
    "vietcombank": ("Vietcombank", frozenset({10, 13})),
    "vietinbank": ("VietinBank", frozenset({12})),
    "vietin": ("VietinBank", frozenset({12})),
    "ctg": ("VietinBank", frozenset({12})),
    "bidv": ("BIDV", frozenset({6, 7, 8, 10, 14})),
    "agribank": ("Agribank", frozenset({13})),
    "agri": ("Agribank", frozenset({13})),
    "techcombank": ("Techcombank", frozenset({10, 11, 12, 13, 14})),
    "tcb": ("Techcombank", frozenset({10, 11, 12, 13, 14})),
    "mbbank": ("MB Bank", frozenset({8, 9, 10, 11, 12, 13})),
    "mb bank": ("MB Bank", frozenset({8, 9, 10, 11, 12, 13})),
    "mb": ("MB Bank", frozenset({8, 9, 10, 11, 12, 13})),
    "acb": ("ACB", frozenset({8, 9, 10})),
    "vpbank": ("VPBank", frozenset({8, 9, 10, 12, 14})),
    "vpb": ("VPBank", frozenset({8, 9, 10, 12, 14})),
    "tpbank": ("TPBank", frozenset({11})),
    "tpb": ("TPBank", frozenset({11})),
    "sacombank": ("Sacombank", frozenset({12})),
    "stb": ("Sacombank", frozenset({12})),
    "vib": ("VIB", frozenset({9, 15})),
    "msb": ("MSB", frozenset({14})),
    "shinhan": ("Shinhan Bank", frozenset({9, 10, 11, 12})),
    "shinhanbank": ("Shinhan Bank", frozenset({9, 10, 11, 12})),
    "hdbank": ("HDBank", frozenset({6, 15})),
    "hdb": ("HDBank", frozenset({6, 15})),
    "ocb": ("OCB", frozenset(range(8, 17))),
    "seabank": ("SeABank", frozenset({12, 14})),
    "eximbank": ("Eximbank", frozenset({15})),
    "eib": ("Eximbank", frozenset({15})),
}

_BANK_NAMES_PATTERN = "|".join(
    sorted((re.escape(k) for k in _BANK_SPECS), key=len, reverse=True)
)

_PHONE_CARRIER_PREFIXES: tuple[tuple[str, str], ...] = (
    # MVNO sub-ranges (check 4-digit before 3-digit)
    ("0777", "VNSKY (MobiFone)"),
    ("0778", "VNSKY (MobiFone)"),
    ("0775", "FPT MVNO (MobiFone)"),
    ("087", "iTel (VNPT)"),
    ("055", "Wintel (VNPT)"),
    # Viettel
    ("086", "Viettel"),
    ("096", "Viettel"),
    ("097", "Viettel"),
    ("098", "Viettel"),
    ("032", "Viettel"),
    ("033", "Viettel"),
    ("034", "Viettel"),
    ("035", "Viettel"),
    ("036", "Viettel"),
    ("037", "Viettel"),
    ("038", "Viettel"),
    ("039", "Viettel"),
    # VinaPhone
    ("088", "VinaPhone"),
    ("091", "VinaPhone"),
    ("094", "VinaPhone"),
    ("081", "VinaPhone"),
    ("082", "VinaPhone"),
    ("083", "VinaPhone"),
    ("084", "VinaPhone"),
    ("085", "VinaPhone"),
    # MobiFone
    ("089", "MobiFone"),
    ("090", "MobiFone"),
    ("093", "MobiFone"),
    ("070", "MobiFone"),
    ("076", "MobiFone"),
    ("077", "MobiFone"),
    ("078", "MobiFone"),
    ("079", "MobiFone"),
    # Vietnamobile
    ("092", "Vietnamobile"),
    ("052", "Vietnamobile"),
    ("056", "Vietnamobile"),
    ("058", "Vietnamobile"),
    # Gmobile
    ("099", "Gmobile"),
    ("059", "Gmobile"),
)


def _luhn_valid(digits: str) -> bool:
    """Validate a numeric string with the Luhn checksum."""
    if not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _validate_credit_card(value: str, _match: re.Match[str]) -> tuple[bool, str | None]:
    digits = re.sub(r"\D", "", value)
    if len(digits) != 16:
        return False, None
    has_sep = "-" in value or " " in value
    is_luhn = _luhn_valid(digits)
    known_bin = (
        digits.startswith("4")
        or digits[:2] in {"51", "52", "53", "54", "55", "34", "37"}
        or digits.startswith("9704")
        or digits.startswith("6011")
    )
    if not (is_luhn or (has_sep and known_bin)):
        return False, None
    if digits.startswith("4"):
        scheme = "Visa"
    elif digits[:2] in {"51", "52", "53", "54", "55"}:
        scheme = "Mastercard"
    elif digits.startswith("9704"):
        scheme = "Napas"
    else:
        scheme = "Thẻ thanh toán"
    return True, scheme


def _validate_bank_account(value: str, match: re.Match[str]) -> tuple[bool, str | None]:
    if not value.isdigit():
        return False, None
    full_prefix = match.group(0)[: match.start(1) - match.start(0)].lower()
    has_stk_kw = bool(
        re.search(r"\b(?:stk|số\s*tài\s*khoản|so\s*tai\s*khoan|tài\s*khoản|account)\b", full_prefix)
    )
    for alias, (bank_name, lengths) in _BANK_SPECS.items():
        if re.search(rf"\b{re.escape(alias)}\b", full_prefix):
            if len(value) in lengths:
                return True, f"{bank_name} ({len(value)} số)"
            if has_stk_kw and 8 <= len(value) <= 16:
                return True, f"{bank_name} ({len(value)} số)"
            return False, None
    if 8 <= len(value) <= 16:
        return True, f"STK ({len(value)} số)"
    return False, None


def _validate_mssv_with_context(value: str, _match: re.Match[str]) -> tuple[bool, str | None]:
    upper = value.upper()
    if re.fullmatch(r"[HSDCQ][ESA]\d{6}", upper):
        return True, "ĐH FPT"
    if re.fullmatch(r"B\d{7}", upper):
        return True, "ĐH Cần Thơ (CTU)"
    if re.fullmatch(r"[0-9A-Z]\d{2}[0HK]\d{4}", upper):
        return True, "ĐH Tôn Đức Thắng (TDTU)"
    if re.fullmatch(r"31\d{2}102\d{4}", upper):
        return True, "ĐH Kinh tế TP.HCM (UEH)"
    if re.fullmatch(r"20\d{8}", upper):
        return True, "ĐH Công nghiệp HN (HaUI)"
    if re.fullmatch(r"(?:19|20)\d{6,7}", upper):
        return True, "ĐH Bách khoa HN (HUST)"
    if re.fullmatch(r"\d{2}52\d{4}", upper):
        return True, "ĐH CNTT (UIT)"
    if re.fullmatch(r"\d{2}02\d{4}", upper):
        return True, "ĐH Công nghệ - ĐHQGHN (UET)"
    if re.fullmatch(r"\d{7}", upper):
        return True, "ĐH Bách khoa TP.HCM (HCMUT)"
    if re.fullmatch(r"\d{8}", upper):
        return True, "MSSV 8 số (HCMUTE/HCMUS/IUH/HUB)"
    if re.fullmatch(r"\d{9}", upper):
        return True, "ĐH Bách khoa ĐN (DUT)"
    if re.fullmatch(r"\d{11}", upper):
        return True, "MSSV 11 số (UEH)"
    return True, "MSSV"


def _identify_vn_phone(value: str, _match: re.Match[str]) -> tuple[bool, str | None]:
    digits = re.sub(r"\D", "", value)
    if digits.startswith("84") and len(digits) in {11, 12}:
        digits = "0" + digits[2:]
    if digits.startswith("1800") or digits.startswith("1900"):
        return True, f"Hotline {digits[:4]}"
    if digits.startswith("02") and len(digits) == 11:
        area = digits[:3] if digits[2] in {"4", "8"} else digits[:4]
        return True, f"Máy bàn ({area})"
    if len(digits) == 10:
        for prefix, carrier in _PHONE_CARRIER_PREFIXES:
            if digits.startswith(prefix):
                return True, f"Di động {carrier}"
    return False, None


Validator = Callable[[str, re.Match[str]], tuple[bool, str | None]]


def _validate_cccd_ocr(value: str, _match: re.Match[str]) -> tuple[bool, str | None]:
    digits = re.sub(r"\D", "", value)
    if len(digits) == 12 and 1 <= int(digits[:3]) <= 96:
        return True, f"CCCD OCR (mã tỉnh {digits[:3]})"
    if len(digits) == 9:
        return True, "CMND OCR (9 số)"
    return False, None


def _validate_gplx(value: str, _match: re.Match[str]) -> tuple[bool, str | None]:
    digits = re.sub(r"\D", "", value)
    if len(digits) == 12:
        return True, "GPLX Việt Nam (12 số)"
    return False, None


def _validate_license_plate(value: str, _match: re.Match[str]) -> tuple[bool, str | None]:
    cleaned = re.sub(r"[\s.-]+", "", value.upper())
    if len(cleaned) < 7 or len(cleaned) > 10:
        return False, None
    province = int(cleaned[:2])
    if not (11 <= province <= 99):
        return False, None
    return True, f"Biển số xe VN (mã tỉnh {province})"


def _validate_bank_account_ocr(value: str, _match: re.Match[str]) -> tuple[bool, str | None]:
    digits = re.sub(r"\D", "", value)
    if 8 <= len(digits) <= 16:
        return True, f"STK OCR ({len(digits)} số)"
    return False, None


def _validate_bhyt(value: str, _match: re.Match[str]) -> tuple[bool, str | None]:
    cleaned = re.sub(r"[\s-]+", "", value.upper())
    if len(cleaned) == 15:
        return True, f"Thẻ BHYT 15 ký tự (nhóm {cleaned[:2]}, mức {cleaned[2]})"
    if len(cleaned) == 10 and cleaned.isdigit():
        return True, "Mã số BHXH/BHYT mới (10 số)"
    return False, None


def _validate_isbn(value: str, _match: re.Match[str]) -> tuple[bool, str | None]:
    core = re.sub(r"[^0-9X]", "", value.upper())
    if len(core) == 13 and core.startswith(("978", "979")):
        return True, "ISBN-13"
    if len(core) == 10:
        return True, "ISBN-10"
    return False, None

# Compiled regex rules: (label, subtype, pattern, group_index, validator)
_RAW_RULES: list[tuple[str, str, re.Pattern[str], int, Validator | None]] = [
    # --- CREDENTIAL ---
    (
        "CREDENTIAL",
        "api_key",
        re.compile(
            r"(?:"
            r"sk-[A-Za-z0-9_-]{16,}"
            r"|AIza[0-9A-Za-z_-]{20,}"
            r"|gh[pousr]_[A-Za-z0-9]{20,}"
            r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
            r"|xox[baprs]-[0-9A-Za-z-]{10,}"
            r"|(?:pk|rk)_live_[0-9A-Za-z]{16,}"
            r"|eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
            r"|Bearer\s+[A-Za-z0-9._-]{10,}"
            r")"
        ),
        0,
        None,
    ),
    (
        "CREDENTIAL",
        "private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        0,
        None,
    ),
    (
        "CREDENTIAL",
        "secret_assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|mat_khau|mật\s*khẩu|api_key|apikey|secret_key|secret"
            r"|access_token|refresh_token|client_secret|token|pin_code|mã\s*pin)"
            r"\s*[:=]\s*['\"]?([^\s'\",;]{4,})['\"]?"
        ),
        1,
        None,
    ),
    # --- SERVER_INFO ---
    (
        "SERVER_INFO",
        "db_uri",
        re.compile(
            r"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|mssql|sqlserver|amqp|kafka)://[^\s'\"<>]+",
            re.IGNORECASE,
        ),
        0,
        None,
    ),
    (
        "SERVER_INFO",
        "internal_host",
        re.compile(
            r"(?:"
            r"https?://(?:localhost|[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*):\d{2,5}(?:/[^\s'\"<>]*)?"
            r"|\blocalhost:\d{2,5}\b"
            r"|\b[a-zA-Z0-9-]+\.(?:local|internal|corp|lan|intranet)(?::\d{2,5})?\b"
            r")",
            re.IGNORECASE,
        ),
        0,
        None,
    ),
    (
        "SERVER_INFO",
        "ip_port",
        re.compile(
            r"(?<!\d)"
            r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
            r"(?::(?:6553[0-5]|655[0-2]\d|65[0-4]\d{2}|6[0-4]\d{3}|[1-5]?\d{1,4}))?"
            r"(?!\d)"
        ),
        0,
        None,
    ),
    (
        "SERVER_INFO",
        "mac_address",
        re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
        0,
        None,
    ),
    # --- FINANCIAL ---
    (
        "FINANCIAL",
        "credit_card",
        re.compile(r"(?<!\d)(?:\d{4}[-\s]?){3}\d{4}(?!\d)"),
        0,
        _validate_credit_card,
    ),
    (
        "FINANCIAL",
        "bank_account",
        re.compile(
            rf"(?i)\b(?:stk|số\s*tài\s*khoản|so\s*tai\s*khoan|tài\s*khoản(?:\s*ngân\s*hàng)?|account"
            rf"|{_BANK_NAMES_PATTERN})"
            rf"(?:\s+(?:{_BANK_NAMES_PATTERN}))?"
            rf"(?:\s*(?:ngân\s*hàng|nh)?\s*[:\-]?\s*|\s+là\s+|\s+)"
            rf"(\d{{6,16}})(?!\d)"
        ),
        1,
        _validate_bank_account,
    ),
    # --- ID_PERSON ---
    (
        "ID_PERSON",
        "cccd",
        re.compile(
            r"(?i)\b(?:cccd|cmnd|căn\s*cước(?:\s*công\s*dân)?|chứng\s*minh(?:\s*nhân\s*dân)?)"
            r"(?:\s*(?:cũ|mới|số|so)?\s*[:\-]?\s*|\s+)"
            r"(\d{12}|\d{9})(?!\d)"
        ),
        1,
        None,
    ),
    (
        "ID_PERSON",
        "cccd",
        re.compile(r"(?<!\d)(?:00[1-9]|0[1-8]\d|09[0-6])\d{9}(?!\d)"),
        0,
        None,
    ),
    (
        "ID_PERSON",
        "passport",
        re.compile(
            r"(?i)\b(?:hộ\s*chiếu|ho\s*chieu|passport)\s*(?:số|so)?\s*[:\-]?\s*([A-Z]\d{7,8})(?!\w)"
        ),
        1,
        None,
    ),
    (
        "ID_PERSON",
        "tax_id",
        re.compile(
            r"(?i)\b(?:mst|mã\s*số\s*thuế|ma\s*so\s*thue|bhxh|bảo\s*hiểm\s*xã\s*hội)"
            r"\s*(?:cá\s*nhân)?\s*[:\-]?\s*(\d{10}(?:-\d{3})?)(?!\d)"
        ),
        1,
        None,
    ),
    (
        "ID_PERSON",
        "mssv",
        re.compile(
            r"(?i)\b(?:mssv|mã\s*số\s*sinh\s*viên|mã\s*sinh\s*viên|mã\s*sv)\s*[:\-]?\s*"
            r"([A-Z]{1,3}\d{5,8}|[0-9A-Z]\d{2}[0HK]\d{4}|\d{7,11})(?!\w)"
        ),
        1,
        _validate_mssv_with_context,
    ),
    # Standalone unambiguous university MSSV formats
    (
        "ID_PERSON",
        "mssv",
        re.compile(
            r"\b(?:"
            r"[HSDCQ][ESA](?:1[0-9]|2[0-6])\d{4}"  # FPT University (e.g. SE150871)
            r"|B(?:1[0-9]|2[0-6])\d{5}"           # CTU (e.g. B2006741)
            r"|31(?:1[5-9]|2[0-6])102\d{4}"       # UEH 11-digit (e.g. 31211024022)
            r"|(?:1[5-9]|2[0-6])52\d{4}"          # UIT 8-digit (e.g. 24521526)
            r"|20(?:1[5-9]|2[0-6])60\d{4}"        # HaUI 10-digit (e.g. 2023600857)
            r")\b"
        ),
        0,
        _validate_mssv_with_context,
    ),
    # --- ADDRESS ---
    (
        "ADDRESS",
        "vn_address",
        re.compile(
            r"(?i)\b(?:số\s+)?\d+[A-Za-z]?(?:/\d+[A-Za-z]?)*\s+"
            r"(?:(?:đường|phố|ngõ|ngách|hẻm)\s+)?[^,\n]{2,40}"
            r"(?:,\s*(?:phường|p\.|xã|thị\s*trấn|quận|q\.|huyện|tp\.?|thành\s*phố|tỉnh)\s+[^,\n]{1,35})+"
        ),
        0,
        None,
    ),
    # --- PERSON (Email & VN Phone) ---
    (
        "PERSON",
        "email",
        re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
        0,
        None,
    ),
    (
        "PERSON",
        "phone",
        re.compile(
            r"(?<!\d)(?:"
            r"(?:\+?84[\s.-]?|0)(?:3[2-9]|5[25689]|7[06-9]|8[1-9]|9[0-46-9])(?:[\s.-]?\d){7}"
            r"|(?:\+?84[\s.-]?|0)2(?:[48][\s.-]?\d{4}[\s.-]?\d{4}|[0-35-79]\d[\s.-]?\d{3}[\s.-]?\d{4})"
            r"|1[89]00(?:[\s.-]?\d){4}(?:(?:[\s.-]?\d){2})?"
            r")(?!\d)"
        ),
        0,
        _identify_vn_phone,
    ),
    # --- OCR / IMAGE HARD FORMATS (merged) ---
    (
        "CREDENTIAL",
        "otp_code",
        re.compile(
            r"(?i)\b(?:mã\s*otp|otp|mã\s*xác\s*thực|ma\s*xac\s*thuc|verification\s*code)"
            r"(?:\s*(?:là|la|của\s*bạn\s*là))?\s*[:\-]?\s*\n?\s*(\d{4,8})(?!\d)"
        ),
        1,
        None,
    ),
    (
        "CREDENTIAL",
        "wifi_password",
        re.compile(
            r"(?i)\b(?:mật\s*khẩu\s*wi-?fi|mat\s*khau\s*wi-?fi|pass(?:word)?\s*wi-?fi|wi-?fi\s*pass(?:word)?|wpa2?\s*key)"
            r"\s*[:=\-]?\s*\n?\s*['\"]?([^\s'\",;\n]{6,32})['\"]?"
        ),
        1,
        None,
    ),
    (
        "FINANCIAL",
        "card_cvv",
        re.compile(
            r"(?i)\b(?:cvv2?|cvc2?|csc|security\s*code)\s*[:\-]?\s*(\d{3,4})(?!\d)"
        ),
        1,
        None,
    ),
    (
        "FINANCIAL",
        "card_expiry",
        re.compile(
            r"(?i)\b(?:valid\s*thru|good\s*thru|exp(?:iry|ires)?|hết\s*hạn|het\s*han)"
            r"\s*[:\-]?\s*((?:0[1-9]|1[0-2])\s*/\s*(?:2\d|3\d))(?!\d)"
        ),
        1,
        None,
    ),
    (
        "FINANCIAL",
        "bank_tx_id",
        re.compile(r"\bFT\d{10,16}\b"),
        0,
        None,
    ),
    (
        "FINANCIAL",
        "bank_tx_id",
        re.compile(
            r"(?i)\b(?:mã\s*giao\s*dịch|ma\s*giao\s*dich|mã\s*gd|số\s*tham\s*chiếu|so\s*tham\s*chieu|transaction\s*id|ref\s*no)"
            r"\s*[:\-]?\s*\n?\s*([A-Z0-9]{8,24})\b"
        ),
        1,
        None,
    ),
    (
        "FINANCIAL",
        "vat_invoice_serial",
        re.compile(r"\b[1-6][CK]\d{2}[TMDLNGBH][A-Z]{2}\b"),
        0,
        None,
    ),
    (
        "FINANCIAL",
        "vat_invoice_no",
        re.compile(
            r"(?i)\b(?:số\s*hóa\s*đơn|so\s*hoa\s*don|số\s*hđ|invoice\s*(?:no|number|#))"
            r"\s*[:\-]?\s*\n?\s*(\d{7,8})(?!\d)"
        ),
        1,
        None,
    ),
    (
        "FINANCIAL",
        "business_tax_id",
        re.compile(
            r"(?i)\b(?:mã\s*số\s*doanh\s*nghiệp|ma\s*so\s*doanh\s*nghiep|msdn|tax\s*code)"
            r"\s*[:\-]?\s*\n?\s*(\d{10}(?:-\d{3})?)(?!\d)"
        ),
        1,
        None,
    ),
    (
        "FINANCIAL",
        "bank_account_ocr",
        re.compile(
            r"(?i)\b(?:stk|số\s*tài\s*khoản|so\s*tai\s*khoan|tài\s*khoản\s*nhận|tai\s*khoan\s*nhan)"
            r"\s*[:\-]?\s*\n\s*(\d{3,4}(?:[\s.-]\d{3,4}){1,3})(?!\d)"
        ),
        1,
        _validate_bank_account_ocr,
    ),
    (
        "ID_PERSON",
        "passport_mrz",
        re.compile(r"(?<![A-Z0-9<])P<[A-Z]{3}[A-Z<]{20,39}(?![A-Z0-9<])"),
        0,
        None,
    ),
    (
        "ID_PERSON",
        "gplx",
        re.compile(
            r"(?i)\b(?:gplx|giấy\s*phép\s*lái\s*xe|giay\s*phep\s*lai\s*xe|số\s*bằng\s*lái|driver'?s?\s*licen[cs]e)"
            r"\s*(?:số|so|no\.?)?\s*[:\-]?\s*\n?\s*(\d{3,4}(?:\s?\d{3,4}){2,3}|\d{12})(?!\d)"
        ),
        1,
        _validate_gplx,
    ),
    (
        "ID_PERSON",
        "cccd_ocr",
        re.compile(
            r"(?i)\b(?:cccd|cmnd|căn\s*cước(?:\s*công\s*dân)?|can\s*cuoc|số\s*định\s*danh)"
            r"\s*(?:số|so|no\.?)?\s*[:\-]?\s*\n?\s*(\d{3}(?:\s\d{3}){2,3})(?!\d)"
        ),
        1,
        _validate_cccd_ocr,
    ),
    (
        "ID_PERSON",
        "license_plate",
        re.compile(
            r"\b(?:1[1-9]|[2-9]\d)[A-Z]{1,2}\d?[-.\s]?\d{3}[.\s]\d{2}\b"
            r"|\b(?:1[1-9]|[2-9]\d)[A-Z]{1,2}-\d{4,5}\b"
        ),
        0,
        _validate_license_plate,
    ),
    (
        "ID_PERSON",
        "vin_chassis",
        re.compile(
            r"(?i)\b(?:số\s*khung|so\s*khung|chassis|vin)\s*[:\-]?\s*\n?\s*([A-HJ-NPR-Z0-9]{17})\b"
        ),
        1,
        None,
    ),
    (
        "ID_PERSON",
        "bhyt_code",
        re.compile(
            r"\b(?:DN|HX|CH|NN|TK|HC|XK|CA|QN|CY|XN|MS|CC|CK|CB|KC|HD|TE|BT|HN|DT|DK|XD|TS|TC|TQ|TA|TY|HG|LS|CN|HS|SV|GB|GD|PV)"
            r"[1-5]\s?(?:0[1-9]|[1-8]\d|9[0-6])\s?\d{10}\b"
        ),
        0,
        _validate_bhyt,
    ),
    (
        "ID_PERSON",
        "bhyt_code",
        re.compile(
            r"(?i)\b(?:thẻ\s*bhyt|the\s*bhyt|mã\s*thẻ\s*bhyt|số\s*bhyt|mã\s*số\s*bhxh)"
            r"\s*[:\-]?\s*\n?\s*(\d{10})(?!\d)"
        ),
        1,
        _validate_bhyt,
    ),
    (
        "ID_PERSON",
        "patient_id",
        re.compile(
            r"(?i)\b(?:mã\s*bệnh\s*nhân|ma\s*benh\s*nhan|mã\s*bn|patient\s*id|mã\s*hồ\s*sơ|số\s*vào\s*viện)"
            r"\s*[:\-]?\s*\n?\s*([A-Z0-9][A-Z0-9\-/]{4,17})\b"
        ),
        1,
        None,
    ),
    (
        "ID_PERSON",
        "icd10_code",
        re.compile(
            r"(?i)\b(?:icd(?:-?10)?|mã\s*bệnh|ma\s*benh)\s*[:\-]?\s*([A-TV-Z]\d{2}(?:\.\d{1,2})?)\b"
        ),
        1,
        None,
    ),
    (
        "ID_PERSON",
        "land_cert_serial",
        re.compile(
            r"(?i)\b(?:số\s*phát\s*hành|so\s*phat\s*hanh|số\s*seri|gcn\s*số)"
            r"\s*[:\-]?\s*\n?\s*([A-Z]{2}\s?\d{6})\b"
        ),
        1,
        None,
    ),
    (
        "ID_PERSON",
        "land_book_no",
        re.compile(
            r"(?i)\b(?:số\s*vào\s*sổ(?:\s*cấp\s*gcn)?|so\s*vao\s*so)"
            r"\s*[:\-]?\s*\n?\s*((?:CH|CS|VP|CN)\s?\d{4,6})\b"
        ),
        1,
        None,
    ),
    (
        "ID_PERSON",
        "legal_doc_no",
        re.compile(
            r"\b\d{1,5}/\d{4}/(?:QĐ|BA|HĐ|TB|CV|GP|GCN|DS-ST|HS-ST|HC-ST|KDTM-ST)(?:-[A-ZĐ]{2,10})?\b"
        ),
        0,
        None,
    ),
    (
        "ID_PERSON",
        "isbn",
        re.compile(
            r"(?i)\bISBN(?:-1[03])?\s*[:\-]?\s*((?:97[89][-\s]?)?\d{1,5}[-\s]?\d{1,7}[-\s]?\d{1,7}[-\s]?[\dX])\b"
        ),
        1,
        _validate_isbn,
    ),
    (
        "ID_PERSON",
        "issn",
        re.compile(r"(?i)\bISSN\s*[:\-]?\s*(\d{4}-\d{3}[\dX])\b"),
        1,
        None,
    ),
    (
        "ID_PERSON",
        "doi",
        re.compile(r"\b10\.\d{4,9}/[-._;()/:A-Za-z0-9]+\b"),
        0,
        None,
    ),
    (
        "ID_PERSON",
        "patent_trademark",
        re.compile(r"\bVN\s?[1-4]-\d{4}-\d{5}\b"),
        0,
        None,
    ),
    (
        "ADDRESS",
        "land_parcel",
        re.compile(
            r"(?i)\bthửa\s*đất\s*số\s*[:\-]?\s*\d+(?:\s*[,;\-]\s*tờ\s*bản\s*đồ\s*số\s*[:\-]?\s*\d+)?"
        ),
        0,
        None,
    ),
    (
        "PERSON",
        "copyright_notice",
        re.compile(
            r"(?:©|Copyright\s*(?:\(c\)|©)?)\s*\d{4}(?:\s*-\s*\d{4})?\s+[^\n,.]{2,50}"
        ),
        0,
        None,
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
    """Detect structured sensitive entities in text using compiled hard-format regex rules."""
    if not text:
        return []

    raw_matches: list[dict] = []
    for label, subtype, pattern, group_idx, validator in _RAW_RULES:
        for match in pattern.finditer(text):
            start = match.start(group_idx)
            end = match.end(group_idx)
            if start < 0 or end <= start:
                continue
            value = text[start:end]
            detail: str | None = None
            if validator is not None:
                is_valid, detail = validator(value, match)
                if not is_valid:
                    continue
            domain = SUBTYPE_DOMAINS.get(subtype, "general")
            entity: dict = {
                "text": value,
                "label": label,
                "start": start,
                "end": end,
                "source": "regex",
                "subtype": subtype,
                "domain": domain,
                "domain_vi": DOMAIN_LABELS_VI.get(domain, domain),
            }
            if detail:
                entity["detail"] = detail
            raw_matches.append(entity)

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
