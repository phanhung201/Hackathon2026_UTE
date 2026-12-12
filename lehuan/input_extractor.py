from collections import OrderedDict
import hashlib
import io
import re
import threading
import zipfile
from pathlib import Path
from typing import Union

import docx
import easyocr
try:
    import pymupdf as fitz  # PyMuPDF (API mới, tránh FutureWarning)
except ImportError:
    import fitz  # type: ignore
import numpy as np
import openpyxl
from PIL import Image, ImageFilter

# Khởi tạo OCR 1 lần (thread-safe lazy load) + tự tận dụng GPU nếu máy có CUDA
_ocr_reader = None
_ocr_lock = threading.Lock()

# Cache kết quả OCR theo SHA-256 của ảnh để không phải OCR lặp lại 2 lần giữa /scan-file và /redact-file
_OCR_CACHE_MAX = 32
_OCR_MAX_SIDE = 1600
_ocr_cache: OrderedDict[str, list] = OrderedDict()
_ocr_cache_lock = threading.Lock()


def _get_ocr_reader() -> easyocr.Reader:
    global _ocr_reader
    if _ocr_reader is None:
        with _ocr_lock:
            if _ocr_reader is None:
                use_gpu = False
                try:
                    import torch

                    use_gpu = bool(torch.cuda.is_available())
                except Exception:
                    use_gpu = False
                _ocr_reader = easyocr.Reader(["vi", "en"], gpu=use_gpu)
    return _ocr_reader


def _ocr_image_bytes(data: bytes) -> list:
    """Chạy EasyOCR 1 lần (có cache SHA-256 + thu nhỏ tạm ảnh quá lớn >1600px và scale ngược bbox về ảnh gốc)."""
    key = hashlib.sha256(data).hexdigest()
    with _ocr_cache_lock:
        cached = _ocr_cache.get(key)
        if cached is not None:
            _ocr_cache.move_to_end(key)
            return cached

    img = Image.open(io.BytesIO(data)).convert("RGB")
    orig_w, orig_h = img.size
    max_side = max(orig_w, orig_h)
    scale = 1.0
    work_img = img
    if max_side > _OCR_MAX_SIDE:
        scale = _OCR_MAX_SIDE / float(max_side)
        new_size = (max(1, int(round(orig_w * scale))), max(1, int(round(orig_h * scale))))
        resample = getattr(Image, "Resampling", Image).LANCZOS
        work_img = img.resize(new_size, resample)

    raw_results = _get_ocr_reader().readtext(np.array(work_img), detail=1)
    if scale != 1.0:
        inv = 1.0 / scale
        results = [
            ([[pt[0] * inv, pt[1] * inv] for pt in bbox], text, conf)
            for bbox, text, conf in raw_results
        ]
    else:
        results = raw_results

    with _ocr_cache_lock:
        _ocr_cache[key] = results
        _ocr_cache.move_to_end(key)
        while len(_ocr_cache) > _OCR_CACHE_MAX:
            _ocr_cache.popitem(last=False)

    return results


def _from_text_bytes(data: bytes) -> str:
    for encoding in ("utf-8", "utf-8-sig", "latin-1"):
        try:
            return data.decode(encoding).strip()
        except UnicodeDecodeError:
            continue
    return ""


def get_image_entity_boxes(data: bytes, entities: list[dict]) -> dict:
    """Trả về kích thước ảnh gốc và tọa độ bbox cho từng entity để vẽ nhãn trực quan trên web."""
    img = Image.open(io.BytesIO(data))
    w, h = img.size
    results = _ocr_image_bytes(data)

    box_ranges: list[tuple[int, int, tuple[int, int, int, int]]] = []
    cursor = 0
    for idx, (bbox, ocr_text, _conf) in enumerate(results):
        if idx > 0:
            cursor += 1
        start_pos = cursor
        end_pos = cursor + len(ocr_text)
        xs = [p[0] for p in bbox]
        ys = [p[1] for p in bbox]
        rect = (
            max(0, int(min(xs)) - 4),
            max(0, int(min(ys)) - 4),
            min(w, int(max(xs)) + 4),
            min(h, int(max(ys)) + 4),
        )
        box_ranges.append((start_pos, end_pos, rect))
        cursor = end_pos

    out_boxes: list[dict] = []
    for e_idx, ent in enumerate(entities or []):
        s = ent.get("start")
        e = ent.get("end")
        if not (isinstance(s, int) and isinstance(e, int) and e > s):
            continue
        matched_rects = [
            rect for b_start, b_end, rect in box_ranges if not (b_end <= s or b_start >= e)
        ]
        if matched_rects:
            x1 = min(r[0] for r in matched_rects)
            y1 = min(r[1] for r in matched_rects)
            x2 = max(r[2] for r in matched_rects)
            y2 = max(r[3] for r in matched_rects)
            out_boxes.append(
                {
                    "index": e_idx,
                    "label": ent.get("label", ""),
                    "text": ent.get("text", ""),
                    "x1": x1,
                    "y1": y1,
                    "x2": x2,
                    "y2": y2,
                }
            )

    return {"width": w, "height": h, "boxes": out_boxes}


def _from_image_bytes(data: bytes) -> str:
    results = _ocr_image_bytes(data)
    return "\n".join(text for _bbox, text, _conf in results).strip()


def _from_pdf_bytes(data: bytes) -> str:
    doc = fitz.open(stream=data, filetype="pdf")
    pages_text = []
    for page in doc:
        text = page.get_text().strip()
        # Nếu trang PDF không có text (PDF scan/ảnh), tự động dùng OCR
        if not text:
            pix = page.get_pixmap(dpi=200)
            text = _from_image_bytes(pix.tobytes("png"))
        if text:
            pages_text.append(text)
    return "\n".join(pages_text).strip()


_RASTER_IMAGE_EXTS = {
    ".png": "PNG",
    ".jpg": "JPEG",
    ".jpeg": "JPEG",
    ".webp": "WEBP",
    ".bmp": "BMP",
}


def _from_docx_bytes(data: bytes) -> str:
    document = docx.Document(io.BytesIO(data))
    parts = [p.text.strip() for p in document.paragraphs if p.text.strip()]
    # Đọc thêm nội dung nằm trong các bảng (VD: bảng lương, danh sách khách hàng)
    for table in document.tables:
        for row in table.rows:
            row_text = " | ".join(cell.text.strip() for cell in row.cells if cell.text.strip())
            if row_text:
                parts.append(row_text)

    # Đọc thêm chữ trong các hình ảnh nhúng (word/media/*) nếu có
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            media_names = sorted(
                name
                for name in zf.namelist()
                if name.startswith("word/media/") and Path(name).suffix.lower() in _RASTER_IMAGE_EXTS
            )
            for name in media_names:
                try:
                    img_bytes = zf.read(name)
                    with Image.open(io.BytesIO(img_bytes)) as im:
                        if im.width < 40 or im.height < 40:
                            continue  # Bỏ qua icon/bullet nhỏ
                    img_text = _from_image_bytes(img_bytes)
                    if img_text:
                        parts.append(img_text)
                except Exception:
                    continue
    except zipfile.BadZipFile:
        pass

    return "\n".join(parts).strip()


def _from_xlsx_bytes(data: bytes) -> str:
    wb = openpyxl.load_workbook(io.BytesIO(data), data_only=True)
    lines = []
    for sheet_name in wb.sheetnames:
        ws = wb[sheet_name]
        for row in ws.iter_rows(values_only=True):
            cells = [str(c).strip() for c in row if c is not None and str(c).strip()]
            if cells:
                lines.append(" | ".join(cells))
    return "\n".join(lines).strip()

# Bảng ánh xạ đuôi file -> hàm xử lý
EXTRACTORS = {
    ".txt": _from_text_bytes,
    ".log": _from_text_bytes,
    ".md": _from_text_bytes,
    ".csv": _from_text_bytes,
    ".json": _from_text_bytes,
    ".env": _from_text_bytes,
    ".py": _from_text_bytes,
    ".js": _from_text_bytes,
    ".png": _from_image_bytes,
    ".jpg": _from_image_bytes,
    ".jpeg": _from_image_bytes,
    ".webp": _from_image_bytes,
    ".bmp": _from_image_bytes,
    ".pdf": _from_pdf_bytes,
    ".docx": _from_docx_bytes,
    ".xlsx": _from_xlsx_bytes,
}


def extract_text(input_data: Union[str, Path, bytes], filename: str = "") -> str:
    """
    Chuyển đổi mọi loại input (chuỗi text, đường dẫn file, hoặc bytes) thành plain text.
    Nếu truyền vào là bytes (VD: từ FastAPI UploadFile), cần truyền thêm filename để biết đuôi file.
    """
    # 1. Nếu là bytes (nhận từ API upload)
    if isinstance(input_data, (bytes, bytearray)):
        ext = Path(filename).suffix.lower()
        handler = EXTRACTORS.get(ext)
        if not handler:
            raise ValueError(f"Chưa hỗ trợ định dạng file: {ext or 'không rõ'}")
        return handler(bytes(input_data))

    # 2. Nếu là đường dẫn file thật trên máy
    if isinstance(input_data, Path) or (isinstance(input_data, str) and Path(input_data).is_file()):
        path = Path(input_data)
        ext = path.suffix.lower()
        handler = EXTRACTORS.get(ext, _from_text_bytes)
        return handler(path.read_bytes())

    # 3. Ngược lại: coi như người dùng truyền thẳng chuỗi văn bản thô
    if isinstance(input_data, str):
        return input_data.strip()

    raise TypeError(f"Kiểu dữ liệu không hợp lệ: {type(input_data)}")   
def _build_safe_pattern(term: str) -> re.Pattern[str]:
    """Tạo regex có ranh giới từ (word boundary) để chuỗi ngắn không thay nhầm vào giữa từ khác."""
    escaped = re.escape(term)
    prefix = r"(?<!\w)" if term[0].isalnum() else ""
    suffix = r"(?!\w)" if term[-1].isalnum() else ""
    return re.compile(f"{prefix}{escaped}{suffix}", re.IGNORECASE)


def redact_text_by_spans_or_terms(
    content: str,
    blocked_texts: list[str],
    blocked_spans: list[dict] | None = None,
) -> str:
    """Che văn bản theo đúng vị trí (start, end) nếu có; fallback sang thay theo ranh giới từ."""
    if not content:
        return content

    # Ưu tiên che chính xác theo vị trí span
    valid_spans: list[tuple[int, int]] = []
    if blocked_spans:
        # Tính offset nếu extract_text đã strip() khoảng trắng đầu file
        lead_offset = len(content) - len(content.lstrip())
        for sp in blocked_spans:
            s = sp.get("start")
            e = sp.get("end")
            expected = sp.get("text", "")
            if not (isinstance(s, int) and isinstance(e, int) and 0 <= s < e):
                continue
            if e <= len(content) and (not expected or content[s:e] == expected):
                valid_spans.append((s, e))
            elif (
                lead_offset > 0
                and e + lead_offset <= len(content)
                and (not expected or content[s + lead_offset : e + lead_offset] == expected)
            ):
                valid_spans.append((s + lead_offset, e + lead_offset))

    if valid_spans:
        valid_spans.sort(key=lambda x: (x[0], -(x[1] - x[0])))
        merged: list[tuple[int, int]] = []
        for s, e in valid_spans:
            if not merged or s >= merged[-1][1]:
                merged.append((s, e))
            else:
                merged[-1] = (merged[-1][0], max(merged[-1][1], e))

        out = content
        for s, e in reversed(merged):
            out = out[:s] + "[ĐÃ CHE]" + out[e:]
        return out

    # Fallback: thay theo ranh giới từ, bỏ qua chuỗi < 3 ký tự
    out = content
    targets = sorted({t.strip() for t in blocked_texts if len(t.strip()) >= 3}, key=len, reverse=True)
    for t in targets:
        out = _build_safe_pattern(t).sub("[ĐÃ CHE]", out)
    return out


def redact_image_bytes(
    data: bytes,
    blocked_texts: list[str],
    blocked_spans: list[dict] | None = None,
) -> bytes:
    """Tìm tọa độ các chuỗi cần che trên ảnh và làm mờ (Gaussian Blur) đúng vùng chữ đó."""
    img = Image.open(io.BytesIO(data)).convert("RGB")
    if not blocked_texts and not blocked_spans:
        out = io.BytesIO()
        img.save(out, format="PNG")
        return out.getvalue()

    # Dùng cache OCR SHA-256 (nếu vừa chạy /scan-file sẽ lấy ngay trong ~0.05s thay vì OCR lại)
    results = _ocr_image_bytes(data)

    # Tính dải offset ký tự của từng box OCR trong chuỗi "\n".join(lines) (khớp _from_image_bytes)
    box_ranges: list[tuple[int, int]] = []
    cursor = 0
    for idx, (_bbox, ocr_text, _conf) in enumerate(results):
        if idx > 0:
            cursor += 1  # ký tự '\n'
        start_pos = cursor
        end_pos = cursor + len(ocr_text)
        box_ranges.append((start_pos, end_pos))
        cursor = end_pos

    # 1. Nếu có blocked_spans hợp lệ -> che chính xác theo vị trí box OCR trùng span
    valid_spans = [
        (sp["start"], sp["end"])
        for sp in (blocked_spans or [])
        if isinstance(sp.get("start"), int)
        and isinstance(sp.get("end"), int)
        and sp["end"] > sp["start"]
    ]

    # 2. Fallback theo chuỗi (chỉ so khớp an toàn, KHÔNG dùng ocr_lower in frag!)
    blocked_patterns: list[tuple[str, re.Pattern[str]]] = []
    if not valid_spans:
        for t in blocked_texts:
            for line in t.splitlines():
                frag = line.strip()
                if len(frag) >= 3:
                    blocked_patterns.append((frag.lower(), _build_safe_pattern(frag)))

    def _should_blur(idx: int, ocr_text: str) -> bool:
        if valid_spans:
            b_start, b_end = box_ranges[idx]
            return any(not (b_end <= s or b_start >= e) for s, e in valid_spans)
        ocr_lower = ocr_text.strip().lower()
        if not ocr_lower:
            return False
        for frag_low, pattern in blocked_patterns:
            if frag_low == ocr_lower or pattern.search(ocr_text):
                return True
        return False

    for idx, (bbox, ocr_text, _conf) in enumerate(results):
        if _should_blur(idx, ocr_text):
            xs = [p[0] for p in bbox]
            ys = [p[1] for p in bbox]
            x1 = max(0, int(min(xs)) - 4)
            y1 = max(0, int(min(ys)) - 4)
            x2 = min(img.width, int(max(xs)) + 4)
            y2 = min(img.height, int(max(ys)) + 4)
            if x2 > x1 and y2 > y1:
                region = img.crop((x1, y1, x2, y2)).filter(ImageFilter.GaussianBlur(radius=14))
                img.paste(region, (x1, y1))

    out = io.BytesIO()
    img.save(out, format="PNG")
    return out.getvalue()


def _blur_embedded_image_if_matched(
    img_bytes: bytes,
    patterns: list[tuple[str, re.Pattern[str]]],
    out_format: str,
) -> bytes | None:
    """Làm mờ các vùng chữ khớp patterns trên ảnh nhúng; trả về None nếu ảnh không có vùng nào cần che."""
    try:
        img = Image.open(io.BytesIO(img_bytes))
        if img.width < 40 or img.height < 40:
            return None
        orig_mode = img.mode
        rgb = img.convert("RGB")
        results = _ocr_image_bytes(img_bytes)

        matched_any = False
        for bbox, ocr_text, _conf in results:
            ocr_lower = ocr_text.strip().lower()
            if not ocr_lower:
                continue
            if any(frag_low == ocr_lower or pat.search(ocr_text) for frag_low, pat in patterns):
                xs = [p[0] for p in bbox]
                ys = [p[1] for p in bbox]
                x1 = max(0, int(min(xs)) - 4)
                y1 = max(0, int(min(ys)) - 4)
                x2 = min(rgb.width, int(max(xs)) + 4)
                y2 = min(rgb.height, int(max(ys)) + 4)
                if x2 > x1 and y2 > y1:
                    region = rgb.crop((x1, y1, x2, y2)).filter(ImageFilter.GaussianBlur(radius=14))
                    rgb.paste(region, (x1, y1))
                    matched_any = True

        if not matched_any:
            return None

        out = io.BytesIO()
        save_img = rgb if out_format == "JPEG" else (rgb.convert(orig_mode) if orig_mode in {"RGBA", "L"} else rgb)
        save_img.save(out, format=out_format)
        return out.getvalue()
    except Exception:
        return None


def redact_docx_bytes(data: bytes, blocked_texts: list[str]) -> bytes:
    """Thay thế các thông tin nhạy cảm trong file Word (.docx) thành [ĐÃ CHE] và làm mờ ảnh nhúng nếu có."""
    document = docx.Document(io.BytesIO(data))
    targets = sorted({t.strip() for t in blocked_texts if len(t.strip()) >= 3}, key=len, reverse=True)
    patterns = [_build_safe_pattern(t) for t in targets]

    def _mask_paragraph(paragraph):
        for pattern in patterns:
            if pattern.search(paragraph.text):
                for run in paragraph.runs:
                    if pattern.search(run.text):
                        run.text = pattern.sub("[ĐÃ CHE]", run.text)
                if pattern.search(paragraph.text):
                    paragraph.text = pattern.sub("[ĐÃ CHE]", paragraph.text)

    for p in document.paragraphs:
        _mask_paragraph(p)
    for table in document.tables:
        for row in table.rows:
            for cell in row.cells:
                for p in cell.paragraphs:
                    _mask_paragraph(p)

    out = io.BytesIO()
    document.save(out)
    docx_bytes = out.getvalue()

    if not targets:
        return docx_bytes

    # Nếu file Word có ảnh nhúng -> làm mờ vùng nhạy cảm trên ảnh (giữ nguyên byte gốc với ảnh không nhạy cảm)
    try:
        with zipfile.ZipFile(io.BytesIO(docx_bytes), "r") as zin:
            media_entries = [
                name
                for name in zin.namelist()
                if name.startswith("word/media/") and Path(name).suffix.lower() in _RASTER_IMAGE_EXTS
            ]
            if not media_entries:
                return docx_bytes

            img_patterns: list[tuple[str, re.Pattern[str]]] = []
            for t in targets:
                for line in t.splitlines():
                    frag = line.strip()
                    if len(frag) >= 3:
                        img_patterns.append((frag.lower(), _build_safe_pattern(frag)))

            if not img_patterns:
                return docx_bytes

            replaced_media: dict[str, bytes] = {}
            for name in media_entries:
                ext = Path(name).suffix.lower()
                redacted_img = _blur_embedded_image_if_matched(
                    zin.read(name), img_patterns, _RASTER_IMAGE_EXTS[ext]
                )
                if redacted_img is not None:
                    replaced_media[name] = redacted_img

            if not replaced_media:
                return docx_bytes

            repacked = io.BytesIO()
            with zipfile.ZipFile(repacked, "w", compression=zipfile.ZIP_DEFLATED) as zout:
                for item in zin.infolist():
                    payload = replaced_media.get(item.filename, zin.read(item.filename))
                    zout.writestr(item, payload)
            return repacked.getvalue()
    except zipfile.BadZipFile:
        return docx_bytes


def redact_pdf_bytes(data: bytes, blocked_texts: list[str]) -> bytes:
    """Bôi đen các đoạn text nhạy cảm trực tiếp trên file PDF."""
    doc = fitz.open(stream=data, filetype="pdf")
    targets = sorted({t.strip() for t in blocked_texts if len(t.strip()) >= 3}, key=len, reverse=True)
    for page in doc:
        for text in targets:
            for rect in page.search_for(text):
                page.add_redact_annot(rect, fill=(0.12, 0.16, 0.23))
        page.apply_redactions()
    return doc.tobytes()


def redact_xlsx_bytes(data: bytes, blocked_texts: list[str]) -> bytes:
    """Thay thế nội dung nhạy cảm trong các ô Excel (.xlsx) thành [ĐÃ CHE] theo ranh giới từ."""
    wb = openpyxl.load_workbook(io.BytesIO(data))
    targets = sorted({t.strip() for t in blocked_texts if len(t.strip()) >= 3}, key=len, reverse=True)
    patterns = [_build_safe_pattern(t) for t in targets]
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for cell in row:
                if isinstance(cell.value, str):
                    val = cell.value
                    for pattern in patterns:
                        val = pattern.sub("[ĐÃ CHE]", val)
                    cell.value = val
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()