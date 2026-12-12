import io
import re
from pathlib import Path
from typing import Union

import docx
import easyocr
import fitz  # PyMuPDF
import numpy as np
import openpyxl
from PIL import Image, ImageFilter

# Khởi tạo OCR 1 lần (lazy load) để không bị chậm khi gọi nhiều lần
_ocr_reader = None


def _get_ocr_reader() -> easyocr.Reader:
    global _ocr_reader
    if _ocr_reader is None:
        _ocr_reader = easyocr.Reader(["vi", "en"], gpu=False)
    return _ocr_reader


def _from_text_bytes(data: bytes) -> str:
    for encoding in ("utf-8", "utf-8-sig", "latin-1"):
        try:
            return data.decode(encoding).strip()
        except UnicodeDecodeError:
            continue
    return ""


def _from_image_bytes(data: bytes) -> str:
    img = Image.open(io.BytesIO(data)).convert("RGB")
    lines = _get_ocr_reader().readtext(np.array(img), detail=0)
    return "\n".join(lines).strip()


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


def _from_docx_bytes(data: bytes) -> str:
    document = docx.Document(io.BytesIO(data))
    parts = [p.text.strip() for p in document.paragraphs if p.text.strip()]
    # Đọc thêm nội dung nằm trong các bảng (VD: bảng lương, danh sách khách hàng)
    for table in document.tables:
        for row in table.rows:
            row_text = " | ".join(cell.text.strip() for cell in row.cells if cell.text.strip())
            if row_text:
                parts.append(row_text)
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
def redact_image_bytes(data: bytes, blocked_texts: list[str]) -> bytes:
    """Tìm tọa độ các chuỗi cần che trên ảnh và làm mờ (Gaussian Blur) vùng chữ đó."""
    img = Image.open(io.BytesIO(data)).convert("RGB")
    if not blocked_texts:
        out = io.BytesIO()
        img.save(out, format="PNG")
        return out.getvalue()

    # detail=1 trả về cả tọa độ khung chữ (bbox) và nội dung chữ
    results = _get_ocr_reader().readtext(np.array(img), detail=1)
    blocked_lower = [t.strip().lower() for t in blocked_texts if t.strip()]

    for bbox, ocr_text, _conf in results:
        ocr_lower = ocr_text.lower()
        if any(b in ocr_lower for b in blocked_lower):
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
def redact_docx_bytes(data: bytes, blocked_texts: list[str]) -> bytes:
    """Thay thế các thông tin nhạy cảm trong file Word (.docx) thành [ĐÃ CHE]."""
    document = docx.Document(io.BytesIO(data))
    targets = sorted([t for t in blocked_texts if t.strip()], key=len, reverse=True)

    def _mask_paragraph(paragraph):
        for t in targets:
            pattern = re.compile(re.escape(t), re.IGNORECASE)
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
    return out.getvalue()
def redact_pdf_bytes(data: bytes, blocked_texts: list[str]) -> bytes:
    """Bôi đen các đoạn text nhạy cảm trực tiếp trên file PDF."""
    doc = fitz.open(stream=data, filetype="pdf")
    for page in doc:
        for text in blocked_texts:
            if not text.strip():
                continue
            for rect in page.search_for(text):
                page.add_redact_annot(rect, fill=(0.12, 0.16, 0.23))
        page.apply_redactions()
    return doc.tobytes()


def redact_xlsx_bytes(data: bytes, blocked_texts: list[str]) -> bytes:
    """Thay thế nội dung nhạy cảm trong các ô Excel (.xlsx) thành [ĐÃ CHE]."""
    wb = openpyxl.load_workbook(io.BytesIO(data))
    targets = sorted([t for t in blocked_texts if t.strip()], key=len, reverse=True)
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for cell in row:
                if isinstance(cell.value, str):
                    val = cell.value
                    for t in targets:
                        val = re.compile(re.escape(t), re.IGNORECASE).sub("[ĐÃ CHE]", val)
                    cell.value = val
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()