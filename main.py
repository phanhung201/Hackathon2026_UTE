from datetime import datetime
import json
import os
import urllib.request
from pathlib import Path
import re
from fastapi import FastAPI, File, Form, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

from lehuan.input_extractor import (
    extract_text,
    get_image_entity_boxes,
    redact_docx_bytes,
    redact_image_bytes,
    redact_pdf_bytes,
    redact_text_by_spans_or_terms,
    redact_xlsx_bytes,
)
from phanhung import (
    analyze_and_mask,
    analyze_risk,
    detect_by_regex,
    mask_text,
    merge_entities,
    normalize_label,
    unmask_text,
)
from phanhung.validators import (
    contains_boilerplate,
    ip_is_sensitive,
    is_date_like,
    is_placeholder_secret,
    is_province_only,
    is_title_only,
    looks_like_address,
    looks_like_secret,
)

# Công tắc bật/tắt AI và Regex độc lập để dễ test từng phần
USE_AI = True
USE_REGEX = True

# Ngưỡng độ tin cậy riêng cho từng nhãn AI (giảm false positive)
AI_LABEL_THRESHOLDS: dict[str, float] = {
    "CREDENTIAL": 0.85,
    "SERVER_INFO": 0.85,
    "ID_PERSON": 0.85,
    "FINANCIAL": 0.85,
    "ADDRESS": 0.80,
    "PERSON": 0.78,
}
AI_MAX_SPAN_LEN = 65

_DOC_NUMBER_RE = re.compile(r"^\d{1,6}/[A-ZĐ]{2,}(?:-[A-ZĐ0-9]+)*$", re.IGNORECASE)
_IPV4_LIKE_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?$")
_TRIM_PUNCT = " \t\r\n.,;:!?()[]{}<>\"'`"


def _is_noisy_ai_entity(text: str, label: str, full_text: str = "", start: int = 0) -> bool:
    """Lọc các dự đoán nhiễu/rác/sai bối cảnh từ model AI bằng shared validators."""
    cleaned = text.strip()
    if len(cleaned) < 3 or len(cleaned) > AI_MAX_SPAN_LEN:
        return True
    if not any(ch.isalnum() for ch in cleaned):
        return True
    if contains_boilerplate(cleaned) or is_title_only(cleaned):
        return True

    if label == "PERSON":
        if is_province_only(cleaned) or is_date_like(cleaned):
            return True
    elif label == "ADDRESS":
        if not looks_like_address(cleaned) or is_date_like(cleaned):
            return True
    elif label == "ID_PERSON":
        if is_date_like(cleaned) or _DOC_NUMBER_RE.match(cleaned) or _IPV4_LIKE_RE.match(cleaned):
            return True
        if len(re.sub(r"[^A-Za-z0-9]", "", cleaned)) < 6:
            return True
    elif label == "SERVER_INFO":
        if is_date_like(cleaned):
            return True
        if _IPV4_LIKE_RE.match(cleaned) and not ip_is_sensitive(cleaned, full_text, start):
            return True
    elif label == "CREDENTIAL":
        if is_placeholder_secret(cleaned) or not looks_like_secret(cleaned):
            return True

    return False

# Bật True để xuất 2 file debug (AI & Regex đọc được gì) phục vụ quá trình dev; tắt False khi demo chính thức
DEBUG_SAVE_DETECTIONS = True
DEBUG_DIR = Path(__file__).resolve().parent / "debug_logs"


def _save_debug_detections(
    filename: str,
    extracted_text: str,
    ai_entities: list[dict] | None,
    regex_entities: list[dict],
) -> None:
    if not DEBUG_SAVE_DETECTIONS:
        return
    DEBUG_DIR.mkdir(exist_ok=True)
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    ai_payload = {
        "timestamp": ts,
        "filename": filename,
        "extracted_text": extracted_text,
        "use_ai": USE_AI,
        "ai_loaded": bool(USE_AI and _ai_pipeline is not None),
        "count": len(ai_entities or []),
        "entities": ai_entities or [],
    }
    regex_payload = {
        "timestamp": ts,
        "filename": filename,
        "extracted_text": extracted_text,
        "count": len(regex_entities),
        "entities": regex_entities,
    }

    (DEBUG_DIR / "ai_detected.json").write_text(
        json.dumps(ai_payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (DEBUG_DIR / "regex_detected.json").write_text(
        json.dumps(regex_payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )

app = FastAPI(title="ABC Company DLP Guard API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
async def serve_ui():
    return FileResponse(Path(__file__).resolve().parent / "static" / "index.html")


def _load_ai_pipeline():
    """Lazy-load model NER XLM-RoBERTa trong thư mục AI/."""
    global _ai_pipeline
    if _ai_pipeline is not None:
        return _ai_pipeline

    model_dir = Path(__file__).resolve().parent / "AI"
    if not model_dir.exists():
        return None

    import torch
    from transformers import AutoModelForTokenClassification, AutoTokenizer, pipeline

    device = 0 if torch.cuda.is_available() else -1
    tokenizer = AutoTokenizer.from_pretrained(str(model_dir), local_files_only=True)
    model = AutoModelForTokenClassification.from_pretrained(str(model_dir), local_files_only=True)
    _ai_pipeline = pipeline(
        "token-classification",
        model=model,
        tokenizer=tokenizer,
        aggregation_strategy="simple",
        device=device,
    )
    return _ai_pipeline


_ai_pipeline = None
DEFAULT_AI_AGENT_URL = "https://owns-thereby-dramatically-amongst.trycloudflare.com/predict"


def _predict_remote_ai_entities(text: str, min_score: float = 0.5) -> list[dict] | None:
    """Gọi AI Agent từ xa (qua Cloudflare Tunnel) để nhận diện thực thể nhạy cảm."""
    agent_url = os.getenv("AI_AGENT_URL", DEFAULT_AI_AGENT_URL).strip()
    if not agent_url:
        return None

    payload = json.dumps({"text": text}).encode("utf-8")
    req = urllib.request.Request(
        agent_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        print(f"[AI Agent] Không thể gọi {agent_url}, fallback về local/Regex: {exc}")
        return None

    raw_entities = data.get("entities", data) if isinstance(data, dict) else data
    if not isinstance(raw_entities, list):
        return None

    entities: list[dict] = []
    for item in raw_entities:
        if not isinstance(item, dict):
            continue
        score = float(item.get("score", 1.0))
        if score < min_score:
            continue
        ent_text = (item.get("text") or item.get("word") or "").strip()
        label = item.get("label") or item.get("entity_group") or ""
        if not ent_text or not label:
            continue
        entities.append(
            {
                "text": ent_text,
                "label": label,
                "start": item.get("start"),
                "end": item.get("end"),
                "score": round(score, 4),
                "source": "ai",
            }
        )
    return entities


def _iter_ai_chunks(text: str, max_chars: int = 250) -> list[tuple[int, str]]:
    """Chia văn bản theo từng dòng / cụm dòng ngắn (<= 250 ký tự) để OCR không bị tràn span giữa các dòng."""
    chunks: list[tuple[int, str]] = []
    pos = 0
    cur_start: int | None = None
    cur_end = 0

    for line in text.splitlines(keepends=True):
        line_start = pos
        line_end = pos + len(line)
        pos = line_end

        if not line.strip():
            if cur_start is not None:
                chunks.append((cur_start, text[cur_start:cur_end]))
                cur_start = None
            continue

        # Nếu 1 dòng đơn dài hơn max_chars -> cắt theo khoảng trắng có stride nhẹ
        if len(line) > max_chars:
            if cur_start is not None:
                chunks.append((cur_start, text[cur_start:cur_end]))
                cur_start = None
            sub_pos = line_start
            while sub_pos < line_end:
                sub_end = min(sub_pos + max_chars, line_end)
                if sub_end < line_end:
                    sp = text.rfind(" ", sub_pos, sub_end)
                    if sp > sub_pos + max_chars // 2:
                        sub_end = sp
                chunks.append((sub_pos, text[sub_pos:sub_end]))
                sub_pos = sub_end if sub_end > sub_pos else sub_pos + max_chars
            continue

        if cur_start is None:
            cur_start = line_start
            cur_end = line_end
        elif line_end - cur_start <= max_chars:
            cur_end = line_end
        else:
            chunks.append((cur_start, text[cur_start:cur_end]))
            cur_start = line_start
            cur_end = line_end

    if cur_start is not None:
        chunks.append((cur_start, text[cur_start:cur_end]))
    return chunks


def predict_ai_entities(text: str, min_score: float = 0.75) -> list[dict] | None:
    """Chạy model AI NER (ưu tiên AI Agent từ xa, fallback về local AI/ theo từng cụm dòng ngắn)."""
    if not USE_AI:
        return None
    if not text or not text.strip():
        return []

    remote_entities = _predict_remote_ai_entities(text, min_score=min_score)
    if remote_entities is not None:
        return remote_entities

    try:
        nlp = _load_ai_pipeline()
    except Exception as exc:
        print(f"[AI] Không thể tải model AI, tạm dùng Regex: {exc}")
        return None

    if nlp is None:
        return None

    chunks = _iter_ai_chunks(text, max_chars=250)
    if not chunks:
        return []

    chunk_texts = [c for _off, c in chunks]
    try:
        import torch

        with torch.inference_mode():
            batch_outputs = nlp(chunk_texts, batch_size=8)
    except Exception:
        batch_outputs = nlp(chunk_texts, batch_size=8)

    # Khi chỉ có 1 chunk, một số phiên bản transformers trả về list[dict] thay vì list[list[dict]]
    if len(chunk_texts) == 1 and batch_outputs and isinstance(batch_outputs[0], dict):
        batch_outputs = [batch_outputs]

    entities: list[dict] = []
    for (offset, _chunk), items in zip(chunks, batch_outputs):
        for item in items:
            raw_label = normalize_label(item.get("entity_group", ""))
            threshold = AI_LABEL_THRESHOLDS.get(raw_label, min_score)
            score = float(item.get("score", 0.0))
            if score < threshold:
                continue

            start = item.get("start")
            end = item.get("end")
            if not isinstance(start, int) or not isinstance(end, int) or end <= start:
                continue

            abs_start = offset + start
            abs_end = offset + end
            raw_span = text[abs_start:abs_end]

            # Không cho 1 span AI vượt qua ký tự xuống dòng: tách theo từng dòng con
            sub_pos = abs_start
            for part in raw_span.splitlines(keepends=True):
                part_start = sub_pos
                part_end = sub_pos + len(part)
                sub_pos = part_end

                trimmed = part.strip(_TRIM_PUNCT)
                if not trimmed:
                    continue
                lead = len(part) - len(part.lstrip(_TRIM_PUNCT))
                t_start = part_start + lead
                t_end = t_start + len(trimmed)

                entities.append(
                    {
                        "text": trimmed,
                        "label": raw_label,
                        "start": t_start,
                        "end": t_end,
                        "score": round(score, 4),
                        "source": "ai",
                    }
                )

    # Gộp các mảnh liên tiếp cùng nhãn bị tokenizer cắt rời trên cùng 1 dòng (VD: "P" + "HAN MẠNH HÙNG")
    entities.sort(key=lambda e: (e["start"], e["end"]))
    merged_ai: list[dict] = []
    for ent in entities:
        if merged_ai:
            prev = merged_ai[-1]
            gap = text[prev["end"] : ent["start"]]
            if prev["label"] == ent["label"] and ent["start"] <= prev["end"] + 1 and "\n" not in gap:
                new_end = max(prev["end"], ent["end"])
                merged_text = text[prev["start"] : new_end].strip(_TRIM_PUNCT)
                if len(merged_text) <= AI_MAX_SPAN_LEN:
                    prev["end"] = new_end
                    prev["text"] = merged_text
                    prev["score"] = max(prev["score"], ent["score"])
                    continue
        merged_ai.append(ent)

    # Lọc các entity rác / quá ngắn / tiêu đề hành chính / public IP / placeholder
    filtered = [
        e for e in merged_ai
        if not _is_noisy_ai_entity(e["text"], e["label"], full_text=text, start=e["start"])
    ]
    return filtered


class TextRequest(BaseModel):
    text: str
    mode: str = "placeholder"  # placeholder | stars | partial
    selected_indices: list[int] | None = None


class UnmaskRequest(BaseModel):
    text: str
    mapping: dict[str, str]


def _run_pipeline(
    text: str,
    ai_entities: list[dict] | None,
    mode: str = "placeholder",
    selected_indices: list[int] | None = None,
) -> dict:
    if USE_REGEX:
        return analyze_and_mask(
            text,
            ai_entities=ai_entities,
            mode=mode,
            selected_indices=selected_indices,
        )
    entities = merge_entities(text, ai_entities, regex_entities=[])
    risk = analyze_risk(entities)
    masked = mask_text(text, entities, mode=mode, selected_indices=selected_indices)
    return {
        "entities": entities,
        "risk": risk,
        "masked_text": masked["masked_text"],
        "mapping": masked["mapping"],
        "masked_count": masked["masked_count"],
    }


@app.post("/scan-text")
async def scan_text(req: TextRequest):
    ai_entities = predict_ai_entities(req.text)
    return _run_pipeline(
        req.text,
        ai_entities=ai_entities,
        mode=req.mode,
        selected_indices=req.selected_indices,
    )


@app.post("/unmask-text")
async def api_unmask_text(req: UnmaskRequest):
    return {"restored_text": unmask_text(req.text, req.mapping)}


@app.post("/scan-file")
async def scan_file(file: UploadFile = File(...)):
    file_bytes = await file.read()
    filename = file.filename or "image.png"
    extracted = extract_text(file_bytes, filename=filename)

    ai_entities = predict_ai_entities(extracted)
    regex_entities = detect_by_regex(extracted) if USE_REGEX else []
    _save_debug_detections(filename, extracted, ai_entities, regex_entities)

    result = _run_pipeline(extracted, ai_entities=ai_entities)

    # Trả thêm field "findings" (kèm source, score, start, end để extension hiển thị & che theo vị trí)
    findings = [
        {
            "text": e["text"],
            "label": e["label"],
            "risk": result["risk"]["level"],
            "source": e.get("source", "regex"),
            "score": e.get("score"),
            "start": e.get("start"),
            "end": e.get("end"),
        }
        for e in result["entities"]
    ]
    ext = Path(filename).suffix.lower()
    image_boxes = (
        get_image_entity_boxes(file_bytes, result["entities"])
        if ext in {".png", ".jpg", ".jpeg", ".webp", ".bmp"}
        else None
    )

    return {
        "filename": file.filename,
        "extracted_text": extracted,
        "risk": result["risk"],
        "entities": result["entities"],
        "findings": findings,
        "image_boxes": image_boxes,
    }


@app.post("/redact-file")
async def redact_file(
    file: UploadFile = File(...),
    blocked_texts: str = Form("[]"),
    blocked_spans: str = Form("[]"),
):
    """Input định dạng nào -> trả ra đúng định dạng đó sau khi che (ưu tiên che theo đúng vị trí span)."""
    file_bytes = await file.read()
    texts = json.loads(blocked_texts)
    try:
        spans = json.loads(blocked_spans)
    except json.JSONDecodeError:
        spans = []
    ext = Path(file.filename or "image.png").suffix.lower()

    if ext == ".docx":
        return Response(
            content=redact_docx_bytes(file_bytes, texts),
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )
    if ext == ".pdf":
        return Response(content=redact_pdf_bytes(file_bytes, texts), media_type="application/pdf")
    if ext == ".xlsx":
        return Response(
            content=redact_xlsx_bytes(file_bytes, texts),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    if ext in {".txt", ".csv", ".json", ".env", ".log", ".md", ".py", ".js"}:
        content = file_bytes.decode("utf-8", errors="ignore")
        redacted = redact_text_by_spans_or_terms(content, texts, spans)
        return Response(content=redacted.encode("utf-8"), media_type="text/plain")

    return Response(
        content=redact_image_bytes(file_bytes, texts, blocked_spans=spans),
        media_type="image/png",
    )


@app.post("/scan-regex")
async def scan_regex_file(
    file: UploadFile = File(...),
    mode: str = Form("placeholder"),
):
    """Extract text from any supported file (.docx, .png, .pdf, .xlsx, .txt) and run Regex-only detection."""
    file_bytes = await file.read()
    filename = file.filename or "upload.txt"
    extracted = extract_text(file_bytes, filename=filename)
    entities = detect_by_regex(extracted)
    risk = analyze_risk(entities)
    masked = mask_text(extracted, entities, mode=mode if mode in {"placeholder", "stars", "partial"} else "placeholder")
    return {
        "filename": filename,
        "extracted_text": extracted,
        "entities": entities,
        "risk": risk,
        "masked_text": masked["masked_text"],
        "mapping": masked["mapping"],
        "masked_count": masked["masked_count"],
    }


@app.post("/scan-regex-text")
async def scan_regex_text(req: TextRequest):
    """Run Regex-only detection on raw text."""
    entities = detect_by_regex(req.text)
    risk = analyze_risk(entities)
    masked = mask_text(
        req.text,
        entities,
        mode=req.mode if req.mode in {"placeholder", "stars", "partial"} else "placeholder",
        selected_indices=req.selected_indices,
    )
    return {
        "extracted_text": req.text,
        "entities": entities,
        "risk": risk,
        "masked_text": masked["masked_text"],
        "mapping": masked["mapping"],
        "masked_count": masked["masked_count"],
    }


@app.get("/regex-tester")
async def regex_tester_page():
    """Serve the interactive Regex Tester HTML page."""
    html_path = Path(__file__).resolve().parent / "web" / "regex_tester.html"
    return FileResponse(html_path, media_type="text/html")


@app.get("/regex-only")
async def regex_only_page():
    """Serve the minimal Regex-only Inspector HTML page."""
    html_path = Path(__file__).resolve().parent / "web" / "regex_only.html"
    return FileResponse(html_path, media_type="text/html")
