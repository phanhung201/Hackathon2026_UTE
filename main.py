from datetime import datetime
import json
import os
import urllib.request
from pathlib import Path
from fastapi import FastAPI, File, Form, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

from lehuan.input_extractor import (
    extract_text,
    redact_docx_bytes,
    redact_image_bytes,
    redact_pdf_bytes,
    redact_xlsx_bytes,
)
from phanhung import analyze_and_mask, analyze_risk, detect_by_regex, mask_text, unmask_text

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
        "ai_loaded": ai_entities is not None,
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
DEFAULT_AI_AGENT_URL = "https://corporations-frog-tracker-grove.trycloudflare.com/predict"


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


def predict_ai_entities(text: str, min_score: float = 0.5) -> list[dict] | None:
    """Chạy model AI NER trên văn bản (ưu tiên AI Agent từ xa, fallback về local AI/)."""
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

    entities: list[dict] = []
    chunk_size = 1000
    stride = 150
    n = len(text)
    offset = 0

    while offset < n:
        end_pos = min(offset + chunk_size, n)
        if end_pos < n:
            split_at = text.rfind("\n", offset, end_pos)
            if split_at == -1:
                split_at = text.rfind(" ", offset, end_pos)
            if split_at > offset + chunk_size // 2:
                end_pos = split_at

        chunk = text[offset:end_pos]
        for item in nlp(chunk):
            score = float(item.get("score", 0.0))
            if score < min_score:
                continue
            start = item.get("start")
            end = item.get("end")
            if not isinstance(start, int) or not isinstance(end, int) or end <= start:
                continue

            abs_start = offset + start
            abs_end = offset + end
            raw_span = text[abs_start:abs_end]
            stripped = raw_span.strip()
            if not stripped:
                continue

            lead = len(raw_span) - len(raw_span.lstrip())
            abs_start += lead
            abs_end = abs_start + len(stripped)

            entities.append(
                {
                    "text": stripped,
                    "label": item.get("entity_group", ""),
                    "start": abs_start,
                    "end": abs_end,
                    "score": round(score, 4),
                    "source": "ai",
                }
            )

        if end_pos >= n:
            break
        offset = max(end_pos - stride, offset + 1)

    return entities


class TextRequest(BaseModel):
    text: str
    mode: str = "placeholder"  # placeholder | stars | partial
    selected_indices: list[int] | None = None


class UnmaskRequest(BaseModel):
    text: str
    mapping: dict[str, str]


@app.post("/scan-text")
async def scan_text(req: TextRequest):
    ai_entities = predict_ai_entities(req.text)
    return analyze_and_mask(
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
    regex_entities = detect_by_regex(extracted)
    _save_debug_detections(filename, extracted, ai_entities, regex_entities)

    result = analyze_and_mask(extracted, ai_entities=ai_entities)

    # Trả thêm field "findings" để tương thích ngược với extension hiện tại
    findings = [
        {"text": e["text"], "label": e["label"], "risk": result["risk"]["level"]}
        for e in result["entities"]
    ]
    return {
        "filename": file.filename,
        "extracted_text": extracted,
        "risk": result["risk"],
        "entities": result["entities"],
        "findings": findings,
    }


@app.post("/redact-file")
async def redact_file(file: UploadFile = File(...), blocked_texts: str = Form("[]")):
    """Input định dạng nào -> trả ra đúng định dạng đó sau khi che."""
    file_bytes = await file.read()
    texts = json.loads(blocked_texts)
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
        for t in sorted(texts, key=len, reverse=True):
            content = content.replace(t, "[ĐÃ CHE]")
        return Response(content=content.encode("utf-8"), media_type="text/plain")

    return Response(content=redact_image_bytes(file_bytes, texts), media_type="image/png")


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