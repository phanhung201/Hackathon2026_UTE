import json
from fastapi import FastAPI, File, Form, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from input_extractor import extract_text, redact_docx_bytes, redact_image_bytes
from scanner import scan_sensitive_data

app = FastAPI(title="DLP Local Scanner")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.post("/scan-file")
async def scan_file(file: UploadFile = File(...)):
    file_bytes = await file.read()
    extracted_text = extract_text(file_bytes, filename=file.filename or "image.png")
    findings = scan_sensitive_data(extracted_text)

    return {
        "filename": file.filename,
        "extracted_text": extracted_text,
        "findings": findings,
    }

@app.post("/redact-image")
async def redact_image(
    file: UploadFile = File(...),
    blocked_texts: str = Form("[]"),
):
    file_bytes = await file.read()
    texts_to_hide = json.loads(blocked_texts)
    redacted_png = redact_image_bytes(file_bytes, texts_to_hide)
    return Response(content=redacted_png, media_type="image/png")
@app.post("/redact-docx")
async def redact_docx(
    file: UploadFile = File(...),
    blocked_texts: str = Form("[]"),
):
    file_bytes = await file.read()
    texts_to_hide = json.loads(blocked_texts)
    redacted_bytes = redact_docx_bytes(file_bytes, texts_to_hide)
    return Response(
        content=redacted_bytes,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )