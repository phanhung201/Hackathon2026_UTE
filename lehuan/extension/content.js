// Đổi dòng này nếu bạn chạy lại cloudflared hoặc đổi sang server khác
const API_BASE_URL = "https://owns-thereby-dramatically-amongst.trycloudflare.com";
const LOCAL_FALLBACK_URL = "http://localhost:8000";

// Không chặn file trên chính trang web ABC DLP Guard (tránh extension tự chặn dropzone của web)
function isOwnDlpWebApp() {
    const host = (window.location.host || "").toLowerCase();
    return (
        host === "localhost:8000" ||
        host === "127.0.0.1:8000" ||
        document.title.includes("hid-repla") ||
        document.title.includes("ABC DLP Guard")
    );
}

async function fetchDlpApi(path, formData) {
    try {
        const res = await fetch(`${API_BASE_URL}${path}`, {
            method: "POST",
            body: formData,
        });
        // Nếu Cloudflare Tunnel bị sập (502/503/530) -> tự fallback sang localhost
        if (API_BASE_URL !== LOCAL_FALLBACK_URL && (res.status === 530 || res.status === 502 || res.status === 503)) {
            console.warn(`[DLP Guard] Tunnel lỗi HTTP ${res.status}, tự chuyển sang ${LOCAL_FALLBACK_URL}...`);
            return await fetch(`${LOCAL_FALLBACK_URL}${path}`, {
                method: "POST",
                body: formData,
            });
        }
        return res;
    } catch (err) {
        if (API_BASE_URL !== LOCAL_FALLBACK_URL) {
            console.warn(`[DLP Guard] Không gọi được ${API_BASE_URL}, tự chuyển sang ${LOCAL_FALLBACK_URL}...`);
            return await fetch(`${LOCAL_FALLBACK_URL}${path}`, {
                method: "POST",
                body: formData,
            });
        }
        throw err;
    }
}

let isBypassingDlp = false;

const SUPPORTED_EXTS = [".docx", ".pdf", ".xlsx", ".txt", ".csv", ".json", ".env", ".log", ".md", ".py", ".js"];

function escapeHtml(str) {
    return String(str ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function isSupportedFile(file) {
    if (!file) return false;
    const name = (file.name || "").toLowerCase();
    return file.type.startsWith("image/") || SUPPORTED_EXTS.some((ext) => name.endsWith(ext));
}

// Hiển thị thông báo trạng thái nhỏ góc trên bên phải
function showStatusToast(message) {
    let toast = document.getElementById("dlp-status-toast");
    if (!toast) {
        toast = document.createElement("div");
        toast.id = "dlp-status-toast";
        toast.style.cssText =
            "position:fixed;top:20px;right:20px;background:#1e293b;color:#fff;" +
            "padding:10px 14px;border-radius:8px;z-index:999999;font-family:Arial,sans-serif;" +
            "font-size:13px;box-shadow:0 4px 12px rgba(0,0,0,0.25);";
        document.body.appendChild(toast);
    }
    toast.textContent = message;
}

function hideStatusToast() {
    const toast = document.getElementById("dlp-status-toast");
    if (toast) toast.remove();
}

window.addEventListener("message", (event) => {
    if (event.source === window && event.data?.type === "DLP_INJECT_DONE") {
        setTimeout(() => {
            isBypassingDlp = false;
        }, 150);
    }
});

// Đưa file đã che vào lại ô chat hoặc ô <input type="file"> thông qua MAIN world (page_hook.js)
async function injectSafeImage(safeFile, targetEl, mode) {
    const prevMarked = document.querySelector('[data-dlp-target="1"]');
    if (prevMarked) prevMarked.removeAttribute("data-dlp-target");

    if (targetEl && targetEl.setAttribute) {
        if (!targetEl.isConnected && targetEl.type === "file" && document.body) {
            document.body.appendChild(targetEl);
        }
        targetEl.setAttribute("data-dlp-target", "1");
    }

    const buffer = await safeFile.arrayBuffer();
    const bytes = new Uint8Array(buffer);
    isBypassingDlp = true;
    console.log("[DLP Guard] Gửi file sang MAIN world:", {
        filename: safeFile.name,
        mimeType: safeFile.type,
        size: bytes.byteLength,
        mode,
    });

    window.postMessage(
        {
            type: "DLP_INJECT_FILE",
            bytes,
            filename: safeFile.name,
            mimeType: safeFile.type || "application/octet-stream",
            mode,
        },
        "*"
    );

    // Fallback mở khóa cờ nếu không nhận được phản hồi
    setTimeout(() => {
        isBypassingDlp = false;
    }, 1000);
}

// Gọi backend che file và trả về { blob, safeFile, filename }
async function fetchRedactedFile(originalFile, selectedFindings) {
    const origName = originalFile.name || "pasted.png";
    const extMatch = origName.toLowerCase().match(/\.[a-z0-9]+$/);
    let ext = extMatch ? extMatch[0] : ".png";

    const blockedTexts = selectedFindings.map((f) => f.text);
    const blockedSpans = selectedFindings
        .filter((f) => typeof f.start === "number" && typeof f.end === "number")
        .map((f) => ({ text: f.text, start: f.start, end: f.end }));

    const formData = new FormData();
    formData.append("file", originalFile, origName);
    formData.append("blocked_texts", JSON.stringify(blockedTexts));
    formData.append("blocked_spans", JSON.stringify(blockedSpans));

    const res = await fetchDlpApi("/redact-file", formData);

    if (!res.ok) {
        const errText = await res.text();
        throw new Error(`Server trả về lỗi ${res.status}: ${errText}`);
    }

    const blob = await res.blob();
    const rawType = res.headers.get("content-type") || originalFile.type || "application/octet-stream";
    const outType = rawType.split(";")[0].trim();

    // Backend luôn xuất ảnh dưới dạng PNG -> đảm bảo đuôi file khớp MIME image/png
    if (outType === "image/png") {
        ext = ".png";
    }
    const outName = `safe_redacted${ext}`;
    const safeFile = new File([blob], outName, { type: outType, lastModified: Date.now() });

    return { blob, safeFile, filename: outName };
}

// Gọi backend che mọi loại file rồi chèn lại vào trang web đúng định dạng
async function applyRedaction(originalFile, selectedFindings, targetEl, mode) {
    const result = await fetchRedactedFile(originalFile, selectedFindings);
    await injectSafeImage(result.safeFile, targetEl, mode);
    return result;
}

// Chỉ tích sẵn mục có độ tin cậy cao (Regex, CREDENTIAL, ID_PERSON, SERVER_INFO hoặc AI >= 88%)
function shouldAutoCheckFinding(f) {
    const src = (f.source || "").toLowerCase();
    const label = (f.label || "").toUpperCase();
    if (src === "regex") return true;
    if (label === "CREDENTIAL" || label === "ID_PERSON" || label === "SERVER_INFO") return true;
    return typeof f.score === "number" && f.score >= 0.88;
}

// Hiển thị hộp thoại cảnh báo có nút Che & Gửi (dùng DOM API thuần để tương thích Trusted Types trên Gemini)
function showWarningModal(findings, originalFile, targetEl, mode) {
    const old = document.getElementById("dlp-guard-modal");
    if (old) old.remove();

    const modal = document.createElement("div");
    modal.id = "dlp-guard-modal";
    modal.style.cssText =
        "position:fixed;top:20px;right:20px;width:410px;background:#fff;color:#111;" +
        "border:2px solid #dc2626;border-radius:10px;padding:16px;z-index:999999;" +
        "box-shadow:0 8px 24px rgba(0,0,0,0.25);font-family:Arial,sans-serif;font-size:14px;";

    const title = document.createElement("div");
    title.style.cssText = "font-weight:bold;color:#dc2626;margin-bottom:8px;";
    title.textContent = `⚠️ Detected ${findings.length} sensitive item(s) in file!`;
    modal.appendChild(title);

    const subtitle = document.createElement("div");
    subtitle.style.cssText = "font-size:12px;color:#555;margin-bottom:8px;";
    subtitle.textContent = "High-confidence items are pre-selected (check or uncheck items to redact):";
    modal.appendChild(subtitle);

    const listBox = document.createElement("div");
    listBox.style.cssText = "max-height:240px;overflow-y:auto;";

    findings.forEach((f, i) => {
        const autoChecked = shouldAutoCheckFinding(f);
        const label = document.createElement("label");
        label.style.cssText =
            "display:block;margin:6px 0;padding:6px;border-radius:6px;cursor:pointer;" +
            (autoChecked ? "background:#fef2f2;" : "background:#f8fafc;");

        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = autoChecked;
        cb.className = "dlp-item-cb";
        cb.dataset.index = String(i);
        cb.style.cssText =
            "appearance:auto !important;-webkit-appearance:checkbox !important;" +
            "width:16px;height:16px;margin-right:6px;vertical-align:middle;accent-color:#dc2626;";

        const srcTag = document.createElement("span");
        const isRegex = (f.source || "").toLowerCase() === "regex";
        const scorePct = typeof f.score === "number" ? ` ${Math.round(f.score * 100)}%` : "";
        srcTag.textContent = isRegex ? "Regex" : `AI${scorePct}`;
        srcTag.style.cssText =
            "display:inline-block;font-size:11px;padding:1px 5px;border-radius:4px;margin-right:6px;font-weight:bold;" +
            (isRegex ? "background:#dbeafe;color:#1d4ed8;" : "background:#f3e8ff;color:#7e22ce;");

        const badge = document.createElement("b");
        badge.textContent = `${f.label}: `;

        const code = document.createElement("code");
        code.textContent = String(f.text ?? "");

        label.appendChild(cb);
        label.appendChild(srcTag);
        label.appendChild(badge);
        label.appendChild(code);
        listBox.appendChild(label);
    });
    modal.appendChild(listBox);

    const btnRow = document.createElement("div");
    btnRow.style.cssText = "margin-top:12px;display:flex;gap:8px;justify-content:flex-end;";

    const closeBtn = document.createElement("button");
    closeBtn.id = "dlp-close-btn";
    closeBtn.style.cssText = "padding:6px 10px;cursor:pointer;";
    closeBtn.textContent = "Cancel";

    const downloadBtn = document.createElement("button");
    downloadBtn.id = "dlp-download-btn";
    downloadBtn.style.cssText = "padding:6px 10px;cursor:pointer;";
    downloadBtn.textContent = "Download Redacted";

    const applyBtn = document.createElement("button");
    applyBtn.id = "dlp-apply-btn";
    applyBtn.style.cssText =
        "padding:6px 12px;background:#dc2626;color:#fff;border:none;border-radius:6px;cursor:pointer;";
    applyBtn.textContent = "Redact & Send";

    btnRow.appendChild(closeBtn);
    btnRow.appendChild(downloadBtn);
    btnRow.appendChild(applyBtn);
    modal.appendChild(btnRow);

    document.body.appendChild(modal);

    const getSelectedFindings = () =>
        Array.from(modal.querySelectorAll(".dlp-item-cb:checked")).map(
            (cb) => findings[Number(cb.dataset.index)]
        );

    closeBtn.onclick = () => modal.remove();

    applyBtn.onclick = async () => {
        applyBtn.textContent = "Redacting...";
        applyBtn.disabled = true;
        try {
            await applyRedaction(originalFile, getSelectedFindings(), targetEl, mode);
            modal.remove();
        } catch (err) {
            console.error("Failed to redact and send file:", err);
            alert("Failed to redact file: " + err.message);
            applyBtn.textContent = "Redact & Send";
            applyBtn.disabled = false;
        }
    };

    downloadBtn.onclick = async () => {
        downloadBtn.textContent = "Exporting...";
        downloadBtn.disabled = true;
        try {
            const { blob, filename } = await fetchRedactedFile(originalFile, getSelectedFindings());
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = filename;
            a.click();
            URL.revokeObjectURL(url);
            modal.remove();
        } catch (err) {
            console.error("Failed to download redacted file:", err);
            alert("Failed to export redacted file: " + err.message);
            downloadBtn.textContent = "Download Redacted";
            downloadBtn.disabled = false;
        }
    };
}

async function scanImageFile(file, targetEl, mode) {
    const formData = new FormData();
    formData.append("file", file, file.name || "pasted.png");
    showStatusToast("🔍 Scanning for sensitive data...");

    try {
        const res = await fetchDlpApi("/scan-file", formData);
        if (!res.ok) {
            const errText = await res.text();
            throw new Error(`HTTP ${res.status}: ${errText}`);
        }
        const data = await res.json();
        hideStatusToast();
        if (data.findings && data.findings.length > 0) {
            showWarningModal(data.findings, file, targetEl, mode);
        } else {
            injectSafeImage(file, targetEl, mode);
        }
    } catch (err) {
        hideStatusToast();
        console.error("Failed to connect to DLP server:", err);
        alert(`Failed to connect to DLP server (${API_BASE_URL}): ` + err.message);
    }
}

// Hiển thị menu chọn nhanh trước khi quét: Gửi thẳng hoặc Quét bảo mật (dùng DOM API thuần cho Gemini)
function showActionMenu(file, targetEl, mode) {
    const oldMenu = document.getElementById("dlp-action-menu");
    if (oldMenu) oldMenu.remove();
    const oldModal = document.getElementById("dlp-guard-modal");
    if (oldModal) oldModal.remove();

    const menu = document.createElement("div");
    menu.id = "dlp-action-menu";
    menu.style.cssText =
        "position:fixed;top:20px;right:20px;width:360px;background:#18181b;color:#fafafa;" +
        "border:1px solid #3f3f46;border-radius:18px;padding:16px;z-index:999999;" +
        "box-shadow:0 14px 36px rgba(0,0,0,0.4);font-family:'Segoe UI',Arial,sans-serif;font-size:14px;";

    const header = document.createElement("div");
    header.style.cssText = "font-weight:700;font-size:15px;margin-bottom:6px;display:flex;align-items:center;gap:8px;";
    header.textContent = "🛡️ ABC DLP Guard";
    menu.appendChild(header);

    const fileInfo = document.createElement("div");
    fileInfo.style.cssText =
        "font-size:12px;color:#d4d4d8;background:#27272a;border:1px solid #3f3f46;" +
        "border-radius:10px;padding:7px 10px;margin-bottom:10px;word-break:break-all;";
    fileInfo.textContent = `File: ${file.name || "pasted_image.png"}`;
    menu.appendChild(fileInfo);

    const desc = document.createElement("div");
    desc.style.cssText = "font-size:12px;color:#a1a1aa;margin-bottom:14px;";
    desc.textContent = "Chọn quét dữ liệu nhạy cảm bằng AI hoặc gửi thẳng file gốc:";
    menu.appendChild(desc);

    const btnRow = document.createElement("div");
    btnRow.style.cssText = "display:flex;gap:8px;justify-content:flex-end;flex-wrap:wrap;";

    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.textContent = "Cancel";
    cancelBtn.style.cssText =
        "padding:7px 13px;border-radius:999px;border:1px solid #3f3f46;background:#27272a;" +
        "color:#d4d4d8;font-size:12px;font-weight:600;cursor:pointer;";

    const directBtn = document.createElement("button");
    directBtn.type = "button";
    directBtn.textContent = "Send Directly";
    directBtn.style.cssText =
        "padding:7px 14px;border-radius:999px;border:1px solid #52525b;background:#3f3f46;" +
        "color:#fafafa;font-size:12px;font-weight:600;cursor:pointer;";

    const scanBtn = document.createElement("button");
    scanBtn.type = "button";
    scanBtn.textContent = "Scan File";
    scanBtn.style.cssText =
        "padding:7px 15px;border-radius:999px;border:none;background:#ef4444;" +
        "color:#ffffff;font-size:12px;font-weight:600;cursor:pointer;";

    btnRow.appendChild(cancelBtn);
    btnRow.appendChild(directBtn);
    btnRow.appendChild(scanBtn);
    menu.appendChild(btnRow);

    document.body.appendChild(menu);

    cancelBtn.onclick = () => menu.remove();
    directBtn.onclick = async () => {
        menu.remove();
        await injectSafeImage(file, targetEl, mode);
    };
    scanBtn.onclick = () => {
        menu.remove();
        scanImageFile(file, targetEl, mode);
    };
}

// 1. Bắt sự kiện dán ảnh hoặc file Word (Ctrl + V)
document.addEventListener(
    "paste",
    (event) => {
        if (isBypassingDlp || isOwnDlpWebApp()) return;
        const files = Array.from(event.clipboardData?.files || []);
        const items = Array.from(event.clipboardData?.items || [])
            .map((item) => item.getAsFile())
            .filter(Boolean);
        const file = [...files, ...items].find(isSupportedFile);

        if (file) {
            event.preventDefault();
            event.stopPropagation();
            event.stopImmediatePropagation();
            showActionMenu(file, event.target, "paste");
        }
    },
    true
);

// 2. Bắt sự kiện kéo-thả ảnh hoặc file Word (.docx)
document.addEventListener(
    "drop",
    (event) => {
        if (isBypassingDlp || isOwnDlpWebApp()) return;
        const file = Array.from(event.dataTransfer?.files || []).find(isSupportedFile);
        if (file) {
            event.preventDefault();
            event.stopPropagation();
            event.stopImmediatePropagation();
            // Tắt lớp phủ "Thả các tệp tại đây" ngay khi chặn drop
            if (event.target) {
                event.target.dispatchEvent(new DragEvent("dragleave", { bubbles: true, composed: true }));
            }
            showActionMenu(file, event.target, "drop");
        }
    },
    true
);

// 3. Bắt sự kiện chọn file qua <input type="file"> (hỗ trợ cả Shadow DOM)
document.addEventListener(
    "change",
    (event) => {
        if (isBypassingDlp || isOwnDlpWebApp()) return;
        const path = typeof event.composedPath === "function" ? event.composedPath() : [];
        const target = path[0] || event.target;
        if (target && target.tagName === "INPUT" && target.type === "file" && target.files && target.files.length > 0) {
            const file = target.files[0];
            if (isSupportedFile(file)) {
                event.stopImmediatePropagation(); // Chặn web upload file gốc trước khi xác nhận
                target.value = "";
                showActionMenu(file, target, "upload");
            }
        }
    },
    true
);
