let isBypassingDlp = false;

const SUPPORTED_EXTS = [".docx", ".pdf", ".xlsx", ".txt", ".csv", ".json", ".env", ".log", ".md"];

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

// Đưa file đã che vào lại ô chat hoặc ô <input type="file">
function injectSafeImage(safeFile, targetEl, mode) {
    const dt = new DataTransfer();
    dt.items.add(safeFile);

    isBypassingDlp = true;
    if (mode === "upload") {
        let inputEl = targetEl && targetEl.type === "file" ? targetEl : null;
        if (inputEl && !inputEl.isConnected) {
            const liveInput = document.querySelector('input[type="file"]');
            if (liveInput) {
                inputEl = liveInput;
            } else if (document.body) {
                document.body.appendChild(inputEl);
            }
        }
        if (inputEl) {
            inputEl.files = dt.files;
            inputEl.dispatchEvent(new Event("change", { bubbles: true }));
        }
    } else if (mode === "drop" && targetEl) {
        const dropEvent = new DragEvent("drop", {
            dataTransfer: dt,
            bubbles: true,
            cancelable: true,
        });
        targetEl.dispatchEvent(dropEvent);
    } else {
        const pasteTarget = targetEl || document.activeElement || document.body;
        const pasteEvent = new ClipboardEvent("paste", {
            clipboardData: dt,
            bubbles: true,
            cancelable: true,
        });
        pasteTarget.dispatchEvent(pasteEvent);
    }
    setTimeout(() => {
        isBypassingDlp = false;
    }, 300);
}

// Gọi backend che file và trả về { blob, safeFile, filename }
async function fetchRedactedFile(originalFile, blockedTexts) {
    const origName = originalFile.name || "pasted.png";
    const extMatch = origName.toLowerCase().match(/\.[a-z0-9]+$/);
    const ext = extMatch ? extMatch[0] : ".png";
    const outName = `safe_redacted${ext}`;

    const formData = new FormData();
    formData.append("file", originalFile, origName);
    formData.append("blocked_texts", JSON.stringify(blockedTexts));

    const res = await fetch("http://localhost:8000/redact-file", {
        method: "POST",
        body: formData,
    });

    if (!res.ok) {
        const errText = await res.text();
        throw new Error(`Server trả về lỗi ${res.status}: ${errText}`);
    }

    const blob = await res.blob();
    const rawType = res.headers.get("content-type") || originalFile.type || "application/octet-stream";
    const outType = rawType.split(";")[0].trim();
    const safeFile = new File([blob], outName, { type: outType });

    return { blob, safeFile, filename: outName };
}

// Gọi backend che mọi loại file rồi chèn lại vào trang web đúng định dạng
async function applyRedaction(originalFile, blockedTexts, targetEl, mode) {
    const result = await fetchRedactedFile(originalFile, blockedTexts);
    injectSafeImage(result.safeFile, targetEl, mode);
    return result;
}

// Hiển thị hộp thoại cảnh báo có nút Che & Dán
function showWarningModal(findings, originalFile, targetEl, mode) {
    const old = document.getElementById("dlp-guard-modal");
    if (old) old.remove();

    const modal = document.createElement("div");
    modal.id = "dlp-guard-modal";
    modal.style.cssText =
        "position:fixed;top:20px;right:20px;width:380px;background:#fff;color:#111;" +
        "border:2px solid #dc2626;border-radius:10px;padding:16px;z-index:999999;" +
        "box-shadow:0 8px 24px rgba(0,0,0,0.25);font-family:Arial,sans-serif;font-size:14px;";

    const itemsHtml = findings
        .map(
            (f, i) => `
      <label style="display:block;margin:6px 0;padding:6px;background:#fef2f2;border-radius:6px;cursor:pointer;">
       <input type="checkbox" checked class="dlp-item-cb" data-index="${i}" style="appearance:auto !important;-webkit-appearance:checkbox !important;width:16px;height:16px;margin-right:6px;vertical-align:middle;accent-color:#dc2626;">
        <b>[${f.risk}] ${f.label}:</b> <code>${f.text}</code>
      </label>`
        )
        .join("");

    modal.innerHTML = `
    <div style="font-weight:bold;color:#dc2626;margin-bottom:8px;">
      ⚠️ Phát hiện ${findings.length} thông tin nhạy cảm trong file!
    </div>
    <div style="font-size:12px;color:#555;margin-bottom:8px;">
      Mục được tích sẽ bị <b>bôi đen</b> trên ảnh (bỏ tích nếu cho phép lộ):
    </div>
    <div style="max-height:200px;overflow-y:auto;">${itemsHtml}</div>
    <div style="margin-top:12px;display:flex;gap:8px;justify-content:flex-end;">
      <button id="dlp-close-btn" style="padding:6px 10px;cursor:pointer;">Hủy</button>
      <button id="dlp-download-btn" style="padding:6px 10px;cursor:pointer;">Tải file đã che</button>
      <button id="dlp-apply-btn" style="padding:6px 12px;background:#dc2626;color:#fff;border:none;border-radius:6px;cursor:pointer;">
        Che & Gửi
      </button>
    </div>
  `;

    document.body.appendChild(modal);

    const getBlockedTexts = () =>
        Array.from(modal.querySelectorAll(".dlp-item-cb:checked")).map(
            (cb) => findings[Number(cb.dataset.index)].text
        );

    document.getElementById("dlp-close-btn").onclick = () => modal.remove();

    document.getElementById("dlp-apply-btn").onclick = async () => {
        const btn = document.getElementById("dlp-apply-btn");
        btn.textContent = "Đang che...";
        btn.disabled = true;
        try {
            await applyRedaction(originalFile, getBlockedTexts(), targetEl, mode);
            modal.remove();
        } catch (err) {
            console.error("Lỗi khi che và gửi file:", err);
            alert("Không thể che file: " + err.message);
            btn.textContent = "Che & Gửi";
            btn.disabled = false;
        }
    };

    document.getElementById("dlp-download-btn").onclick = async () => {
        const btn = document.getElementById("dlp-download-btn");
        btn.textContent = "Đang xuất...";
        btn.disabled = true;
        try {
            const { blob, filename } = await fetchRedactedFile(originalFile, getBlockedTexts());
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = filename;
            a.click();
            URL.revokeObjectURL(url);
            modal.remove();
        } catch (err) {
            console.error("Lỗi khi tải file đã che:", err);
            alert("Không thể xuất file đã che: " + err.message);
            btn.textContent = "Tải file đã che";
            btn.disabled = false;
        }
    };
}

async function scanImageFile(file, targetEl, mode) {
    const formData = new FormData();
    formData.append("file", file, file.name || "pasted.png");
    showStatusToast("🔍 Đang quét dữ liệu nhạy cảm bằng AI...");

    try {
        const res = await fetch("http://localhost:8000/scan-file", {
            method: "POST",
            body: formData,
        });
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
        console.error("Không kết nối được DLP server:", err);
        alert("Lỗi kết nối DLP server (http://localhost:8000): " + err.message);
    }
}

// 1. Bắt sự kiện dán ảnh hoặc file Word (Ctrl + V)
document.addEventListener(
    "paste",
    (event) => {
        if (isBypassingDlp) return;
        const files = Array.from(event.clipboardData?.files || []);
        const items = Array.from(event.clipboardData?.items || [])
            .map((item) => item.getAsFile())
            .filter(Boolean);
        const file = [...files, ...items].find(isSupportedFile);

        if (file) {
            event.preventDefault();
            event.stopPropagation();
            event.stopImmediatePropagation();
            scanImageFile(file, event.target, "paste");
        }
    },
    true
);

// 2. Bắt sự kiện kéo-thả ảnh hoặc file Word (.docx)
document.addEventListener(
    "drop",
    (event) => {
        if (isBypassingDlp) return;
        const file = Array.from(event.dataTransfer?.files || []).find(isSupportedFile);
        if (file) {
            event.preventDefault();
            event.stopPropagation();
            event.stopImmediatePropagation();
            scanImageFile(file, event.target, "drop");
        }
    },
    true
);

// 3. Bắt sự kiện chọn file ảnh hoặc Word (.docx) qua <input type="file">
document.addEventListener(
    "change",
    (event) => {
        if (isBypassingDlp) return;
        const target = event.target;
        if (target.tagName === "INPUT" && target.type === "file" && target.files.length > 0) {
            const file = target.files[0];
            if (isSupportedFile(file)) {
                event.stopImmediatePropagation(); // Chặn web upload file gốc trước khi xác nhận
                target.value = "";
                scanImageFile(file, target, "upload");
            }
        }
    },
    true
);
