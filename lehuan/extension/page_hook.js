// Chạy ở MAIN world:
// 1. Lưu tham chiếu chính xác tới <input type="file"> vừa được click (kể cả trong Shadow DOM hoặc tạo ngầm)
// 2. Nhận dữ liệu file đã che từ content.js và tạo đối tượng File/DataTransfer thuần trong MAIN world
(function () {
    let lastFileInput = null;

    const origClick = HTMLInputElement.prototype.click;
    HTMLInputElement.prototype.click = function () {
        if (this.type === "file") {
            lastFileInput = this;
            if (!this.isConnected && document.body) {
                this.style.display = "none";
                this.dataset.dlpAttached = "1";
                document.body.appendChild(this);
            }
        }
        return origClick.apply(this, arguments);
    };

    const nativeFilesSetter = Object.getOwnPropertyDescriptor(
        HTMLInputElement.prototype,
        "files"
    )?.set;

    window.addEventListener("message", (event) => {
        if (event.source !== window || !event.data || event.data.type !== "DLP_INJECT_FILE") {
            return;
        }

        const { bytes, filename, mimeType, mode } = event.data;
        const targetEl = document.querySelector('[data-dlp-target="1"]');
        if (targetEl) {
            targetEl.removeAttribute("data-dlp-target");
        }

        try {
            const safeFile = new File([bytes], filename, {
                type: mimeType || "application/octet-stream",
                lastModified: Date.now(),
            });
            const dt = new DataTransfer();
            dt.items.add(safeFile);

            console.log("[DLP Guard MAIN] Nhận file:", {
                name: safeFile.name,
                type: safeFile.type,
                size: safeFile.size,
                mode,
                hasTarget: Boolean(targetEl),
                hasLastInput: Boolean(lastFileInput),
            });

            if (mode === "upload") {
                let inputEl =
                    (targetEl && targetEl.type === "file" ? targetEl : null) ||
                    (lastFileInput && lastFileInput.type === "file" ? lastFileInput : null);

                if (!inputEl) {
                    inputEl = document.querySelector('input[type="file"]');
                } else if (!inputEl.isConnected && document.body) {
                    document.body.appendChild(inputEl);
                }

                if (inputEl) {
                    if (nativeFilesSetter) {
                        nativeFilesSetter.call(inputEl, dt.files);
                    } else {
                        inputEl.files = dt.files;
                    }
                    inputEl.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
                    console.log("[DLP Guard MAIN] Đã gắn file vào <input type=file> và bắn event change");
                } else {
                    console.warn("[DLP Guard MAIN] Không tìm thấy <input type=file> để gắn file!");
                }
            } else if (mode === "drop" || mode === "paste") {
                // Đóng lớp phủ "Thả các tệp tại đây" nếu trang vẫn đang giữ trạng thái kéo-thả
                if (mode === "drop") {
                    const leaveTarget = (targetEl && targetEl.isConnected ? targetEl : null) || document.body;
                    leaveTarget.dispatchEvent(new DragEvent("dragleave", { bubbles: true, composed: true }));
                    document.dispatchEvent(new DragEvent("dragleave", { bubbles: true, composed: true }));
                }

                const editor =
                    document.querySelector(
                        '.ql-editor[contenteditable="true"], #prompt-textarea, [contenteditable="true"], textarea'
                    ) ||
                    (targetEl && targetEl.isConnected ? targetEl : null) ||
                    document.activeElement ||
                    document.body;

                // Bắn ClipboardEvent("paste") thẳng vào ô soạn thảo (đã hoạt động trên Gemini & ChatGPT)
                if (typeof editor.focus === "function") {
                    editor.focus();
                }
                const pasteEvent = new ClipboardEvent("paste", {
                    clipboardData: dt,
                    bubbles: true,
                    cancelable: true,
                    composed: true,
                });
                editor.dispatchEvent(pasteEvent);
                console.log("[DLP Guard MAIN] Đã dán file vào ô chat:", editor.tagName, editor.className);
            }
        } catch (err) {
            console.error("[DLP Guard] Lỗi khi chèn file vào trang:", err);
        } finally {
            window.postMessage({ type: "DLP_INJECT_DONE" }, "*");
        }
    });
})();
