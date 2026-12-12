const PRIMARY_WEB_URL = "https://owns-thereby-dramatically-amongst.trycloudflare.com";
const LOCAL_WEB_URL = "http://localhost:8000";
const MENU_OPEN_WEB = "dlp-guard-open-web";
const MENU_SCAN_SELECTION = "dlp-guard-scan-selection";

function setupContextMenus() {
    chrome.contextMenus.removeAll(() => {
        chrome.contextMenus.create({
            id: MENU_OPEN_WEB,
            title: "ABC DLP Guard — Open Web Scanner",
            contexts: ["page", "frame", "image", "link", "editable"],
        });

        chrome.contextMenus.create({
            id: MENU_SCAN_SELECTION,
            title: "ABC DLP Guard — Scan Selected Text",
            contexts: ["selection"],
        });
    });
}

chrome.runtime.onInstalled.addListener(setupContextMenus);
chrome.runtime.onStartup.addListener(setupContextMenus);

async function resolveWebBaseUrl() {
    // Ưu tiên localhost nếu server đang chạy trên máy, không thì dùng Cloudflare URL
    try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 700);
        const res = await fetch(`${LOCAL_WEB_URL}/`, { method: "HEAD", signal: controller.signal });
        clearTimeout(timer);
        if (res.ok || res.status === 405) return LOCAL_WEB_URL;
    } catch (_err) {
        // Fallback sang public tunnel
    }
    return PRIMARY_WEB_URL;
}

async function openWebApp(selectedText = "") {
    const base = await resolveWebBaseUrl();
    const url = selectedText
        ? `${base}/?text=${encodeURIComponent(selectedText)}`
        : `${base}/`;
    chrome.tabs.create({ url });
}

chrome.contextMenus.onClicked.addListener((info) => {
    if (info.menuItemId === MENU_SCAN_SELECTION && info.selectionText) {
        openWebApp(info.selectionText);
    } else if (info.menuItemId === MENU_OPEN_WEB) {
        openWebApp();
    }
});

chrome.action.onClicked.addListener(() => {
    openWebApp();
});
