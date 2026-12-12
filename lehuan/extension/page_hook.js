// Chạy ở MAIN world để gắn các <input type="file"> tạo ngầm vào DOM trước khi mở hộp thoại chọn file
(function () {
    const origClick = HTMLInputElement.prototype.click;
    HTMLInputElement.prototype.click = function () {
        if (this.type === "file" && !this.isConnected && document.body) {
            this.style.display = "none";
            this.dataset.dlpAttached = "1";
            document.body.appendChild(this);
        }
        return origClick.apply(this, arguments);
    };
})();
