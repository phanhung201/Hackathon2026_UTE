from PIL import Image, ImageDraw, ImageFont
from input_extractor import extract_text

# 1. Nội dung giả lập giống ảnh chụp màn hình công việc
lines = [
    "GHI CHÚ XỬ LÝ SỰ CỐ - CÔNG TY ABC",
    "Người phụ trách: Nguyễn Văn An",
    "Hệ thống: Dự án Phoenix",
    "Server DB: 10.20.31.7:5432",
    "API Key: sk-prod-8Hf3kLq92XzVb7Tn",
    "Khách hàng: Trần Thị Mai - CCCD: 079204001234",
    "Địa chỉ: 123 Lê Lợi, Quận 1, TP.HCM",
    "Giá trị hợp đồng: 2,5 tỷ đồng",
]

# 2. Vẽ thành file ảnh PNG (cỡ chữ lớn để OCR đọc chuẩn)
img = Image.new("RGB", (950, 420), color="white")
draw = ImageDraw.Draw(img)

try:
    # Font mặc định trên Windows hỗ trợ đầy đủ tiếng Việt có dấu
    font = ImageFont.truetype("arial.ttf", 24)
except OSError:
    font = ImageFont.load_default()

y = 30
for line in lines:
    draw.text((30, y), line, fill="black", font=font)
    y += 45

image_path = "case_anh_nhay_cam.png"
img.save(image_path)
print(f"Đã tạo ảnh test tại: {image_path}\n")

# 3. Chạy thử hàm extract_text để chuyển ảnh -> text
extracted = extract_text(image_path)
print("=== KẾT QUẢ OCR ĐỌC TỪ ẢNH ===")
print(extracted)