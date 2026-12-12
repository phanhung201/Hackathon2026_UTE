# Hackathon2026_UTE
- `lehuan/`: Tìm kiếm input và gán nhãn cho input
- `nguyenkhai/`: Train AI để nó có thể tự mình phân loại từng nhãn cho input 
- `phanhung/`: Regex, Cảnh báo & Mã hóa
- `thanhkhiet/`: BackEnd, Everything
- Bối cảnh:
Tôi là A, đang làm việc cho công ty ABC. TÔi có quá nhiều công việc cần phải làm và một số nội dung tôi không biết gì cả, tôi muốn gửi những thông tin, dữ liệu đó lên AI (chat gpt, nền tảng public) để tôi có thể cho nó giải thích và tìm hiểu giúp, nhưng tôi sợ rò rỉ những dữ liệu mật của công ty tôi, hoặc những dữ liệu cá nhân của khách hàng. 
Bây giờ ở góc nhìn công ty, ban IT sẽ build 1 chiếc app để nhận diện được những dữ liệu được gắn nhãn cho là thông tin cá nhân hoặc dữ liệu nội bộ dựa trên 6 nhãn chuẩn từ model AI:
+ PERSON
+ ADDRESS
+ ID_PERSON
+ FINANCIAL
+ SERVER_INFO
+ CREDENTIAL

Dựa trên những dữ liệu trên App sẽ phân loại và đưa ra những cảnh báo lưu ý, đề xuất thông tin mã hóa đến người dùng để lựa chọn trước khi dữ liệu được đẩy lên những nền tảng public.

- Hướng update:
 + File input loại nào thì file output sẽ là dạng đó, nếu gặp 1 nội dung nhạy cảm, thì sẽ mã hóa phần đấy ở ngay trong phần output
 + Cho người dùng chọn sẽ mã hóa nội dung nào trong số các nội dung được liệt kê (nhưng nội dung nhạy cảm được phát hiện) rồi thực hiện mã hóa

- Update khi có AI đã được train mới:
 + Code lại phần extension đã có từ trước, thêm phần hiển thị 2 file bao gồm những thứ mà con AI và Regex đã đọc được từ quá trình xử lý file input (chỉ để phục vụ quá trình code)