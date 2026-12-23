# Backend API – THPT Nguyễn Văn Linh

Backend Express + PostgreSQL dành riêng cho hai website trong hai ZIP người dùng gửi. Các API được đối chiếu với `script.js` và `admin.js` hiện tại.

## Tính năng
- Đăng ký/đăng nhập học sinh; mật khẩu băm bcrypt; khóa đăng nhập sai 5 lần trong 15 phút.
- Phiếu đăng ký lưu PostgreSQL, gắn với tài khoản học sinh.
- Đăng nhập quản trị; phân quyền API; quản lý tài khoản học sinh, khóa/mở khóa.
- Danh sách, sửa, xóa hồ sơ; thống kê; sức chứa lớp; phân lớp tự động; nhật ký bảo mật.
- Session cookie HttpOnly; CORS chỉ cho phép đúng hai domain được khai báo.

## 1. Tạo PostgreSQL
Tạo database PostgreSQL trên Neon hoặc Render. Sao chép connection string dạng `postgresql://...` và giữ bí mật.

## 2. Deploy API trên Render
1. Tạo GitHub repository riêng, tải toàn bộ thư mục này lên repository.
2. Render → New → Web Service → kết nối repository.
3. Build command: `npm install`; Start command: `npm start`; Health check path: `/health`.
4. Thêm Environment Variables:
   - `NODE_ENV` = `production`
   - `DATABASE_URL` = connection string PostgreSQL
   - `SESSION_SECRET` = chuỗi ngẫu nhiên dài tối thiểu 32 ký tự
   - `ALLOWED_ORIGINS` = hai URL Netlify chính xác, phân cách bằng dấu phẩy, không có dấu `/` cuối
   - `ADMIN_USERNAME` = tên đăng nhập quản trị do trường chọn
   - `ADMIN_PASSWORD` = mật khẩu quản trị mạnh, riêng biệt
5. Deploy. Khi trạng thái Live, mở `https://TEN-API.onrender.com/health`; phải thấy JSON `ok:true`.

Lần khởi động đầu tiên tự tạo bảng và tài khoản quản trị (nếu ADMIN_USERNAME/ADMIN_PASSWORD được khai báo). Sau khi xác nhận đăng nhập được, xóa biến `ADMIN_PASSWORD` khỏi Render và redeploy; không chia sẻ mật khẩu quản trị.

## 3. Cập nhật config.js ở hai website
Trong `website-hoc-sinh/config.js`:
```js
window.NVL_API_BASE = "https://TEN-API.onrender.com";
```
Trong `website-quan-tri/config.js`:
```js
window.NVL_API_BASE = "https://TEN-API.onrender.com";
window.NVL_STUDENT_SITE_URL = "https://TEN-WEBSITE-HOC-SINH.netlify.app";
```
Thay URL bằng URL thực tế. Đảm bảo `ALLOWED_ORIGINS` của API khớp chính xác hai domain Netlify.

## 4. Deploy hai website
Deploy nội dung ZIP học sinh và ZIP quản trị lên hai site Netlify riêng biệt. Sau khi cập nhật `config.js`, upload lại site. Xóa cache hoặc mở cửa sổ ẩn danh để kiểm tra.

## 5. Kiểm tra
- Học sinh: tạo tài khoản, đăng nhập, gửi phiếu.
- Quản trị: đăng nhập bằng tài khoản đã khai báo; xem tài khoản, hồ sơ, nhật ký; thử khóa/mở khóa.
- Kiểm tra API `/health` nếu không kết nối được.

## Lưu ý quan trọng
- Frontend hiện có quy tắc mật khẩu mạnh (ít nhất 8 ký tự, chữ hoa đầu, ít nhất 5 chữ, số và ký tự đặc biệt). Backend chấp nhận tối thiểu 8 ký tự và không thể thay thế kiểm tra giao diện; chỉ người dùng đi qua giao diện hiện tại mới áp dụng toàn bộ quy tắc đó. Có thể siết xác thực backend đồng bộ ở bước tiếp theo.
- Trình duyệt có thể chặn cookie bên thứ ba giữa hai domain Netlify và Render do chính sách quyền riêng tư. Nếu đăng nhập xong nhưng tải lại mất phiên, cần chuyển cơ chế xác thực sang token hoặc đưa API về cùng site/domain; không nên hạ bảo mật cookie.
- Thông báo đẩy Web Push chưa được cấu hình; các chức năng còn lại không phụ thuộc nó.
- Không lưu dữ liệu nhạy cảm không cần thiết. Tài khoản quản trị phải do nhà trường quản lý; sao lưu PostgreSQL định kỳ.
- Gói hosting miễn phí có thể ngủ khi không hoạt động và có giới hạn tài nguyên. Dữ liệu quan trọng của trường nên dùng dịch vụ database có backup và chính sách lưu trữ phù hợp.
