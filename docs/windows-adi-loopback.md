# Thử Windows ADI trên cùng laptop

Nhánh này nhận mô tả trình khách từ dịch vụ AutoSign ở http://127.0.0.1:6971. iLoader chuyển mã định tuyến do Apple trả về cho dịch vụ cục bộ và lưu trạng thái Windows ADI với một khóa riêng.

Cài [Docker Desktop cho Windows x64](https://docs.docker.com/desktop/setup/install/windows-install/) và chọn WSL 2, với chế độ Linux containers. Mở PowerShell ở thư mục chứa tập lệnh.

~~~powershell
& .\Start-LocalWindowsAnisette.ps1
~~~

Tập lệnh tải mã AutoSign tại một commit cố định và tải thành phần iTunes từ Apple. Tập lệnh kiểm tra SHA-256 của bộ cài iTunes. Dịch vụ mở trên địa chỉ nội bộ của laptop, cổng 6971. Dòng kiểm tra thành công chỉ xác nhận dịch vụ sẵn sàng nhận yêu cầu.

Cài bản iLoader từ nhánh windows-adi-loopback, chọn **Custom** và nhập chính xác http://127.0.0.1:6971. Thử bằng tài khoản Apple bạn sở hữu. Dòng Provisioning successful chỉ xác nhận bước cấp dữ liệu thiết bị.

Dừng máy chủ khi dùng xong.

~~~powershell
docker stop iloader-windows-adi-6971
~~~

[AutoSign SelfHostedAnisette](https://github.com/tignioj/auto-sign/tree/6c3c7ba75152587c37c476ddd29386fcb2fb8138/SelfHostedAnisette)
