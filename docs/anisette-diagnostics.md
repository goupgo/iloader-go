# Chẩn đoán lỗi 401 khi cấp dữ liệu Anisette

Nhánh này dựa trên iLoader v2.4.3. Mã nguồn `isideload` 0.5.2 được đưa vào `vendor/isideload-0.5.2` từ bản lưu `326e56229d0727cb6e7b34c8cf03e37e2cd3e17d`. Cargo dùng bản cục bộ đó khi biên dịch.

Khi Apple trả HTTP 401 tại `finishMachineProvisioning`, iLoader đọc tối đa 16 KiB trong vòng 4 giây và ghi định dạng phản hồi cùng mã số lỗi nếu có. Nhật ký chẩn đoán giữ kích thước tin nhắn WebSocket. Các yêu cầu xác thực và lựa chọn máy chủ theo cấu hình iLoader v2.4.3.

## Biên dịch trên Windows

Cài Git, Bun, Rust và các phụ thuộc Windows theo [tài liệu Tauri](https://tauri.app/start/prerequisites/#windows). Sau đó chạy trong thư mục gốc của kho.

```powershell
& {
    bun install --frozen-lockfile
    if ($LASTEXITCODE -ne 0) { throw 'Bun install failed.' }
    bun run tauri build --no-bundle
    if ($LASTEXITCODE -ne 0) { throw 'iLoader build failed.' }
}
```

Mở `src-tauri\target\release\iloader.exe` sau khi thoát bản iLoader đang chạy. Chọn **Custom** và điền địa chỉ HTTP của máy chủ Anisette trên Motorola. Có thể dùng máy chủ hiện tại để lấy mã Apple trước khi dựng bản máy chủ chẩn đoán.

## Đọc kết quả

| Dòng chẩn đoán | Diễn giải |
|---|---|
| `body=plist` hoặc `body=json`, kèm `apple_code` | Apple trả lỗi có cấu trúc và iLoader đã lấy được mã số. |
| `body=html` hoặc `body=empty` | iLoader nhận phản hồi HTML hoặc thân phản hồi rỗng. |
| `stage=waiting_for_ptm_and_tk` trên Motorola | Máy chủ đã gửi CPIM và đang chờ dữ liệu cho giai đoạn tiếp theo. Đối chiếu với mã HTTP ghi trên Windows. |

Bản máy chủ ghi giai đoạn WebSocket nằm ở [nhánh anisette-401-diagnostics của Dadoum](https://github.com/goupgo/anisette-v3-server-go/tree/anisette-401-diagnostics). Làm theo mục biên dịch bằng DUB trong README của kho đó. Khi muốn chạy song song với bản đang dùng, khởi động bản thử với `./anisette-v3-server --port 6970` và đổi cổng trong iLoader.
