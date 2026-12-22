# Giám sát và ứng phó sự cố mạng trong lab SOAR

Bản tham chiếu để đọc mã và kiểm thử ngoại tuyến. Python dựa trên bản xuất ngày 13/12/2026. Workflow n8n và dashboard Grafana lấy từ bản xuất ngày 14/12/2026. Schema PostgreSQL được xuất ngày 22/12/2026. Các thành phần được lưu ở những thời điểm khác nhau.

## Bắt đầu từ một sự kiện

Khi switch gửi bản tin Port Security, `automation/syslog_live_forwarder.py` lọc bản tin và chuyển đến n8n. Trong `workflows/syslog.json`, theo dõi các node dưới đây.

| Node | Câu hỏi cần trả lời |
|---|---|
| Record event | Hệ thống đã lưu sự kiện nào? |
| PSEC - Find dry-run candidate | Địa chỉ và cổng có phù hợp với chính sách không? |
| PSEC - Request actuator dry-run | Chương trình có thể chuẩn bị lệnh không? |
| PSEC - Claim quarantine apply | Có bản ghi cấp quyền thực thi không? |
| PSEC - Dispatch quarantine apply | Yêu cầu nào được gửi tới bridge? |
| PSEC - Read apply result from DB | Kết quả đã được xác minh chưa? |

Đây là các điểm đọc chính trên nhánh đủ điều kiện. Lần theo connections trong JSON để xem các nhánh từ chối. Bridge kiểm tra lại yêu cầu, còn actuator kiểm tra cổng và đọc VLAN trên switch. Chuyển VLAN chỉ cô lập logic ở lớp 2.

## Các thành phần khác

- `workflows/syslog.json` còn xử lý lỗi VTY và cảnh báo khi cổng thay đổi trạng thái liên tục.
- `wazuh/` chứa decoder, rule, mã đọc cảnh báo, chuyển tiếp và kiểm tra phản hồi. `workflows/wazuh.json` xử lý kết nối và lỗi xác thực SSH.
- `automation/collector.py` thu thập SNMP. `grafana/overview.json` chứa dashboard tham chiếu.
- Hai file `system_health.py` được giữ riêng theo máy vì nội dung khác nhau.
- `database/schema_public.sql` là bản xuất nguyên gốc của schema public, gồm 7 bảng, 2 view và 1 hàm. Bảng events có đủ failures_60s, risk_score, risk_level và risk_version. File không kèm dữ liệu sự kiện hay ánh xạ thiết bị. Lệnh CREATE SCHEMA public có thể gặp lỗi nếu schema đã tồn tại. Chưa kiểm thử khôi phục. Không nạp vào hệ thống đang hoạt động.

## Kiểm thử ngoại tuyến

Từ thư mục chứa README, dùng Python 3 và chạy `python -BS -m unittest discover -s tests -v`. Các ca dùng dữ liệu giả lập, kiểm tra nhận diện cổng, VLAN và phản hồi của relay. Không cần SSH, n8n, PostgreSQL hay thiết bị mạng. Kết quả không đại diện cho một lượt kiểm thử tích hợp.

## Phạm vi sử dụng

Các workflow là mẫu đã tắt, bỏ liên kết credential, thông tin instance và webhook ID, thay chat ID bằng REPLACE_CHAT_ID. Tên node, kết nối và truy vấn được giữ nguyên. Ghi chú trên canvas được rút gọn bằng tiếng Anh. Hai bản mẫu vẫn chứa logic có thể thay đổi VLAN khi cấu hình và kích hoạt. Không nhập đè workflow đang dùng.

Cấu trúc thư mục phục vụ đọc mã. Các đường dẫn, địa chỉ mạng nội bộ, tên container, tên tài khoản dịch vụ và đường dẫn webhook của lab vẫn có trong mã. Cần rà lại trước khi công khai. Kho không kèm mật khẩu triển khai, bản sao VM, dữ liệu sự kiện hay cấu hình triển khai đầy đủ. Chỉ thử trong mạng lab riêng. Không chạy trực tiếp file chuyển tiếp Syslog để đọc thử vì file có mã thực thi ở cấp module.
