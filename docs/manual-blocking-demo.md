# Trình diễn chặn IP thủ công trên Docker lab (#112)

## Chuẩn bị

Tạo `.env` theo `.env.example`, đặt `NIDS_API_KEY` cho quản trị viên và dùng cấu hình lab trong `common/config/settings.yaml`. Để kiểm chứng riêng chức năng DROP, đặt `redirect.enabled: false`, `redirect.poll_interval: 1` (giây). Giữ `allowlist`, subnet và bộ lọc BPF tương ứng với Docker lab. Khởi động từ gốc repo:

```powershell
docker compose --profile lab up -d --build
docker compose ps
```

Redirector phải chạy dù chuyển hướng tự động đang tắt. Tạo một máy khách hợp lệ riêng để đối chứng với attacker (`172.28.0.100`):

```powershell
$net = docker inspect nids_attacker --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}'
$image = docker inspect nids_attacker --format '{{.Config.Image}}'
docker run -d --name nids_demo_client --network $net --ip 172.28.0.101 $image sleep infinity
```

Các phép thử sau dùng victim `172.28.0.50` và dashboard `http://localhost:8000`. Mỗi lần đo mở một kết nối TCP mới:

```powershell
function Test-Victim($client) {
    docker exec $client curl -sS --max-time 3 http://172.28.0.50/
    docker exec $client nc -w 3 172.28.0.50 22
    docker exec $client ping -c 1 -W 3 172.28.0.50
    docker exec $client curl -sS --max-time 3 http://172.28.0.50:8080/
}
Test-Victim nids_attacker
Test-Victim nids_demo_client
```

HTTP 80 trả trang nginx, SSH trả banner Debian, ICMP có echo reply, HTTP 8080 truy cập trực tiếp honeypot WordPress.

## Chặn, gỡ trước hạn và hết hạn tự động

1. Phát sinh cảnh báo SQL injection bằng `docker exec nids_attacker curl --max-time 3 'http://172.28.0.50/?q=UNION+SELECT'` (SID `1000001`). Chờ sensor ghi sự kiện và mở System Logs tại `/logs?src_ip=172.28.0.100&sid=1000001`.
2. Bấm dòng cảnh báo, chọn **Chặn IP**, xem IP nguồn và chọn 5 phút. Nhập lý do demo, xác nhận và cung cấp API key. Sau khi redirector xử lý, trạng thái đổi thành **Đang chặn**.
3. Chạy lại `Test-Victim` cho hai IP và xem rule/counter của firewall:

```powershell
docker compose exec nids_redirector iptables -w -t filter -S
docker compose exec nids_redirector iptables -w -t filter -L -n -v
docker compose exec nids_redirector iptables -w -t nat -S
Invoke-RestMethod http://localhost:8000/health
Invoke-RestMethod http://localhost:8000/api/alerts/stats
```

Attacker không nhận phản hồi TCP/ICMP, máy khách hợp lệ truy cập bình thường, API và CSDL vẫn hoạt động. Jump `INPUT` tới `NIDS_BLOCK` đứng trước các rule cho phép. Bộ đếm DROP tăng. Sensor vẫn có thể quan sát gói của attacker.

4. Mở `/blocks`, yêu cầu **Gỡ chặn** và xác nhận. Chờ lượt biến mất khỏi danh sách hiện tại, xem **Đã gỡ** ở Lịch sử, thử lại cả hai máy. Khi chuyển hướng tự động tắt, attacker truy cập nginx/SSH victim như ban đầu.
5. Tạo lượt khác thời hạn 5 phút từ cảnh báo cũ. Kiểm tra DROP và chờ hết đủ 5 phút. Danh sách Lịch sử tự cập nhật thành **Đã hết hạn**. Rule DROP của lượt chặn được gỡ và attacker truy cập lại được.

## Cùng lúc DROP, NAT và chế độ polling

Đặt `redirect.enabled: true`, `min_alerts: 1`, `window_seconds: 30`, `ttl_seconds: 600` trong `settings.yaml`. Khởi động lại redirector và phát lại request SQL injection.

```powershell
docker compose restart nids_redirector
docker exec nids_attacker curl --max-time 3 'http://172.28.0.50/?q=UNION+SELECT'
Invoke-RestMethod http://localhost:8000/api/redirects/
Test-Victim nids_attacker
```

HTTP 80/SSH 22 của attacker giờ được chuyển hướng lần lượt đến WordPress/SSH giả lập, ICMP vẫn phản hồi. Lưu thời điểm tạo và hết hạn lượt chuyển hướng để đối chiếu. Mở trang Dashboard `/`, kiểm tra trạng thái cập nhật tức thì, rồi chạy `docker compose stop redis`. Dashboard chuyển sang tự làm mới mỗi 2 giây, `/blocks` tiếp tục polling 5 giây.

Từ cảnh báo đã tạo, chặn IP trong khi NAT còn hạn. Kiểm tra cả hai bảng iptables bằng lệnh ở trên. Lưu lượng TCP 22/80/8080 và ICMP từ attacker phải bị DROP. Máy khách hợp lệ vẫn truy cập victim, API vẫn lấy được thống kê từ MySQL. Gỡ DROP từ dashboard trước khi hết TTL NAT, kiểm tra NAT còn nguyên lượt/thời hạn và thử lại attacker. Kết nối mới tới HTTP/SSH phải quay về honeypot, ICMP có echo reply.

## Kiểm tra khôi phục lượt chặn sau khi khởi động lại

Tắt chuyển hướng tự động và khởi động lại redirector. Tạo thêm lượt chặn còn hạn, đợi DROP được áp dụng. Dừng redirector bằng `docker compose stop nids_redirector`, quan sát lượt trở về **Đang chờ thực thi** và các kết nối được khôi phục sau khi dọn rule. Chạy `docker compose start nids_redirector`, đợi lượt trở lại **Đang chặn** và kiểm tra vẫn giữ thời hạn gốc, kết nối từ attacker lại bị DROP. Gỡ lượt chặn và kiểm tra lưu lượng khôi phục.

Sau demo, khởi động lại Redis `docker compose start redis` và dọn máy khách tạm `docker rm -f nids_demo_client`. Đưa cấu hình về giá trị dùng trước demo.

## Kết quả kiểm chứng thực tế

Ngày 19/12/2026, đã thực hiện trên Docker Desktop với một Compose project riêng, cùng kiến trúc mạng với lab, subnet `172.29.112.0/24`, victim `.50`, attacker `.100`, client `.101`, MySQL `.10`, API `.20`, Redis `.30`. Hai máy khách dùng Python/Scapy có sẵn trong image sensor thay cho Kali. API mở tại `127.0.0.1:18080`, thao tác xác nhận và gỡ từ Chrome bằng Playwright. AI worker tắt cho phép tập trung kiểm chứng cảnh báo rule engine, firewall và giao diện.

| Phép thử | Kết quả |
|---|---|
| Trước khi chặn, chuyển hướng tắt | Cả hai client nhận HTTP 200 nginx, SSH OpenSSH Debian, ICMP echo reply; HTTP 8080 nhận WordPress. |
| Cảnh báo thật | Request `/?q=UNION+SELECT` phát sinh SID 1000001, cảnh báo #6 từ `172.29.112.100`. |
| Xác nhận lượt #1 | UI tạo yêu cầu lúc 14:58:58 UTC, trạng thái `active` sau 1 giây, `NIDS_BLOCK` có DROP cho `/32` attacker. |
| DROP với redirect tắt | HTTP 80/8080 và SSH 22 timeout, ICMP không nhận echo reply; client hợp lệ vẫn truy cập bình thường. Counter DROP 10 gói/568 byte. `/health` hoạt động và `/api/alerts/stats` trả dữ liệu từ MySQL. |
| Gỡ lượt #1 trước hạn | UI yêu cầu lúc 14:59:41 UTC, gỡ thành công sau 1 giây, trước hạn 15:03:58 UTC. HTTP, SSH, ICMP của attacker khôi phục. |
| Lượt #2 tự hết hạn | Tạo lúc 14:59:48 UTC, DROP đã áp dụng lúc 14:59:49. Sau trọn 5 phút, hết hạn lúc 15:04:48 và gỡ lúc 15:04:49. UI chuyển sang lịch sử hết hạn, chain không còn DROP `/32`; attacker truy cập lại HTTP 80/8080, SSH và ICMP. |
| Bật lại NAT | Lượt chuyển hướng #1 tạo 15:04:59 UTC, hạn 15:14:59. Attacker nhận HTTP 200 waitress/WordPress và SSH OpenSSH Ubuntu; ICMP có echo reply. Client hợp lệ vẫn tới nginx/SSH Debian. |
| Tắt Redis | Dashboard chuyển từ cập nhật tức thì sang polling 2 giây. Trình duyệt ghi nhận 3 request REST `/api/alerts/stats` trong 6,2 giây. Trang Logs và quản lý chặn tiếp tục xử lý yêu cầu và hiển thị kết quả qua polling. |
| Cùng NAT và DROP | Lượt #3 được áp dụng lúc 15:05:10 UTC. Có đủ hai rule NAT cho TCP 22/80 và một DROP `/32` từ chain filter. Attacker timeout ở TCP 22/80/8080, ICMP không phản hồi; client hợp lệ vẫn kết nối được, API và MySQL vẫn hoạt động. |
| Gỡ DROP với NAT còn hạn | Lượt #3 gỡ lúc 15:05:29 UTC. HTTP/SSH mới của attacker tiếp tục tới honeypot, ICMP phản hồi. Lượt NAT #1 giữ nguyên ID, thời điểm tạo và hết hạn; Redis vẫn tắt. |
| Khởi động lại với bản tích hợp #111–#112 | Build lại API/redirector dùng CSDL của các phép thử trước, đọc được lịch sử và `updated_at`. Lượt #4 áp dụng 15:05:55, hạn 15:10:55. Dừng dịch vụ: `pending` lúc 15:06:13, lưu lượng khôi phục. Khởi động lại: `active` lúc 15:06:16, giữ nguyên hạn và thời điểm áp dụng gốc, attacker lại bị DROP, client hợp lệ bình thường. Gỡ từ UI lúc 15:06:31, truy cập phục hồi. |
| Lặp lại DROP và NAT với bản tích hợp #111–#112 | Redis vẫn tắt. NAT #2 tạo 15:07:09 UTC, hạn 15:17:09; DROP #5 áp dụng 15:07:12. Hai rule NAT và một DROP `/32` cùng tồn tại, attacker mất TCP/ICMP, client hợp lệ kết nối bình thường. Gỡ DROP lúc 15:07:32; HTTP/SSH trở lại honeypot, ICMP phản hồi, NAT #2 giữ nguyên thời hạn. |

Kiểm thử hồi quy bằng Python 3.12 từ gốc repo:

```powershell
python -m pytest services/dashboard/tests services/redirector/tests tests/lab -q
python -m pytest -q
```

Kết quả: 311 passed, 35 skipped ở ba bộ kiểm thử chỉ định; toàn kho 775 passed, 35 skipped. Lần chạy toàn kho đầu tiên gặp lỗi kết nối `WinError 10054` ở một kiểm thử Waitress có sẵn; chạy lại toàn kho đã thành công.
