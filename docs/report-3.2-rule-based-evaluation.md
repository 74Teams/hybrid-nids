## 3.2. Đánh giá hiệu quả phát hiện dựa trên luật

### 3.2.1. Dữ liệu và phương pháp đánh giá

Để đánh giá khách quan khả năng phát hiện của bộ luật (Rule Engine) trên lưu lượng mạng sát thực tế, hệ thống được kiểm thử bằng công cụ đánh giá tự động (`common/tools/eval/`) trên bộ dữ liệu chuẩn **CIC-IDS2017** với cấu hình lượt đo mốc gốc (`baseline-5-ngay`):

- **Phạm vi dữ liệu**: Tập phát triển (`dev`) gồm **221 đoạn pcap** (mỗi đoạn 10 phút) trải dài cả 5 ngày từ Thứ Hai đến Thứ Sáu (`monday` – `friday`).
- **Quy mô gói tin**: Tổng số `50.152.105` gói tin trong các file pcap; sau khi loại bỏ `240.707` gói không phải IP, có **`49.911.398` gói tin** đi qua toàn bộ pipeline phân tích của engine với **0 lỗi so khớp**.
- **Tập luật kiểm thử**: **68 luật** tự xây dựng (áp dụng biến mạng `HOME_NET=192.168.10.0/24`).
- **Phương pháp gán nhãn và tính chỉ số**:
  - Mỗi flow được đối chiếu nhãn với file CSV `TrafficLabelling` theo địa chỉ IP, cổng, giao thức và dấu thời gian (dung sai $\pm 120$ giây). Các flow `UNLABELED` (`13.199` flow) và `EXCLUDED` (`48.489` flow phục vụ tách máy Bot cho tập thi) không tính vào số liệu đánh giá.
  - **Độ phủ (Recall)**: Tỉ lệ flow tấn công bị ít nhất một luật phát hiện.
  - **Tỉ lệ báo nhầm (FPR)**: Tỉ lệ flow bình thường (`BENIGN`) bị luật báo nhầm.
  - **Độ chính xác (Precision)**: Tỉ lệ cảnh báo đúng trên tổng số cảnh báo đã gán nhãn: $\text{Precision} = \frac{TP}{TP + FP}$.

---

### 3.2.2. Kết quả phát hiện theo từng lớp lưu lượng

Bảng dưới đây tổng hợp kết quả phát hiện ở mức **flow** trên toàn bộ 5 ngày đo:

| Lớp lưu lượng | Tổng số flow | Số flow bị rule báo | Tỉ lệ (Recall / FPR) |
| :--- | ---: | ---: | ---: |
| **BENIGN** *(Bình thường)* | 1.515.436 | 777.411 | **51,3%** *(FPR)* |
| **PortScan** | 139.058 | 138.688 | **99,7%** |
| **DDoS** | 62.420 | 61.655 | **98,8%** |
| **BruteForce** | 5.129 | 5.054 | **98,5%** |
| **DoS** | 100.898 | 95.252 | **94,4%** |
| **WebAttack** | 1.411 | 99 | **7,0%** |
| **Bot** | 2.547 | 41 | **1,6%** |
| **Infiltration** | 53 | 0 | **0,0%** |
| **Heartbleed** | 7 | 0 | **0,0%** |

**Nhận xét theo lớp:**
- **Độ phủ rất cao đối với các tấn công có cường độ lớn và đặc trưng rõ ràng**: `PortScan` (`99,7%`), `DDoS` (`98,8%`), `BruteForce` (`98,5%`) và `DoS` (`94,4%`).
- **Hạn chế ở các nhóm tấn công hành vi hoặc thiếu chữ ký đặc trưng**: `Bot` chỉ đạt `1,6%` do phần lớn kết nối tới máy chủ điều khiển (C2) chỉ gồm gói `SYN` rồi `RST`, không chứa payload để so khớp luật; `Heartbleed` (`0,0%`) và `Infiltration` (`0,0%`) có số lượng mẫu rất ít và không mang mẫu chuỗi tĩnh khớp với tập luật hiện tại. `WebAttack` đạt `7,0%` do một số biến thể payload hoặc ngữ cảnh HTTP chưa nằm trong phạm vi 68 luật cơ bản.

---

### 3.2.3. Hiệu quả ở tầng Rule Engine và phân tích chi tiết theo từng luật

Ở mức cảnh báo sau cơ chế gộp ngưỡng (`threshold` / `detection_filter`), tầng **RULE_ENGINE** ghi nhận:
- Tổng số lần luật khớp trước threshold: `2.568.477` lần.
- Tổng số cảnh báo xuất ra sau threshold: **`26.937` cảnh báo** (gồm `1.514` bắt đúng, `24.339` báo nhầm và `1.084` rơi vào nhóm không tính nhãn).
- Độ chính xác trung bình (Precision): **`5,9%`** (tính theo từng flow là **`4,8%`** với `1.105` flow đúng / `21.825` flow báo nhầm).

#### a) Nhóm luật đạt độ chính xác cao
Các luật dựa trên mẫu tấn công đặc thù hoặc hành vi lặp có ngữ cảnh hẹp cho độ chính xác từ `95%` đến `100%`:

| SID | Tên luật | Cảnh báo | Bắt đúng | Báo nhầm | Độ chính xác |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `1000307` | AUTH FTP brute force (repeated PASS) | 242 | 242 | 0 | **100,0%** |
| `1000306` | AUTH Web login brute force (repeated POST /login) | 161 | 161 | 0 | **100,0%** |
| `1000034` | WEB-ATTACK Cross-Site Scripting (`document.cookie` theft) | 75 | 75 | 0 | **100,0%** |
| `1000202` | DOS Slowloris HTTP header probe detected | 67 | 59 | 0 | **100,0%** |
| `1000001` | WEB-ATTACK SQL Injection (`UNION SELECT` detected) | 6 | 6 | 0 | **100,0%** |
| `1000032` | WEB-ATTACK SQL Injection (`information_schema` enumeration) | 3 | 3 | 0 | **100,0%** |
| `1000305` | AUTH SSH brute force (repeated connection attempts) | 265 | 252 | 13 | **95,1%** |

#### b) Nhóm luật gây báo nhầm lớn và nguyên nhân
Tỉ lệ báo nhầm cao (`51,3%` trên flow `BENIGN`) tập trung chủ yếu vào **5 luật** có điều kiện hoặc ngưỡng đếm quá rộng khi đưa từ môi trường lab Docker (vốn ít lưu lượng nền) ra mạng thực tế:

| SID | Tên luật | Báo nhầm (FP) | Nguyên nhân chính |
| :--- | :--- | ---: | :--- |
| `1000038` | WEB-ATTACK Remote File Inclusion | 8.879 | Chỉ kiểm tra chuỗi `=http` trong URL; các đường dẫn quảng cáo, chuyển hướng hoặc theo dõi hợp lệ thường xuyên chứa tham số `?url=http...`. |
| `1000205` | DOS UDP flood | 7.083 | Ngưỡng 50 gói/giây dễ bị vượt qua bởi lưu lượng DNS hợp lệ tới DNS server nội bộ (cổng `53`). |
| `1000107` | SCAN TCP SYN port scan | 3.580 | Đếm tổng số gói `SYN` từ một IP nguồn mà chưa phân biệt cổng đích; trình duyệt web mở nhiều kết nối HTTPS (`443`) song song khi tải trang sẽ kích hoạt luật. |
| `1000301` | AUTH SSH probe banner attempt | 2.268 | Bắt mọi kết nối SSH hợp lệ trong mạng nội bộ tới cổng `22`. |
| `1000209` | DOS HTTP GET flood | 671 | Một trang web hiện đại thường tải đồng thời hàng chục tài nguyên (ảnh, script, CSS), dễ vượt ngưỡng GET trong cửa sổ thời gian ngắn. |

---

### 3.2.4. Tổng kết đánh giá

1. **Ưu điểm của cơ chế phát hiện dựa trên luật**:
   - Đạt độ phủ rất cao (`94,4% – 99,7%`) đối với các dạng tấn công phổ biến có đặc trưng gói tin hoặc tần suất rõ ràng (`PortScan`, `DDoS`, `BruteForce`, `DoS`).
   - Các luật viết cho mẫu payload hoặc giao thức cụ thể (SQLi, XSS, Slowloris, FTP/Web/SSH brute force) đạt độ chính xác rất cao (`95,1% – 100%`), gần như không gây báo nhầm.
   - Chi phí tính toán không phải là nút thắt của hệ thống (bước so khớp luật và tái hợp TCP chỉ chiếm `19,5%` tổng thời gian xử lý trên 49,9 triệu gói tin).
2. **Hạn chế cần khắc phục**:
   - Luật tĩnh nhạy cảm với lưu lượng nền hợp lệ khi điều kiện so khớp quá rộng hoặc chưa phân biệt dịch vụ đích (gây FPR `51,3%` ở mốc gốc trước khi tinh chỉnh).
   - Không hiệu quả với các tấn công ẩn mình trong lưu lượng ngắn, mã hóa hoặc không mang chữ ký payload rõ ràng (điển hình là `Bot` chỉ đạt `1,6%`).
3. **Hướng giải quyết trong kiến trúc Hybrid NIDS**:
   - Tinh chỉnh điều kiện và ngưỡng của các luật gây nhiễu (loại trừ cổng DNS `53`, đếm theo cặp `(src_ip, dst_port)` thay vì đếm gộp mọi `SYN`, siết ngữ cảnh `=http`).
   - Kết hợp song song tầng phát hiện bất thường (**Anomaly**) và mô hình **Học máy (AI) theo flow** (với chỉ số đối chứng đạt FPR `0,13%` và Recall lớp `Bot` đạt `0,999`) để bù đắp hoàn toàn điểm mù của cơ chế dựa trên luật.
