# Lecture 09 – Secure RPC & KDC Authentication Proxy Simulator

## Thông tin chung

| Mục | Thông tin |
| :--- | :--- |
| **Trường / Khoa** | Khoa Công nghệ Thông tin 2, Học viện Công nghệ Bưu chính Viễn thông – Phân viện Thành phố Hồ Chí Minh (PTITHCM) |
| **Môn học phần** | `INT1405` – Hệ thống Phân tán (Distributed Systems) |
| **Sinh viên thực hiện** | Võ Nguyễn Bảo Hưng |
| **Mã sinh viên (MSSV)** | `N23DCCN092` |
| **Email sinh viên** | `n23dccn092@student.ptithcm.edu.vn` |

---

## Mô tả bài tập

- **Chương / Bài giảng:** Chương 9 (Lecture 09 – Security Concepts and Design)
- **Nhóm bài tập:** Group 2 – Midterm Exam Labs
- **Tên bài tập:** Secure RPC & KDC Authentication Proxy Simulator
- **Ngôn ngữ / Stack:** Python 3 (TCP Sockets + `cryptography`: AES-256-CBC, HMAC-SHA256)
- **Yêu cầu kỹ thuật cốt lõi:** 3 socket processes (KDC Daemon, Client, Secure Server) using Needham-Schroeder tickets, AES-CBC, HMAC-SHA256, and Nonces.
- **Sản phẩm bàn giao (Deliverables):** 3-process simulator code, encrypted/authenticated RPC trace log, security report.
- **Tiêu chí đánh giá (Rubric – 10 điểm):**
  - **KDC Handshake & Ticket Generation (35%):** Implements Needham-Schroeder ticket granting sequence and session key `K_AB`.
  - **AES Encryption & HMAC Channel Security (30%):** Encrypts RPC payloads with AES-CBC and attaches HMAC-SHA256 integrity tags.
  - **Nonce Replay Mitigation (25%):** Enforces nonce verification to detect and reject replayed RPC packets.
  - **Documentation & Code Structure (10%):** Clean modular cryptographic code and security design report.

---

## Hướng dẫn cài đặt và thực thi

1. **Cài đặt thư viện:**
   ```bash
   pip install cryptography
   ```
2. **Khởi chạy 3 tiến trình độc lập trên 3 terminal riêng:**
   ```bash
   # Terminal 1: KDC Daemon
   python lect9/secure_rpc.py kdc

   # Terminal 2: Secure Resource Server
   python lect9/secure_rpc.py server

   # Terminal 3: Interactive Secure RPC Client
   python lect9/secure_rpc.py client
   ```
3. **Thao tác trong dấu nhắc `secure-rpc>`:**
   - `write <key> <value>` / `read <key>`: thực thi RPC mã hóa AES-256-CBC + HMAC-SHA256.
   - `tamper`: lật 1 bit bản mã của gói vừa gửi để kiểm chứng server từ chối `HMAC_INVALID`.
   - `replay`: phát lại nguyên gói vừa gửi để kiểm chứng server từ chối `REPLAY_DETECTED`.

---

## Ảnh chụp màn hình kết quả chạy chương trình

**KDC Daemon (`kdc`):**

![KDC Daemon Lecture 09](screenshots/kdc.png)

**Secure Resource Server (`server` – xác thực ticket, HMAC & chặn tamper/replay):**

![Secure Server Lecture 09](screenshots/server.png)

**Interactive Client (`client` – Needham-Schroeder, Write/Read, Tamper, Replay):**

![Interactive Client Lecture 09](screenshots/client.png)

---

## Báo cáo kỹ thuật & Kết quả thực nghiệm chi tiết

**Môn học:** INT1405 – Distributed Systems (Lecture 09: Security Concepts & Design)  
**Mã nguồn:** [secure_rpc.py](secure_rpc.py)  
**Môi trường:** Python 3, thư viện chuẩn (`socket`, `socketserver`, `threading`, `hmac`, `hashlib`, `secrets`) kết hợp `cryptography` (AES-256-CBC, PKCS7), giao tiếp TCP/JSON trên `127.0.0.1`.

---

## 1. Mục tiêu

Xây dựng hệ thống mô phỏng kênh giao tiếp **Secure RPC** gồm ba tiến trình socket độc lập (**KDC Daemon**, **Secure Resource Server**, **Client App**), kết hợp bốn cơ chế bảo mật cốt lõi:

- **KDC Authentication (Needham-Schroeder + Denning-Sacco):** KDC cấp khóa phiên đối xứng $K_{AB}$ và vé `Ticket_Bob` có dấu thời gian, kèm xác thực challenge-response $R_B / R_B - 1$.
- **Confidentiality (AES-256-CBC):** Mã hóa toàn bộ payload của ticket, challenge và RPC (`Write`/`Read`) với IV ngẫu nhiên 16 byte mỗi thông điệp và padding PKCS7.
- **Integrity & Authenticity (HMAC-SHA256):** Áp dụng mô hình **Encrypt-then-MAC** gắn kèm dữ liệu liên kết (`aad`) và kiểm tra MAC trước khi giải mã để chặn giả mạo bản mã.
- **Anti-Replay Protection:** Gắn `nonce` ngẫu nhiên cho từng gói RPC; server ghi nhận `seen_nonces` theo từng phiên và từ chối mọi gói bị phát lại.

Các tình huống thực nghiệm bao gồm chạy độc lập ba tiến trình để kiểm tra luồng bắt tay và RPC hợp lệ, cùng năm kịch bản kiểm thử tự động trong chế độ `demo` nhằm kiểm chứng khả năng chặn sửa đổi bản mã (tampering), phát lại gói tin (replay attack) và giả mạo phản hồi challenge.

---

## 2. Kiến trúc hệ thống

### 2.1. Tiến trình, cổng và luồng giao thức

```text
  Client_Alice                     KDC (:9001)                   Server_Bob (:9002)
       |                                |                                |
       |--- 1. KEY_REQ(Alice,Bob,R_A)-->|                                |
       |<-- 2. E_KA(R_A,Bob,K_AB,T_B) --|  (T_B = E_KB(K_AB,Alice,ts))   |
       |                                |                                |
       |--- 3. AUTH_INIT(T_B, E_KAB(R_A)) ------------------------------>|
       |<-- 4. session_id, E_KAB(R_B) -----------------------------------|
       |--- 5. AUTH_VERIFY(sid, E_KAB(R_B - 1)) ------------------------>|
       |<-- 6. ok: True (Secure Channel Established) --------------------|
       |                                                                 |
       |--- 7. RPC(sid, AES-CBC(op,key,val,nonce) + HMAC-SHA256) ------->|
       |<-- 8. AES-CBC(nonce, result) + HMAC-SHA256 ---------------------|
```

Ba vai trò được đóng gói trong cùng một tệp [secure_rpc.py](secure_rpc.py) và chạy thành ba tiến trình Python tách biệt thông qua các lệnh con `kdc`, `server`, `client` (hoặc `demo` tự khởi chạy `kdc` và `server` bằng `subprocess.Popen`).

- **KDC Daemon (`127.0.0.1:9001`):** Lưu giữ khóa chủ đối xứng chia sẻ trước với từng thực thể (`Client_Alice`, `Server_Bob`), chịu trách nhiệm sinh khóa phiên $K_{AB}$ và đóng gói `Ticket_Bob`.
- **Secure Resource Server (`127.0.0.1:9002`):** Quản lý kho key-value `store` trong RAM, danh sách phiên chờ xác thực `pending` và danh sách phiên hoạt động `sessions` (gồm khóa phiên và tập `seen_nonces`).
- **Client App:** Kết nối tới KDC để xin vé, hoàn tất bắt tay với `Server_Bob`, sau đó thực thi các lệnh RPC mã hóa.

Cả KDC và Server dùng `socketserver.ThreadingMixIn` + `socketserver.TCPServer` (`allow_reuse_address = True`, `daemon_threads = True`) với giới hạn đọc mỗi dòng `LIMIT = 1 MiB`. Trên server, `threading.Lock` bảo vệ truy cập đồng thời vào `store`, `pending` và `sessions`.

### 2.2. Các thành phần chính

| Thành phần | Chức năng |
| --- | --- |
| `derive_subkeys(master_key)` | Suy dẫn hai khóa con 256-bit độc lập `k_enc` và `k_mac` từ cùng một khóa gốc bằng SHA-256. |
| `seal(key, payload, aad)` | Tuần tự hóa JSON, đệm PKCS7, mã hóa AES-256-CBC với IV 16 byte ngẫu nhiên, sau đó tính HMAC-SHA256 trên `aad \|\| iv \|\| ct`. |
| `open_box(key, box, aad)` | Kiểm tra định dạng, đối chiếu HMAC theo thời gian hằng (`hmac.compare_digest`), sau đó mới giải mã AES-CBC và bỏ đệm PKCS7. |
| `send_json(port, msg)` | Mở kết nối TCP tới cổng chỉ định, gửi một dòng JSON kết thúc bằng `\n` và đọc một dòng phản hồi. |
| `make_handler(dispatch)` | Tạo TCP handler xử lý JSON request, gom lỗi phân quyền (`PermissionError`) và lỗi cú pháp thành `{"ok": False, "error": ...}`. |
| `run_kdc(port)` | Xử lý `KEY_REQ`: kiểm tra định danh, sinh $K_{AB}$ 32 byte, tạo `Ticket_Bob` và trả phong bì mã hóa bằng $K_A$. |
| `run_server(port)` | Xử lý `AUTH_INIT`, `AUTH_VERIFY` và `RPC` (`Write`/`Read`), kiểm tra TTL ticket, HMAC và chống replay bằng `seen_nonces`. |
| `establish_session(...)` | Thực thi đủ 5 bước bắt tay Needham-Schroeder phía client và trả về `(session_id, k_ab)`. |
| `send_rpc(...)` | Gắn nonce 64-bit, đóng gói RPC bằng `seal()`, gửi tới server và xác thực lại HMAC cũng như nonce trong phản hồi. |
| `run_demo(...)` | Khởi chạy KDC và Server ở hai tiến trình con riêng, chạy lần lượt 5 kịch bản kiểm chứng bằng `assert` rồi dọn dẹp tiến trình. |

---

## 3. Cấu trúc thông điệp và phong bì mật mã

### 3.1. Phong bì mã hóa (`box`)

Mọi dữ liệu nhạy cảm truyền qua mạng (ticket, phản hồi KDC, challenge, RPC request và RPC response) đều dùng chung một cấu trúc phong bì JSON:

```json
{
  "iv": "<base64 của 16 byte IV ngẫu nhiên>",
  "ct": "<base64 của ciphertext AES-256-CBC (PKCS7)>",
  "hmac": "<base64 của 32 byte HMAC-SHA256>"
}
```

Trước khi giải mã, `open_box()` kiểm tra đủ ba trường `iv`, `ct`, `hmac`, xác nhận base64 hợp lệ, `len(iv) == 16`, `ct` không rỗng và là bội số của 16 byte.

### 3.2. Các loại thông điệp giao thức

| Bước | Thông điệp | Nội dung bản rõ (trước khi `seal`) | Khóa & `aad` |
| --- | --- | --- | --- |
| 1 | `KEY_REQ` (Client → KDC) | `{"type": "KEY_REQ", "client": "Client_Alice", "server": "Server_Bob", "nonce": R_A}` | Truyền rõ (chưa có khóa phiên) |
| 2a | `Ticket_Bob` (nằm trong phản hồi KDC) | `{"k_ab": "<b64>", "client": "Client_Alice", "ts": 1798296000.12}` | $K_B$, `aad = b"Server_Bob"` |
| 2b | Phản hồi KDC (KDC → Client) | `{"nonce": R_A, "server": "Server_Bob", "k_ab": "<b64>", "ticket": <Ticket_Bob>}` | $K_A$, `aad = b"Client_Alice"` |
| 3 | `AUTH_INIT` (Client → Server) | `ticket` + `auth = seal(K_AB, {"r_a": R_A})` | $K_{AB}$, `aad = b"AUTH_INIT"` |
| 4 | Challenge (Server → Client) | `session_id` + `challenge = seal(K_AB, {"r_b": R_B})` | $K_{AB}$, `aad = sid` |
| 5 | `AUTH_VERIFY` (Client → Server) | `session_id` + `response = seal(K_AB, {"r_b_minus_1": R_B - 1})` | $K_{AB}$, `aad = sid` |
| 7 | `RPC` Request (Client → Server) | `{"op": "Write", "key": "Balance", "value": 500, "nonce": "<16 hex>"}` | $K_{AB}$, `aad = sid` |
| 8 | `RPC` Response (Server → Client) | `{"nonce": "<16 hex>", "result": {"status": "WRITTEN", "key": "Balance", "value": 500}}` | $K_{AB}$, `aad = sid` |

Việc đưa `aad` (như tên chủ thể hoặc `session_id`) vào đầu vào của HMAC gắn chặt bản mã với ngữ cảnh phiên sử dụng, ngăn kẻ tấn công cắt dán một `box` hợp lệ từ phiên này sang phiên khác.

---

## 4. Giao thức xác thực KDC (Needham-Schroeder + Denning-Sacco)

### 4.1. Chuỗi bắt tay 5 bước

1. **Xin khóa phiên (`KEY_REQ`):** Client chọn số ngẫu nhiên `R_A` trong `[10000, 99999]` và gửi `(Client_Alice, Server_Bob, R_A)` tới KDC.
2. **Cấp khóa và tạo vé:** KDC sinh khóa phiên ngẫu nhiên $K_{AB}$ (`secrets.token_bytes(32)`), đóng gói `Ticket_Bob` bằng khóa chủ $K_B$ kèm dấu thời gian `ts = time.time()`, rồi mã hóa toàn bộ `(R_A, Server_Bob, K_AB, Ticket_Bob)` bằng $K_A$ gửi lại cho Client.
3. **Chuyển tiếp vé (`AUTH_INIT`):** Client giải mã phản hồi bằng $K_A$, đối chiếu `nonce == R_A` và `server == "Server_Bob"` để bảo đảm phản hồi là tươi mới và đúng đích. Sau đó Client chuyển tiếp `Ticket_Bob` kèm `seal(K_AB, {"r_a": R_A})` tới `Server_Bob`.
4. **Thách thức từ Server:** Server giải mã `Ticket_Bob` bằng $K_B$, kiểm tra điều kiện tươi mới `abs(time.time() - ts) <= 300`, tách lấy $K_{AB}$ và giải mã `auth` để xác nhận phía gửi thực sự nắm $K_{AB}$. Server tạo `session_id` ngẫu nhiên và challenge `R_B`, lưu vào bảng `pending[sid]`, rồi gửi `seal(K_AB, {"r_b": R_B})` cho Client.
5. **Xác nhận thách thức (`AUTH_VERIFY`):** Client giải mã `R_B` và gửi lại `seal(K_AB, {"r_b_minus_1": R_B - 1})`. Server dùng `pending.pop(sid, None)` để lấy và xóa ngay bản ghi chờ xác thực, kiểm tra `r_b_minus_1 == R_B - 1`. Nếu khớp, phiên được chuyển sang `sessions[sid]` với tập `seen_nonces = set()`.

### 4.2. Cải tiến chống phát lại vé (Denning-Sacco) và dùng một lần

Trong giao thức Needham-Schroeder đối xứng nguyên bản, nếu một khóa phiên cũ $K_{AB}$ bị lộ, kẻ tấn công có thể phát lại `Ticket_Bob` cũ vô thời hạn để mạo danh `Client_Alice` trước `Server_Bob`. Chương trình bổ sung hai lớp bảo vệ:

- **Timestamp TTL (`TICKET_TTL = 300` giây):** Mỗi `Ticket_Bob` gắn dấu thời gian `ts` khi KDC phát hành; server từ chối vé hết hạn với lỗi `TICKET_EXPIRED`.
- **Challenge dùng một lần:** `pending.pop(sid, None)` xóa trạng thái chờ ngay khi nhận `AUTH_VERIFY` đầu tiên, ngăn việc thử sai nhiều lần hoặc phát lại gói `AUTH_VERIFY` (trả về `UNKNOWN_OR_USED_SESSION`).

---

## 5. Kênh RPC bảo mật và phòng chống tấn công

### 5.1. Phân tách khóa con (`derive_subkeys`)

Thay vì dùng trực tiếp cùng một khóa $K_{AB}$ cho cả mã hóa AES và tính HMAC (có thể gây rủi ro tương tác mật mã nếu hai cơ chế dùng chung khóa), `derive_subkeys()` suy dẫn hai khóa 256-bit riêng biệt:

```text
k_enc = SHA256(key || b":enc")
k_mac = SHA256(key || b":mac")
```

Cách tách khóa này áp dụng thống nhất cho cả khóa chủ ($K_A, K_B$) và khóa phiên ($K_{AB}$).

### 5.2. Mô hình Encrypt-then-MAC

Mỗi gói dữ liệu được đóng gói theo thứ tự:

1. Mã hóa bản rõ bằng **AES-256-CBC** với IV 16 byte sinh mới qua `secrets.token_bytes(16)` và padding **PKCS7 (128-bit block)**.
2. Tính `HMAC-SHA256(k_mac, aad || iv || ct)` trên toàn bộ `aad`, `iv` và bản mã `ct`.

Khi nhận gói, `open_box()` luôn tính lại HMAC và so sánh bằng `hmac.compare_digest()` **trước** khi giải mã AES và bỏ padding. Thứ tự này bảo đảm:

- Mọi thay đổi dù chỉ 1 bit ở `ct`, `iv`, `hmac` hoặc `session_id` đều bị chặn ngay bằng `HMAC_INVALID`.
- Không giải mã hoặc báo lỗi padding trên bản mã chưa được xác thực, tránh tấn công padding oracle đối với chế độ CBC.
- Sử dụng `compare_digest` tránh rò rỉ thông tin qua sai lệch thời gian so sánh (timing side-channel).

### 5.3. Chống phát lại hai chiều (Anti-Replay)

- **Chiều Client → Server:** Mỗi lệnh RPC mang `nonce = secrets.token_hex(8)` (64 bit ngẫu nhiên). Sau khi xác thực HMAC và giải mã, server kiểm tra `nonce in sess["seen_nonces"]` bên trong `lock`. Nếu đã tồn tại, server ghi cảnh báo bảo mật và từ chối với `REPLAY_DETECTED` mà không thực thi lại `Write`/`Read`.
- **Chiều Server → Client:** Server gắn lại đúng `nonce` của yêu cầu vào bản rõ phản hồi trước khi `seal()`. Client kiểm tra `plain.get("nonce") == nonce` để bảo đảm phản hồi khớp đúng lệnh vừa gửi, tránh bị phát lại kết quả của lệnh RPC cũ.

---

## 6. Quy trình kiểm thử

### 6.1. Kiểm thử thủ công trên 3 tiến trình độc lập

Mở ba terminal tại thư mục gốc repository và khởi chạy lần lượt:

**Terminal 1 – KDC Daemon:**
```powershell
python lect9/secure_rpc.py kdc
```

**Terminal 2 – Secure Resource Server:**
```powershell
python lect9/secure_rpc.py server
```

**Terminal 3 – Client App:**
```powershell
python lect9/secure_rpc.py client
```

Luồng này kiểm chứng ba tiến trình TCP giao tiếp độc lập qua cổng `9001` và `9002`, thực hiện bắt tay Needham-Schroeder, ghi `Write('Balance', 500)` và đọc lại `Read('Balance')`.

### 6.2. Kiểm thử tự động 5 kịch bản trong chế độ `demo`

Sau khi đóng các tiến trình cũ trên cổng `9001`/`9002`, chạy:

```powershell
python lect9/secure_rpc.py demo
```

Hàm `run_demo()` tự khởi chạy hai tiến trình con (`kdc`, `server`), đợi mở cổng bằng `wait_port()`, sau đó thực thi lần lượt 5 bài kiểm thử với `assert` và dừng sạch hai tiến trình con trong khối `finally`:

1. Bắt tay KDC + thực thi `Write('Balance', 500)` và `Read('Balance')` hợp lệ.
2. **Tampering test:** Sao chép gói RPC đã bắt được (`captured_packet`), đảo 1 bit đầu tiên của ciphertext (`ct_bytes[0] ^= 0x01`), gửi lại server → kỳ vọng `ok == False` và `error == "HMAC_INVALID"`.
3. **Replay test:** Gửi lại nguyên vẹn gói `captured_packet` (HMAC hoàn toàn hợp lệ nhưng trùng `nonce`) → kỳ vọng `ok == False` và `error == "REPLAY_DETECTED"`.
4. **Auth Challenge Failure test:** Xin vé mới hợp lệ từ KDC, hoàn tất `AUTH_INIT`, nhưng gửi `AUTH_VERIFY` với `r_b_minus_1 = -1` → kỳ vọng `ok == False` và `error == "CHALLENGE_FAILED"`.

---

## 7. Kết quả thực nghiệm và phân tích

### 7.1. Chạy 3 tiến trình độc lập (3 terminal)

**Output Terminal 1 (`kdc`):**
```text
$ python lect9/secure_rpc.py kdc
[KDC] Listening on 127.0.0.1:9001
[KDC] Ticket_Bob Generated | Session Key K_AB Created.
```

**Output Terminal 2 (`server`):**
```text
$ python lect9/secure_rpc.py server
[SERVER] Server_Bob listening on 127.0.0.1:9002
[SERVER] Ticket_Bob Decrypted | Nonce Challenge R_B = 48524 Verified.
[SERVER] HMAC Verified OK | Decrypted RPC Execution Successful.
[SERVER] HMAC Verified OK | Decrypted RPC Execution Successful.
```

**Output Terminal 3 (`client`):**
```text
$ python lect9/secure_rpc.py client
[CLIENT] Requesting Session Key for Server_Bob from KDC (Nonce R_A = 34773)...
[CLIENT] Decrypted Response | Ticket_Bob Forwarded to Server_Bob.
[CLIENT] Secure Channel Established with Server_Bob!
[CLIENT] Executing Secure RPC: Write('Balance', 500) | Encrypted Payload + HMAC Sent.
[CLIENT] Executing Secure RPC: Read('Balance') | Encrypted Payload + HMAC Sent.
[CLIENT] Read Result: {'status': 'OK', 'key': 'Balance', 'value': 500}
```

**Nhận xét:** Cả ba tiến trình phối hợp đúng thứ tự Needham-Schroeder: `R_A = 34773` được KDC xác nhận, `Ticket_Bob` được `Server_Bob` giải mã thành công, challenge `R_B = 48524` vượt qua bước xác thực, và hai lệnh RPC (`Write`, `Read`) đều được xác thực HMAC, giải mã và trả về đúng giá trị `Balance = 500`.

### 7.2. Toàn bộ log kiểm thử tự động (`demo`)

```text
[KDC] Listening on 127.0.0.1:9001
[SERVER] Server_Bob listening on 127.0.0.1:9002
[CLIENT] Requesting Session Key for Server_Bob from KDC (Nonce R_A = 60143)...
[KDC] Ticket_Bob Generated | Session Key K_AB Created.
[CLIENT] Decrypted Response | Ticket_Bob Forwarded to Server_Bob.
[SERVER] Ticket_Bob Decrypted | Nonce Challenge R_B = 16309 Verified.
[CLIENT] Secure Channel Established with Server_Bob!
[CLIENT] Executing Secure RPC: Write('Balance', 500) | Encrypted Payload + HMAC Sent.
[SERVER] HMAC Verified OK | Decrypted RPC Execution Successful.
[CLIENT] Executing Secure RPC: Read('Balance') | Encrypted Payload + HMAC Sent.
[SERVER] HMAC Verified OK | Decrypted RPC Execution Successful.
[SERVER] SECURITY ALERT | HMAC Verification Failed (Tampering Detected)!
[SERVER] SECURITY ALERT | Replay Detected for Nonce=ca4e72aa81c0745c! Rejected.
[KDC] Ticket_Bob Generated | Session Key K_AB Created.
[DEMO] ALL CHECKS PASSED: KDC Handshake, AES-CBC+HMAC, Tamper Reject, Replay Reject, Auth Reject.
```

### 7.3. Phân tích từng kịch bản tấn công từ log `demo`

1. **Kịch bản hợp lệ (Handshake + Write/Read):**
   - `R_A = 60143`, `R_B = 16309` hoàn tất thiết lập phiên.
   - `Write('Balance', 500)` trả về `{"status": "WRITTEN", "key": "Balance", "value": 500}` và `Read('Balance')` xác nhận dữ liệu được lưu đúng (`500`).
2. **Kịch bản giả mạo bản mã (Bit-flip Tampering):**
   - Sau khi lật 1 bit trong `ct` của gói `Write` đã bắt được, server lập tức ghi:
     `[SERVER] SECURITY ALERT | HMAC Verification Failed (Tampering Detected)!`
   - Phản hồi trả về `{"ok": False, "error": "HMAC_INVALID"}` trước khi chạm tới bước giải mã AES.
3. **Kịch bản phát lại gói tin (Replay Attack):**
   - Gửi lại nguyên gói `captured_packet` chưa bị sửa (nên vượt qua bước kiểm tra HMAC), nhưng `nonce = ca4e72aa81c0745c` đã nằm trong `seen_nonces` của phiên.
   - Server chặn ngay với log:
     `[SERVER] SECURITY ALERT | Replay Detected for Nonce=ca4e72aa81c0745c! Rejected.`
   - Phản hồi trả về `{"ok": False, "error": "REPLAY_DETECTED"}`, ngăn việc ghi trùng lặp giao dịch.
4. **Kịch bản sai Challenge-Response:**
   - KDC vẫn cấp vé mới hợp lệ (dòng `[KDC] Ticket_Bob Generated` thứ hai ở cuối log), nhưng khi client gửi `r_b_minus_1 = -1` trong `AUTH_VERIFY`, server từ chối với `CHALLENGE_FAILED` và xóa `bad_sid` khỏi `pending` (không in dòng `Verified`, không tạo phiên trong `sessions`).

### 7.4. Đối chiếu tiêu chí đánh giá (Grading Rubric – Slide 40)

| Tiêu chí | Trọng số | Kiểm chứng thực tế | Kết quả |
| --- | --- | --- | --- |
| KDC Handshake & Ticket Generation | 35% | Cấp $K_{AB}$ + `Ticket_Bob` (TTL 300s), xác thực $R_B / R_B - 1$, chặn sai challenge (`CHALLENGE_FAILED`) | Đạt |
| AES Encryption & HMAC Channel Security | 30% | Mã hóa AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC, tách subkey), chặn lật 1 bit ciphertext (`HMAC_INVALID`) | Đạt |
| Nonce Replay Mitigation | 25% | Gắn nonce 64-bit cho từng RPC, chặn phát lại nguyên gói (`REPLAY_DETECTED`) và kiểm tra nonce phản hồi | Đạt |
| Documentation & Code Structure | 10% | Kiến trúc 3 tiến trình tách bạch, kiểm tra đầu vào tại biên tin cậy, báo cáo và log đầy đủ | Đạt |

---

## 8. Phân tích giới hạn và phạm vi kiểm chứng

### 8.1. Giới hạn thiết kế trong phạm vi mô phỏng

- **Quản lý khóa chủ tĩnh:** `KEYS` (`Client_Alice`, `Server_Bob`) đang khai báo trực tiếp trong mã nguồn; môi trường triển khai thực tế cần nạp từ HSM/KMS hoặc kho khóa bảo mật riêng cho từng máy chủ.
- **Bộ nhớ chống replay chưa giới hạn:** `seen_nonces` lưu toàn bộ trong RAM theo từng `session_id` mà chưa có cơ chế dọn theo TTL hoặc cửa sổ trượt (sliding window); với phiên chạy dài có thể tăng tiêu thụ bộ nhớ.
- **Lưu trữ trạng thái trong RAM:** `store` và `sessions` nằm trong bộ nhớ tiến trình; khi khởi động lại `server`, dữ liệu và các phiên đang mở sẽ mất.
- **Chưa xoay khóa phiên (Rekeying) và chưa hết hạn phiên:** Sau khi xác thực thành công, phiên dùng một khóa $K_{AB}$ duy nhất cho đến khi server dừng, chưa có ngưỡng thời gian sống của phiên hoặc số gói tối đa trước khi bắt buộc bắt tay lại.
- **Kênh vận chuyển TCP thuần:** Các trường metadata ngoài `box` (như `type`, `session_id`, `client`, `server`) vẫn đi qua TCP ở dạng JSON rõ; thực tế có thể kết hợp thêm TLS ở tầng vận chuyển.

### 8.2. Phạm vi đã và chưa kiểm chứng

Phiên thực nghiệm đã xác nhận đầy đủ năm kịch bản: bắt tay KDC hợp lệ, `Write`/`Read` qua AES-256-CBC + HMAC-SHA256, chặn sửa đổi 1 bit bản mã, chặn phát lại gói RPC và chặn sai challenge `R_B - 1`.

Báo cáo **chưa** kiểm chứng thực tế các trường hợp sau:
- Hết hạn vé `TICKET_EXPIRED` sau mốc thời gian thực `TICKET_TTL = 300` giây (mới cài đặt điều kiện kiểm tra trong mã nguồn).
- Tải nhiều client kết nối đồng thời tới cùng `KDC` và `Server_Bob` để đo thông lượng hoặc kiểm tra tranh chấp khóa `Lock`.
- Kịch bản kẻ tấn công cắt dán `box` từ `session_id` này sang `session_id` khác (được bảo vệ bởi `aad = sid` trong thiết kế nhưng chưa tách thành test case riêng trong `demo`).

---

## 9. Kết luận

Hệ thống đã hoàn thành mô phỏng kênh **Secure RPC** qua ba tiến trình TCP độc lập (**KDC**, **Server_Bob**, **Client_Alice**), kết hợp giao thức phân phối khóa Needham-Schroeder (có kiểm tra độ tươi vé kiểu Denning-Sacco), mã hóa AES-256-CBC, xác thực toàn vẹn Encrypt-then-MAC bằng HMAC-SHA256 và phòng chống phát lại dựa trên nonce.

Các kết quả chạy thực nghiệm trên 3 terminal riêng và chuỗi 5 bài kiểm thử tự động (`demo`) đều đạt yêu cầu theo tiêu chí đánh giá của Lecture 09, chứng minh rõ cách các cơ chế mật mã và kiểm tra độ tươi phối hợp để bảo vệ tính bí mật, tính toàn vẹn và tính xác thực trên mạng không tin cậy.
