# Client-Server Form-Validation Split Architecture (Web: JS + HTTP)

Tài liệu thiết kế kiến trúc & hướng dẫn thực hành môn **Hệ thống Phân tán** — chủ đề **Latency Hiding** bằng mô hình tách kiểm tra đầu vào Client–Server.

---

## 1. Architecture & Latency-Hiding Rationale (40%)

### 1.1. Sơ đồ kiến trúc tổng thể

```mermaid
flowchart LR
    subgraph Client["Client Tier (Untrusted Browser)"]
        Form["HTML5 Form + Native Constraints"]
        SharedClient["Shared Rules (/shared/rules.js)\nCached via Cache-Control + ETag"]
        AsyncCheck["Debounced Async Check\n(350ms + AbortController)"]
        Form -->|"Local Submit / Input (<1 ms, 0 RTT)"| SharedClient
        SharedClient -->|"Invalid -> Instant Inline Error"| Form
        Form -->|"Typing username"| AsyncCheck
    end

    subgraph Boundary["WAN (RTT 50-300ms) === TRUST BOUNDARY ==="]
        WAN["HTTP/JSON + CSRF + Idempotency-Key"]
    end

    subgraph Server["Server Tier (Trusted Node.js HTTP API)"]
        Guard["Edge Guard\nRate Limit + Body Cap (8KB)\nCSRF + Origin + Allowlist"]
        SharedServer["Authoritative Re-Validation\n(shared/rules.js)"]
        SQLite[("SQLite DB (data/app.db)\nUNIQUE(username_lower, email)\nidempotency_keys (TTL)\nrate_limits")]
        Guard --> SharedServer --> SQLite
    end

    SharedClient -->|"Valid -> 1x Authoritative POST"| WAN
    AsyncCheck -.->|"Non-blocking GET /availability"| WAN
    WAN --> Guard
```

### 1.2. Luồng tương tác & Che giấu độ trễ (Sequence Diagram)

```mermaid
sequenceDiagram
    actor U as User
    participant C as Browser (HTML5 + JS)
    participant S as HTTP Server (Trusted)
    participant DB as SQLite (UNIQUE + TTL)

    Note over C,S: 1. Code-on-Demand (Amortized / Cached via ETag 304)
    C->>S: GET / & GET /shared/rules.js
    S-->>C: HTML + CSRF Cookie + rules.js (Cache-Control + ETag)

    Note over U,C: 2. Local Validation Loop (k mistakes = 0 WAN RTT)
    U->>C: Nhập sai email / password / ngày sinh
    C->>C: validateRegistration() (< 1 ms)
    C-->>U: Báo lỗi tức thì (0 WAN RTT)

    Note over C,S: 3. Non-blocking Advisory Check (Overlaps User Think-Time)
    U->>C: Gõ username "alice"
    C->>S: GET /api/v1/usernames/availability?value=alice (debounced 350ms)
    S->>DB: SELECT 1 FROM users WHERE username_lower = ?
    S-->>C: 200 { available: false }

    Note over C,DB: 4. Single Authoritative Submit (1 WAN RTT)
    U->>C: Sửa hợp lệ & bấm Submit
    C->>S: POST /api/v1/registrations (X-CSRF-Token, Idempotency-Key)
    S->>S: Allowlist + Full Re-validation (shared/rules.js)
    S->>DB: Atomic INSERT (UNIQUE index) + Save Idempotency-Key
    DB-->>S: Committed
    S-->>C: 201 Created { id, username, status }
```

### 1.3. Phân tích định lượng độ trễ WAN

- **Mô hình Server-Only (Thin Client)**: Mỗi lần nhập sai ($k$ lần) phải gửi một request đồng bộ qua WAN:
  $$T_{\text{server-only}} = (k + 1) \cdot (RTT_{\text{WAN}} + T_{\text{srv}})$$
  Ví dụ $RTT_{\text{WAN}} = 250\text{ ms}$, $T_{\text{srv}} = 20\text{ ms}$, $k = 3$ lỗi → tốn $4 \times 270 = 1080\text{ ms}$ chờ mạng đồng bộ.

- **Mô hình Split (Code-on-Demand + Client Offloading)**: Đẩy `shared/rules.js` xuống client một lần (cache bằng `Cache-Control` + `ETag`/`304`), chặn toàn bộ lỗi cú pháp cục bộ trong $T_{\text{local}} < 1\text{ ms}$:
  $$T_{\text{split}} = T_{\text{load (cached)}} + k \cdot T_{\text{local}} + 1 \cdot (RTT_{\text{WAN}} + T_{\text{srv}})$$
  Với cùng $k = 3$ lỗi → chỉ tốn **1 lần WAN RTT duy nhất** ($270\text{ ms}$), tiết kiệm 75% thời gian chờ mạng và giảm tải CPU/băng thông cho server.

---

## 2. Client-Server Split & Interface Design (35%)

### 2.1. Phân ranh giới trách nhiệm

| Trách nhiệm | Client (`public/index.html` + `shared/rules.js`) | Server (`server.js` + `db.js`) |
|---|---|---|
| Kiểm tra cú pháp, kiểu, regex, liên trường (`confirmPassword`), ngày lịch | **Chạy tức thì (0 RTT)** để tối ưu UX | **Bắt buộc chạy lại 100%** (tuyệt đối không tin client) |
| Kiểm tra trùng `username` khi đang gõ | **Async Advisory** (debounce 350 ms + `AbortController`) | **Authoritative Check** bằng SQLite `UNIQUE(username_lower)` |
| Kiểm tra trùng `email` | **Không gọi async check** (chống account enumeration) | **SQLite `UNIQUE(email)`**, trả lỗi chung `409 REGISTRATION_CONFLICT` |
| Bảo mật biên (CSRF, Origin, Body cap 8 KB, Allowlist, Rate limit, Password hashing) | Không thể đảm bảo | **Cưỡng chế tuyệt đối tại Server** |
| Khôi phục khi tắt JavaScript | Thuộc tính HTML5 gốc + `<input name="_csrf">` | Hỗ trợ fallback `application/x-www-form-urlencoded` và render HTML lỗi/thành công |

### 2.2. Hợp đồng giao diện HTTP + JSON

1. `GET /` → Trả form HTML + cookie `csrf_token` (`SameSite=Lax`).
2. `GET /shared/rules.js` → Trả module ESM dùng chung kèm `Cache-Control: public, max-age=3600` & `ETag` (`304 Not Modified` khi khớp `If-None-Match`).
3. `GET /api/v1/usernames/availability?value=<name>` → `200 { "available": boolean }` hoặc `422`.
4. `POST /api/v1/registrations`:
   - Headers: `Content-Type: application/json`, `X-CSRF-Token`, `Idempotency-Key`, `X-Schema-Version`.
   - Responses chuẩn hóa:
     - `201 Created`: `{ "id", "username", "status": "created", "schemaVersion" }`
     - `422 Unprocessable Content`: `{ "error": "VALIDATION_FAILED", "schemaVersion", "fields": { "<field>": [{ "code", "message" }] } }` — client tái sử dụng nguyên bộ render lỗi cục bộ để tô đỏ từng ô.
     - `400 Bad Request`: JSON hỏng, sai `Content-Type`, hoặc `UNKNOWN_FIELDS` (Mass Assignment).
     - `403 Forbidden`: Thiếu/sai `X-CSRF-Token` hoặc sai `Origin`.
     - `409 Conflict`: Trùng `username` (`ALREADY_TAKEN`), trùng `email` (`REGISTRATION_CONFLICT`), hoặc tái sử dụng `Idempotency-Key` khác payload (`IDEMPOTENCY_MISMATCH`).
     - `413 Payload Too Large`: Body > 8 KB (chặn ngay khi đọc stream, trước khi `JSON.parse`).
     - `429 Too Many Requests`: Vượt rate limit (kèm `Retry-After`).

---

## 3. Edge-Case & Security Considerations (25%)

| Tình huống / Mối đe dọa | Cơ chế xử lý trong codebase | File minh chứng |
|---|---|---|
| **Client Tampering (bypass JS / DevTools / `curl`)** | Server chạy lại toàn bộ `validateRegistration()` | `server.js`, `shared/rules.js` |
| **Mass Assignment (`role: "admin"`)** | `findUnknownFields()` đối chiếu `ALLOWED_FIELDS` → `400 UNKNOWN_FIELDS` | `shared/rules.js`, `server.js` |
| **TOCTOU Race Condition** | `INSERT` nguyên tử dựa trên SQLite `UNIQUE(username_lower, email)` → đúng 1 request thắng (`201`), request còn lại nhận `409` | `db.js`, `server.js` |
| **WAN Timeout / Double Submit** | Khóa nút Submit khi đang gửi + bảng SQLite `idempotency_keys` (có TTL 24h) trả lại nguyên kết quả cũ (`X-Idempotent-Replay: true`) | `db.js`, `server.js`, `public/index.html` |
| **Account Enumeration** | Không có async endpoint cho email; trùng email khi đăng ký trả lỗi chung không gắn `fields.email` | `server.js` |
| **Schema Drift (Client giữ tab cũ)** | So sánh `X-Schema-Version` với `SCHEMA_VERSION`, trả `X-Schema-Version-Current` + `schemaOutdated: true` | `server.js`, `public/index.html` |
| **ReDoS & Unicode Length Mismatch** | Regex tuyến tính; chuẩn hóa `NFC` và đếm theo Unicode code point (`[...str].length`) | `shared/rules.js` |
| **Tắt JavaScript trên trình duyệt** | HTML5 native constraints + server nhận `application/x-www-form-urlencoded` kèm `_csrf` và HTML-escape khi phản hồi | `public/index.html`, `server.js` |
| **Lưu trữ mật khẩu & SQL Injection** | Hash bằng `crypto.scryptSync` + salt 16 byte; 100% câu lệnh SQL dùng parameterized `?` | `db.js` |

---

## 4. Hướng dẫn chạy & Thực hành bài Lab

```powershell
# 1. Chạy toàn bộ test tự động
npm test

# 2. Khởi chạy server (SQLite lưu bền vững tại data/app.db)
npm start
# Truy cập http://127.0.0.1:3000
```

### Kịch bản thử nghiệm trực tiếp trên trình duyệt
1. **So sánh Split vs Server-Only**: Chọn `Simulated WAN RTT = 600 ms`.
   - Ở `Split Mode`: bấm Submit khi form trống hoặc nhập sai email → bị chặn ngay `< 1 ms` (`Local Blocks` tăng, `WAN Requests` = 0).
   - Chuyển sang `Server-Only Mode`: bấm Submit sai 3 lần → mỗi lần phải đợi `600 ms` WAN RTT (`Cumulative WAN Wait` tăng ~1800 ms).
2. **Async Advisory**: Gõ `alice` vào ô Username → sau 350 ms hiện cảnh báo đã tồn tại mà không cần bấm Submit.
3. **Client Tampering**: Bấm **Tamper: Invalid Fields (422)** và **Tamper: Inject `role:"admin"` (400)** để xem server chặn dù JS client bị vượt qua.
4. **TOCTOU Race Condition**: Bấm **TOCTOU Race: 2x Concurrent Submit** → 2 request đồng thời tranh cùng 1 username mới, SQLite `UNIQUE` đảm bảo kết quả luôn là `201 & 409`.
5. **Idempotency**: Đăng ký thành công một tài khoản mới, sau đó bấm **Replay Last Submit (Idempotency)** → trả lại đúng `201 [IDEMPOTENT REPLAY]` với cùng `id`, không tạo bản ghi trùng trong bảng SQLite.
6. **Schema Drift**: Bấm **Schema Drift: Stale Client v0.9** → xem header `X-Schema-Version-Current: 1.0` và cờ `schemaOutdated: true`.
7. **Bền vững sau Restart**: Tắt server (`Ctrl+C`), chạy lại `npm start`, tải lại trang → tài khoản vừa tạo vẫn còn trong bảng SQLite!

