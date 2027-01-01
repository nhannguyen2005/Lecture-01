# INT1405 — Hệ thống Phân tán | Bài tập Chương 1 (Lecture 01)

---

## (A) Thông tin hành chính

- **Trường / Khoa**: Khoa Công nghệ Thông tin 2, Học viện Công nghệ Bưu chính Viễn thông - Phân viện Thành phố Hồ Chí Minh (PTITHCM)
- **Môn học phần**: `INT1405` — Hệ thống Phân tán
- **Thông tin sinh viên**:
  - **Mã sinh viên**: `N23DCCN178`
  - **Họ và tên**: Nguyễn Trọng Nhân
  - **Email do trường cung cấp**: `n23dccn178@student.ptithcm.edu.vn` *(cung cấp theo quy định vì tài khoản GitHub tạo repository sử dụng email cá nhân)*
- **Đường dẫn Git Repository**: `https://github.com/nhannguyen2005/Lecture-01`

---

## (B) Thông tin bài tập

### 1. Mô tả bài tập (Chương 1 — Lecture 01)

- **Chủ đề**: `Client-Server Form-Validation Split Layout`
- **Lĩnh vực / Công nghệ**: `Architecture / Web (JS + HTTP)`
- **Yêu cầu đề bài**:
  > Design a client-server split architecture offloading input validation to the client to hide WAN latency.
- **Sản phẩm yêu cầu**:
  > Architecture diagram, latency-hiding rationale, client/server interface split.
- **Tiêu chí đánh giá (Rubric)**:
  - **Architecture & Latency-Hiding Rationale (40%)**: Clear justification of client-side validation to minimize synchronous RTTs.
  - **Client-Server Split & Interface Design (35%)**: Well-defined boundary between client validation and server authoritative checks.
  - **Edge-Case & Security Considerations (25%)**: Addresses server-side re-validation to prevent client tampering.

---

### 2. Kiến trúc & Lập luận Che giấu Độ trễ WAN (Tóm tắt)

> Tài liệu phân tích đầy đủ (công thức độ trễ, hợp đồng HTTP/JSON, ma trận phân tách & bảo mật) được trình bày chi tiết tại **[ARCHITECTURE.md](ARCHITECTURE.md)**.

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

- **Latency-Hiding Rationale (40%)**:
  - Với mô hình **Server-Only (Thin Client)**, $k$ lần nhập sai gây ra $(k + 1)$ chuyến đi WAN đồng bộ: $T_{\text{server-only}} = (k + 1)\cdot(RTT_{\text{WAN}} + T_{\text{srv}})$.
  - Với mô hình **Client-Server Split**, server gửi xuống module kiểm tra dùng chung `/shared/rules.js` (được cache bằng `Cache-Control` + `ETag`/`304`). Toàn bộ $k$ lỗi cú pháp được chặn cục bộ với $T_{\text{local}} < 1\text{ ms}$ (`0 WAN RTT`), chỉ gửi đúng **1 request đồng bộ** khi biểu mẫu hợp lệ; kiểm tra trạng thái `username` chạy bất đồng bộ có debounce `350 ms` + `AbortController` gối đầu lên thời gian người dùng điền các ô tiếp theo.
- **Client-Server Split & Interface Design (35%)**:
  - Client đảm nhiệm UX tức thì (cú pháp, liên trường `confirmPassword`, async gợi ý `username`).
  - Server là nguồn chân lý duy nhất (authoritative): chạy lại 100% `shared/rules.js`, áp dụng strict allowlist (`ALLOWED_FIELDS`), kiểm tra trạng thái nguyên tử qua SQLite `UNIQUE`, và trả hợp đồng lỗi thống nhất `422 { error, schemaVersion, fields }` ánh xạ trực tiếp lên các ô input của form.
- **Edge-Case & Security (25%)**:
  - Chống giả mạo client (bypass JS / DevTools / `curl`) bằng re-validation toàn phần; chống Mass Assignment (`role: "admin"` → `400 UNKNOWN_FIELDS`); chống TOCTOU race condition bằng SQLite `UNIQUE(username_lower, email)` (`201 & 409`); chống double-submit qua WAN bằng `Idempotency-Key` lưu bền vững có TTL (`X-Idempotent-Replay: true`); chống account enumeration trên email (`409` thông báo chung); phát hiện Schema Drift (`X-Schema-Version` → `X-Schema-Version-Current`); bảo vệ CSRF + `Origin` (`403`), body cap `8 KB` (`413`), rate limit (`429`), ReDoS-safe regex, Unicode code-point length, và fallback khi trình duyệt tắt JavaScript (`application/x-www-form-urlencoded`).

---

### 3. Cấu trúc mã nguồn & Dữ liệu mẫu

| Đường dẫn | Vai trò |
|---|---|
| `shared/rules.js` | Nguồn luật validation duy nhất (ESM dùng chung cho cả Browser và Node.js server để chống schema drift). |
| `db.js` | Tầng lưu trữ SQLite (`node:sqlite` tích hợp sẵn trong Node.js) với `UNIQUE` index, `idempotency_keys` (TTL), `rate_limits`, mật khẩu hash `scryptSync`, và seed sẵn 2 tài khoản mẫu (`alice`, `admin`). |
| `server.js` | HTTP Server thuần Node.js (`node:http`) cài đặt đầy đủ trust boundary, ETag/304 caching, mô phỏng độ trễ WAN, JSON API và No-JS form fallback. |
| `public/index.html` | Giao diện Lab tương tác: công tắc **Split Mode vs Server-Only Mode**, thanh chọn WAN RTT (`0–600 ms`), các nút mô phỏng Tampering/TOCTOU/Schema Drift/Idempotency, bảng Telemetry, bảng SQLite Users và HTTP Wire Log. |
| `data/sample-seed.sql` | Mô tả cấu trúc bảng và dữ liệu mẫu (`alice`, `admin`) được nạp tự động khi khởi chạy. |
| `test.mjs` | Bộ kiểm thử tự động 14 test case bằng `node:test` kiểm chứng toàn bộ kiến trúc, persistence qua restart, race condition và bảo mật. |
| `ARCHITECTURE.md` | Báo cáo phân tích kiến trúc chi tiết kèm sơ đồ Mermaid và kịch bản thực hành. |
| `screenshots/` | Ảnh chụp màn hình minh chứng quá trình chạy chương trình thực tế. |

---

### 4. Hướng dẫn cài đặt và thực thi chương trình

#### Yêu cầu môi trường
- **Node.js `>= 22.5`** (khuyến nghị **Node.js `v24+`**, đã kiểm thử trên `Node.js v24.15.0`).
- **Không cần cài đặt thư viện ngoài** (`0` npm dependencies — dùng hoàn toàn thư viện chuẩn của Node.js gồm `node:http`, `node:sqlite`, `node:crypto`, `node:test`).

#### Các bước cài đặt và chạy
```bash
# 1. Clone repository
git clone https://github.com/nhannguyen2005/Lecture-01.git
cd Lecture-01

# 2. Chạy bộ kiểm thử tự động (14 test cases)
npm test

# 3. Khởi chạy server demo (mặc định mô phỏng WAN RTT = 250 ms, tự tạo SQLite tại data/app.db)
npm start
```

Mở trình duyệt tại địa chỉ: **`http://127.0.0.1:3000`**

> Có thể tùy chỉnh cổng hoặc độ trễ WAN mặc định qua biến môi trường, ví dụ:
> - PowerShell: `$env:PORT=3000; $env:WAN_DELAY_MS=300; npm start`
> - Bash/macOS/Linux: `PORT=3000 WAN_DELAY_MS=300 npm start`

#### Kịch bản thực hành nhanh trên giao diện Web
1. **So sánh độ trễ Split vs Server-Only**: Để `Split Mode`, bấm `Submit Form` khi form rỗng → bị chặn cục bộ `< 1 ms` (`0 WAN RTT`). Chuyển sang `Server-Only Mode` và bấm lại → phải chờ trọn `WAN RTT`.
2. **Async Advisory**: Nhập `alice` vào ô `Username` → sau `350 ms` hiện cảnh báo đã tồn tại mà không cần bấm Submit.
3. **Client Tampering**: Bấm `Tamper: Invalid Fields (422)` và `Tamper: Inject role:"admin" (400)` để xem server tái kiểm tra và chặn trường lạ ở trust boundary.
4. **TOCTOU Race Condition**: Bấm `TOCTOU Race: 2x Concurrent Submit` → 2 request đồng thời tranh cùng 1 username mới, SQLite `UNIQUE` đảm bảo đúng `201 & 409`.
5. **Schema Drift**: Bấm `Schema Drift: Stale Client v0.9` → server trả `422` kèm cờ `SCHEMA OUTDATED -> current v1.0`.
6. **Đăng ký & Idempotency Replay**: Điền thông tin hợp lệ → `Submit Form` (`201 Created`) → bấm `Replay Last Submit (Idempotency)` → trả lại đúng `id` cũ kèm `[IDEMPOTENT REPLAY]`, không tạo bản ghi trùng trong SQLite.

---

### 5. Ảnh chụp màn hình minh chứng chạy chương trình

#### 5.1. Split Mode chặn lỗi cục bộ (`1.30 ms`, `0 WAN RTT`) & Async Advisory (`alice`)
![Split Mode 0-RTT & Async Advisory](screenshots/01-split-local-0rtt-async.png)

#### 5.2. Kiểm thử bảo mật (Tamper 422 / 400, Schema Drift v0.9) & TOCTOU Race Condition (`201 & 409`)
![Security Tampering, Schema Drift & TOCTOU Race](screenshots/02-security-tampering-toctou-race.png)

#### 5.3. Đăng ký thành công (`n23dccn178`), Idempotency Replay (`[IDEMPOTENT REPLAY]`) & Lưu trữ SQLite
![Student Registration n23dccn178, Idempotency Replay & SQLite Persistence](screenshots/03-registration-idempotency-sqlite.png)

#### 5.4. Kết quả chạy bộ kiểm thử tự động (`npm test`)
```text
ℹ tests 14
ℹ suites 3
ℹ pass 14
ℹ fail 0
ℹ duration_ms 1666.3438
```
