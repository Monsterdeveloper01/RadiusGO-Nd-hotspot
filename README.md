# RADIUS-GO (High Performance Core AAA Engine)

Sistem RADIUS mandiri berbasis **Golang** yang dirancang khusus untuk menangani ribuan sesi Hotspot & PPPoE MikroTik dengan kecepatan tinggi, concurrency native UDP, dan latensi mikrodetik.

---

## 🚀 Fitur Utama

- **Authentication (UDP 1812):** Validasi login cepat (PAP/CHAP) untuk Voucher & Pelanggan bulanan.
- **MikroTik VSA Support:** Otomatis menyuntikkan `Mikrotik-Rate-Limit` (misal: `5M/5M`, `20M/20M`) dan `Session-Timeout`.
- **Accounting (UDP 1813):** Mencatat sesi `Start`, `Interim-Update`, dan `Stop` untuk melacak kuota (bytes upload/download) dan durasi online.
- **Multi-NAS Router Whitelist & Per-Router Secret:** Membatasi request RADIUS hanya dari router MikroTik terdaftar; otomatis menolak/discard paket dari IP liar.
- **Real-Time Kick User (PoD / Disconnect-Request - UDP 3799 / RFC 3576):** Memutuskan koneksi voucher langsung di router MikroTik secara instan.
- **HTTP Management API (Port 8085 - Protected & Bound to Localhost):**
  - Diproteksi menggunakan **API Token** (`Authorization: Bearer <TOKEN>` atau `X-API-Key`).
  - Terikat aman ke `127.0.0.1:8085` secara default (hanya dapat diakses lokal atau via reverse proxy).
  - `GET /health`: Health check & uptime.
  - `GET /sessions`: Daftar sesi online real-time.
  - `POST /kick`: Trigger putus koneksi user ke router MikroTik.
  - `GET /nas` & `POST /nas`: Manajemen router NAS yang diizinkan (shared secret dimasking otomatis).
- **Hardening Keamanan Bawaan:**
  - **Anti Brute-Force Rate Limiter:** Memblokir otomatis percobaan tebak voucher massal jika gagal lebih dari 10 kali dalam 1 menit.
  - **RAM Housekeeping:** Worker background berkala membersihkan riwayat sesi lama (> 24 jam) agar memori RAM tidak bocor / membengkak.
- **Voucher Pattern Matching & Mode Username=Password (Berdampingan Bebas Konflik dengan RLRadius):**
  - Mendukung pola template dengan karakter acak `#` (misal `VOUCHER_PATTERN=n#d###`, otomatis mengenali voucher format `n1d842`, `nad992`, `n8dvip`).
  - Standar hotspot voucher: mendukung mode login `username = password` secara otomatis.
  - Request voucher non-pola (misal voucher numerik milik RLRadius `123456`) otomatis diabaikan sehingga kedua server RADIUS berjalan berdampingan secara mandiri tanpa bentrok.
- **Memory Store Terbuka:** Menggunakan arsitektur interface `Store` yang siap disambungkan ke **Redis** atau **MySQL/PostgreSQL**.

---

## 📂 Struktur Project

```
Radius_GO/
├── cmd/
│   └── server/
│       └── main.go          # Entrypoint aplikasi, HTTP endpoints (/health, /sessions, /kick, /nas)
├── internal/
│   ├── config/
│   │   └── config.go        # Manajemen env & konfigurasi port
│   ├── nas/
│   │   └── nas.go           # Multi-NAS whitelist & SecretSource provider
│   ├── radius/
│   │   ├── auth.go          # Handler Port 1812 (Access-Request -> Access-Accept/Reject)
│   │   ├── acct.go          # Handler Port 1813 (Accounting-Request -> Start/Interim/Stop)
│   │   ├── disconnect.go    # Client PoD / Disconnect-Request (RFC 3576 UDP 3799)
│   │   └── server.go        # Dual UDP server runner dengan graceful shutdown
│   └── storage/
│       ├── storage.go       # Interface Store AAA
│       └── memory.go        # In-memory thread-safe store + demo user
├── .env.example
├── .env
├── .gitignore
├── go.mod
└── README.md
```

---

## 🛠️ Cara Menjalankan

### 1. Jalankan di Mode Development:
```bash
cd Radius_GO
go run cmd/server/main.go
```

### 2. Build Single Binary (Production):
```bash
# Windows
go build -o radius-core.exe cmd/server/main.go

# Linux (Cross-compile untuk VPS / aaPanel)
GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o radius-core cmd/server/main.go
```

---

## 📡 Akun Demo Bawaan

Server sudah dilengkapi akun demo di memori (format `n#d###` dengan mode `username = password`):
- **Username:** `n1d842` | **Password:** `n1d842` | **Speed:** `5M/5M` | **Durasi:** 1 Jam
- **Username:** `nad992` | **Password:** `nad992` | **Speed:** `10M/10M` | **Durasi:** 2 Jam
- **Username:** `n8dvip` | **Password:** `n8dvip` | **Speed:** `20M/20M` | **Durasi:** 24 Jam
- **Username:** `go1234` | **Password:** `go1234` | **Speed:** `5M/5M` (Kompatibilitas)

---

## ⚙️ Cara Setting di Router MikroTik

1. Buka Winbox -> Masuk ke menu **RADIUS**:
   - Klik `+` (Add new)
   - Service: Centang **hotspot** dan/atau **ppp**
   - Address: `IP_SERVER_RADIUS` (misal IP laptop/VPS Anda)
   - Secret: `testing123` (sesuai `.env`)
   - Authentication Port: `1812`
   - Accounting Port: `1813`
   - Timeout: `3000` ms

2. Buka menu **IP -> Hotspot -> Server Profiles**:
   - Pilih Profile hotspot Anda -> Tab **RADIUS**
   - Centang **Use RADIUS**
   - Centang **Accounting**
   - Interim Update: `00:02:00` (update setiap 2 menit)

3. Aktifkan **RADIUS Incoming (CoA / Disconnect-Request)** di MikroTik:
   - Di Winbox -> Masuk menu **RADIUS** -> Klik tombol **Incoming**:
   - Centang **Accept**
   - Port: `3799`
   *(Pengaturan ini wajib aktif agar fitur Kick User / PoD dari Radius-Go dapat memutuskan koneksi voucher di MikroTik secara instan).*
