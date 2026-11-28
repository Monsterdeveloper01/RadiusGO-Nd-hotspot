# RADIUS-GO (High Performance Core AAA Engine)

Sistem RADIUS mandiri berbasis **Golang** yang dirancang khusus untuk menangani ribuan sesi Hotspot & PPPoE MikroTik dengan kecepatan tinggi, concurrency native UDP, dan latensi mikrodetik.

---

## 🚀 Fitur Utama

- **Authentication (UDP 1812):** Validasi login cepat (PAP/CHAP) untuk Voucher & Pelanggan bulanan.
- **MikroTik VSA Support:** Otomatis menyuntikkan `Mikrotik-Rate-Limit` (misal: `5M/5M`, `20M/20M`) dan `Session-Timeout`.
- **Accounting (UDP 1813):** Mencatat sesi `Start`, `Interim-Update`, dan `Stop` untuk melacak kuota (bytes upload/download) dan durasi online.
- **HTTP Management API (Port 8085):** Endpoint JSON bawaan untuk memantau status server dan daftar user yang sedang online (`/health` & `/sessions`).
- **Memory Store Terbuka:** Menggunakan arsitektur interface `Store` yang siap disambungkan ke **Redis** atau **MySQL/PostgreSQL**.

---

## 📂 Struktur Project

```
Radius_GO/
├── cmd/
│   └── server/
│       └── main.go          # Entrypoint aplikasi & HTTP stats
├── internal/
│   ├── config/
│   │   └── config.go        # Manajemen env & konfigurasi port
│   ├── radius/
│   │   ├── auth.go          # Handler Port 1812 (Access-Request -> Access-Accept/Reject)
│   │   ├── acct.go          # Handler Port 1813 (Accounting-Request -> Start/Interim/Stop)
│   │   └── server.go        # Dual UDP server runner dengan graceful shutdown
│   └── storage/
│       ├── storage.go       # Interface Store AAA
│       └── memory.go        # In-memory thread-safe store + demo user
├── .env.example
├── .env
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

Server sudah dilengkapi akun demo di memori untuk pengujian langsung:
- **Username:** `demo1` | **Password:** `demo1` | **Speed:** `5M/5M` | **Durasi:** 1 Jam
- **Username:** `vip123` | **Password:** `vip123` | **Speed:** `20M/20M` | **Durasi:** 24 Jam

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
