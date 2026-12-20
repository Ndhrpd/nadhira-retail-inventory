# Nadhira Retail Inventory — Secure Containerized Application

Aplikasi web manajemen inventaris retail (**CRUD**) berbasis **Python + Flask + SQLite** yang dikemas menggunakan **Docker Container** serta dilengkapi kontrol keamanan (*Authentication*, *RBAC*, *Least Privilege*, *Secret Management*, *CSRF Protection*, dan *Non-Root Container*).

**Nama:** Nadhira Putri Dwicahyani (`241351125`)  
**Program Studi:** Teknik Informatika — Sekolah Tinggi Teknologi Wastukancana  
**Mata Kuliah:** Cloud Computing  

---

## Fitur Utama

- **Autentikasi & Proteksi Sesi:** Halaman login (`/login`) dengan password ter-hash (`werkzeug.security`), session cookie `HttpOnly` & `SameSite=Lax`, proteksi token CSRF, dan HTTP security headers.
- **Role-Based Access Control (RBAC) & Least Privilege:**
  - `ADMIN`: Akses penuh (Create, Read, Update, Delete barang, Mutasi Stok `INBOUND`/`OUTBOUND`, ubah password akun, dan Panel Admin `/admin`).
  - `USER`: Akses terbatas (*Read-Only* melihat daftar barang; akses ke `/admin` dan endpoint CRUD diblokir dengan `403 ACCESS DENIED`).
- **Manajemen Inventaris (CRUD):** Pencarian produk, filter kategori, tambah barang, ubah detail barang, mutasi stok, dan hapus barang yang tersimpan di database SQLite.
- **Audit Log Keamanan:** Mencatat aktivitas login berhasil/gagal, percobaan akses yang ditolak (`DENIED`), perubahan password, dan operasi CRUD.
- **Secret Management:** Seluruh kredensial awal dan `FLASK_SECRET_KEY` disimpan melalui environment variable (`.env`), tidak ditulis secara *hard-code* di source code, dan diblokir dari GitHub (`.gitignore`) maupun Docker image (`.dockerignore`).

---

## Struktur Proyek

```text
PROJEK_NADHIRA/
├── app.py                  # Aplikasi utama Flask (route, auth, RBAC, CRUD)
├── config.py               # Konfigurasi nama toko, kategori, dan port
├── db.py                   # Inisialisasi skema SQLite & audit log
├── requirements.txt        # Dependensi Python (Flask, Werkzeug)
├── Dockerfile              # Konfigurasi image python:3.12-slim & user non-root (appuser)
├── .dockerignore           # Mengecualikan .env, database lokal, dan cache dari image
├── .env.example            # Contoh template environment variable
├── .gitignore              # Mengecualikan .env dan data lokal dari Git
├── docker-compose.yml      # Konfigurasi container dengan volume persisten
├── test_security.py        # Skrip pengujian otomatis keamanan & CRUD
├── templates/              # Template HTML (Jinja2)
├── static/                 # Stylesheet CSS
└── screenshots/            # Dokumentasi screenshot aplikasi, container, dan pengujian
```

---

## Cara Menjalankan Aplikasi

### 1. Siapkan File `.env`
Salin file contoh `.env.example` menjadi `.env`, lalu sesuaikan nilai secret key, username, dan password:

```powershell
copy .env.example .env
```

Isi yang perlu disesuaikan di `.env`:
- `FLASK_SECRET_KEY`
- `APP_ADMIN_USERNAME` dan `APP_ADMIN_PASSWORD`
- `APP_USER_USERNAME` dan `APP_USER_PASSWORD`

### 2. Menjalankan dengan Docker (Direkomendasikan)

1. **Build Docker Image:**
   ```powershell
   docker build -t nadhira-inventory .
   ```
2. **Cek Image:**
   ```powershell
   docker images nadhira-inventory
   ```
3. **Jalankan Container (non-root `appuser` + membaca `.env`):**
   ```powershell
   docker run -d -p 5000:5000 --env-file .env -v nadhira_data:/app/data --name nadhira-app nadhira-inventory
   ```
4. **Cek Status Container & Verifikasi User Non-Root:**
   ```powershell
   docker ps
   docker exec nadhira-app whoami
   ```
5. Buka browser ke **`http://127.0.0.1:5000`** (atau cek status di `http://127.0.0.1:5000/health`).

Atau jika menggunakan Docker Compose:
```powershell
docker compose up -d --build
```

### 3. Menjalankan Secara Lokal (Tanpa Docker)

```powershell
pip install -r requirements.txt
python app.py
```
Lalu buka **`http://127.0.0.1:5000`** di browser.

---

## Pengujian Keamanan & Fungsional

Jalankan skrip pengujian otomatis untuk memverifikasi login, penolakan password salah (`401`), pembatasan RBAC (`403 ACCESS DENIED`), audit hard-coded secret, konfigurasi non-root container, siklus CRUD, dan manajemen password:

```powershell
python test_security.py
```

---

## Screenshot Aplikasi & Container

### 1. Build & Menjalankan Container Docker
**Proses Build Image (`docker build`)**  
![Docker Build](screenshots/03-docker-build.png)

**Hasil `docker images` dan `docker ps`**  
![Docker Images](screenshots/04-docker-images.png)
![Docker PS](screenshots/05-docker-ps.png)

**Verifikasi Non-Root User (`appuser`) & Tanpa `.env` di Container**  
![Container Non-Root](screenshots/12-container-non-root.png)

**Aplikasi Berjalan di Browser (`/health`)**  
![Health Endpoint](screenshots/06-browser-health.png)

---

### 2. Autentikasi, RBAC, & Dashboard Aplikasi
**Halaman Login & Percobaan Login Gagal**  
![Halaman Login](screenshots/07-halaman-login.png)
![Login Gagal](screenshots/09-login-gagal.png)

**Dashboard Mode ADMIN (Akses Penuh CRUD)**  
![Dashboard Admin](screenshots/08-login-berhasil-admin.jpg)

**Dashboard Mode USER (Least Privilege / Read-Only)**  
![Dashboard User](screenshots/10-rbac-user-readonly.jpg)

**Akses Ditolak saat USER Membuka `/admin` (`403 ACCESS DENIED`)**  
![Akses Ditolak 403](screenshots/11-akses-ditolak-403.jpg)

---

### 3. Security Audit Matrix & Hasil Pengujian
![Security Audit Matrix](screenshots/13-security-audit-matrix.png)
![Hasil Security Test](screenshots/14-hasil-security-test.png)
