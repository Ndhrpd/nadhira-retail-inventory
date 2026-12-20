"""
====================================================================
FILE KONFIGURASI APLIKASI (MUDAH DIUBAH)
====================================================================
Silakan ubah nilai-nilai di bawah ini sesuai keinginan Anda,
seperti nama aplikasi, nama toko, daftar kategori barang, atau port.
Catatan Keamanan:
- Jangan menaruh password atau secret key di file ini!
- Simpan credential sensitif di file .env (environment variable).
====================================================================
"""

import os

# [MUDAH DIUBAH] Informasi tampilan aplikasi
APP_NAME = os.environ.get("APP_NAME", "Nadhira Retail Inventory")
STORE_NAME = os.environ.get("STORE_NAME", "Toko Retail")
APP_SUBTITLE = os.environ.get(
    "APP_SUBTITLE",
    "Sistem Manajemen Inventaris Barang (CRUD) & Keamanan Container"
)

# [MUDAH DIUBAH] Daftar kategori produk pada form tambah/edit barang
CATEGORIES = [
    "Kebutuhan Pokok",
    "Makanan",
    "Minuman",
    "Elektronik",
    "Fashion",
    "Lainnya",
]

# [MUDAH DIUBAH] Batas stok minimum untuk tanda peringatan "Stok Menipis"
LOW_STOCK_THRESHOLD = 15

# [MUDAH DIUBAH] Lokasi penyimpanan database SQLite dan port server
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", os.path.join(BASE_DIR, "data"))
DB_PATH = os.environ.get("DB_PATH", os.path.join(DATA_DIR, "inventory.db"))
PORT = int(os.environ.get("PORT", "5000"))
