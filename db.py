"""
====================================================================
MODUL DATABASE SQLITE
====================================================================
Mengelola 4 tabel sederhana:
1. users           -> akun pengguna (username, password_hash, role)
2. items           -> daftar barang inventaris retail (CRUD)
3. stock_mutations -> riwayat barang masuk (INBOUND) / keluar (OUTBOUND)
4. audit_logs      -> catatan keamanan (login, akses ditolak, CRUD)
====================================================================
"""

import hashlib
import os
import sqlite3
from datetime import datetime
from werkzeug.security import generate_password_hash
import config


# [MUDAH DIUBAH] Data barang awal (seed) saat database pertama kali dibuat
DEFAULT_ITEMS = [
    (
        "ITM-001",
        "Beras Premium Ramos 5kg",
        "Kebutuhan Pokok",
        72500,
        35,
        "RAK-A01",
        "8991001001011",
    ),
    (
        "ITM-002",
        "Minyak Goreng Sawit 2L",
        "Kebutuhan Pokok",
        34000,
        50,
        "RAK-A02",
        "8991001001028",
    ),
    (
        "ITM-003",
        "Kopi Arabika Gayo 250g",
        "Minuman",
        45000,
        20,
        "RAK-B01",
        "8991001001035",
    ),
    (
        "ITM-004",
        "Susu UHT Full Cream 1L",
        "Minuman",
        19500,
        40,
        "RAK-B02",
        "8991001001042",
    ),
    (
        "ITM-005",
        "Biskuit Gandum Cokelat 150g",
        "Makanan",
        12500,
        10,
        "RAK-C01",
        "8991001001059",
    ),
]


def get_connection():
    """Membuka koneksi ke database SQLite dengan hasil berbentuk dictionary (Row)."""
    os.makedirs(os.path.dirname(config.DB_PATH), exist_ok=True)
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Membuat tabel jika belum ada, mengisi data awal barang, dan mendaftarkan user dari env."""
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('ADMIN', 'USER')),
            full_name TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sku TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            price REAL NOT NULL DEFAULT 0,
            stock INTEGER NOT NULL DEFAULT 0,
            shelf_location TEXT NOT NULL,
            barcode TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS stock_mutations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            item_id INTEGER NOT NULL,
            mutation_type TEXT NOT NULL CHECK(mutation_type IN ('INBOUND', 'OUTBOUND')),
            quantity INTEGER NOT NULL,
            notes TEXT,
            performed_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (item_id) REFERENCES items(id) ON DELETE CASCADE
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            role TEXT NOT NULL,
            action TEXT NOT NULL,
            status TEXT NOT NULL,
            detail TEXT,
            created_at TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS app_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Seed data barang awal hanya jika tabel items masih kosong
    item_count = cur.execute("SELECT COUNT(*) FROM items").fetchone()[0]
    if item_count == 0:
        for sku, name, category, price, stock, shelf, barcode in DEFAULT_ITEMS:
            cur.execute(
                """
                INSERT INTO items (sku, name, category, price, stock, shelf_location, barcode, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (sku, name, category, price, stock, shelf, barcode, now, now),
            )

    # Seed user awal dari Environment Variable (TANPA hard-code password di source code)
    seed_accounts = [
        (
            os.environ.get("APP_ADMIN_USERNAME"),
            os.environ.get("APP_ADMIN_PASSWORD"),
            "ADMIN",
            "Administrator Gudang",
        ),
        (
            os.environ.get("APP_USER_USERNAME"),
            os.environ.get("APP_USER_PASSWORD"),
            "USER",
            "Staf Kasir / Viewer",
        ),
    ]

    for username, raw_password, role, full_name in seed_accounts:
        if not username or not raw_password:
            continue
        meta_key = f"env_seed_{role}"
        env_fingerprint = hashlib.sha256(f"{username}:{raw_password}".encode("utf-8")).hexdigest()
        last_row = cur.execute(
            "SELECT value FROM app_meta WHERE key = ?", (meta_key,)
        ).fetchone()
        last_fingerprint = last_row["value"] if last_row else None

        existing = cur.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if not existing:
            password_hash = generate_password_hash(raw_password)
            cur.execute(
                """
                INSERT INTO users (username, password_hash, role, full_name, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (username, password_hash, role, full_name, now),
            )
            cur.execute(
                "INSERT OR REPLACE INTO app_meta (key, value) VALUES (?, ?)",
                (meta_key, env_fingerprint),
            )
        elif last_fingerprint != env_fingerprint:
            # User mengubah nilai .env -> perbarui password di SQLite otomatis
            password_hash = generate_password_hash(raw_password)
            cur.execute(
                "UPDATE users SET password_hash = ?, role = ? WHERE id = ?",
                (password_hash, role, existing["id"]),
            )
            cur.execute(
                "INSERT OR REPLACE INTO app_meta (key, value) VALUES (?, ?)",
                (meta_key, env_fingerprint),
            )

    conn.commit()
    conn.close()


def generate_next_sku(conn):
    """Menghasilkan kode SKU otomatis berikutnya seperti ITM-006, ITM-007, dst."""
    rows = conn.execute("SELECT sku FROM items").fetchall()
    max_num = 0
    for row in rows:
        sku = row["sku"]
        if sku.startswith("ITM-"):
            try:
                num = int(sku.replace("ITM-", ""))
                if num > max_num:
                    max_num = num
            except ValueError:
                pass
    return f"ITM-{max_num + 1:03d}"


def add_audit_log(username, role, action, status, detail=""):
    """Mencatat setiap aktivitas penting (Zero Trust Monitoring & Logging)."""
    conn = get_connection()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        """
        INSERT INTO audit_logs (username, role, action, status, detail, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (username, role, action, status, detail, now),
    )
    conn.commit()
    conn.close()
