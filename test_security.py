"""
====================================================================
PENGUJIAN OTOMATIS FUNGSIONAL CRUD & KEAMANAN (5 TEST WAJIB + CRUD)
====================================================================
Jalankan dengan perintah:
    python test_security.py
====================================================================
"""

import os
import re
import tempfile
import unittest

# CATATAN PENTING:
# File ini HANYA untuk pengujian otomatis memakai database sementara (TEMP_DB).
# Untuk mengubah password aplikasi web yang asli, ubah di halaman Admin (/admin)
# atau di file ".env" (bukan di file test ini).
TEMP_DB = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
TEMP_DB.close()
os.environ["DB_PATH"] = TEMP_DB.name
os.environ.setdefault("APP_ADMIN_USERNAME", "admin")
os.environ.setdefault("APP_ADMIN_PASSWORD", "NadhiraAdmin#2026")
os.environ.setdefault("APP_USER_USERNAME", "kasir")
os.environ.setdefault("APP_USER_PASSWORD", "NadhiraUser#2026")
os.environ.setdefault("FLASK_SECRET_KEY", "test-only-runtime-secret-key-999")

import app as flask_module  # noqa: E402
import db  # noqa: E402


class SecureInventoryTestCase(unittest.TestCase):
    def setUp(self):
        flask_module.app.config["TESTING"] = True
        self.client = flask_module.app.test_client()
        self.admin_user = os.environ["APP_ADMIN_USERNAME"]
        self.admin_pass = os.environ["APP_ADMIN_PASSWORD"]
        self.normal_user = os.environ["APP_USER_USERNAME"]
        self.normal_pass = os.environ["APP_USER_PASSWORD"]

    def _get_csrf(self, path="/login"):
        res = self.client.get(path)
        match = re.search(r'name="csrf_token"\s+value="([^"]+)"', res.data.decode("utf-8"))
        return match.group(1) if match else ""

    def _login(self, username, password):
        csrf = self._get_csrf("/login")
        return self.client.post(
            "/login",
            data={"username": username, "password": password, "csrf_token": csrf},
            follow_redirects=True,
        )

    def test_1_login_success(self):
        """Test 1 — Login: Username benar + password benar -> login berhasil."""
        res = self._login(self.admin_user, self.admin_pass)
        self.assertEqual(res.status_code, 200)
        self.assertIn("Total Jenis Produk", res.data.decode("utf-8"))
        print("[PASS] Test 1: Login dengan kredensial benar berhasil.")

    def test_2_login_wrong_password(self):
        """Test 2 — Password salah: Username benar + password salah -> login ditolak."""
        res = self._login(self.admin_user, "password_salah_123")
        self.assertEqual(res.status_code, 401)
        self.assertIn("Login ditolak", res.data.decode("utf-8"))
        print("[PASS] Test 2: Login dengan password salah berhasil ditolak (401).")

    def test_3_user_access_admin_denied(self):
        """Test 3 — RBAC: USER mengakses /admin atau aksi CRUD -> 403 ACCESS DENIED."""
        login_res = self._login(self.normal_user, self.normal_pass)
        self.assertEqual(login_res.status_code, 200)

        # USER boleh melihat dashboard (Read-Only)
        dash_res = self.client.get("/")
        self.assertEqual(dash_res.status_code, 200)

        # USER dilarang membuka /admin
        admin_res = self.client.get("/admin")
        self.assertEqual(admin_res.status_code, 403)
        self.assertIn("ACCESS DENIED", admin_res.data.decode("utf-8"))

        # USER dilarang menambah barang (POST /items/new)
        csrf = self._get_csrf("/")
        create_res = self.client.post(
            "/items/new",
            data={
                "name": "Barang Ilegal",
                "category": "Lainnya",
                "price": "1000",
                "stock": "5",
                "shelf_location": "RAK-X",
                "csrf_token": csrf,
            },
        )
        self.assertEqual(create_res.status_code, 403)
        print("[PASS] Test 3: Role USER diblokir (403 ACCESS DENIED) saat akses /admin & CRUD.")

    def test_4_no_hardcoded_secrets(self):
        """Test 4 — Secret Management: Pastikan password tidak hard-code di source code & Dockerfile."""
        base_dir = os.path.dirname(os.path.abspath(__file__))
        files_to_scan = ["app.py", "config.py", "db.py", "Dockerfile"]
        forbidden_literals = [self.admin_pass, self.normal_pass, "admin123"]

        for filename in files_to_scan:
            with open(os.path.join(base_dir, filename), "r", encoding="utf-8") as f:
                content = f.read()
            for secret in forbidden_literals:
                self.assertNotIn(
                    secret,
                    content,
                    f"Bahaya! Secret '{secret}' ditemukan hard-coded di {filename}",
                )

        with open(os.path.join(base_dir, ".dockerignore"), "r", encoding="utf-8") as f:
            dockerignore = f.read()
        self.assertIn(".env", dockerignore)
        print("[PASS] Test 4: Tidak ada credential hard-coded di source code, dan .env ada di .dockerignore.")

    def test_5_container_non_root_config(self):
        """Test 5 — Container Security: Pastikan Dockerfile menggunakan image minimal & USER non-root."""
        base_dir = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(base_dir, "Dockerfile"), "r", encoding="utf-8") as f:
            dockerfile = f.read()

        self.assertIn("slim", dockerfile)
        self.assertIn("USER appuser", dockerfile)
        self.assertNotIn("USER root", dockerfile)
        print("[PASS] Test 5: Dockerfile memakai base image slim dan menjalankan container sebagai non-root (USER appuser).")

    def test_6_admin_full_crud_and_stock_mutation(self):
        """Test 6 — Fungsionalitas CRUD Lengkap (Create, Read, Update, Mutasi, Delete) oleh ADMIN."""
        self._login(self.admin_user, self.admin_pass)
        csrf = self._get_csrf("/items/new")

        # CREATE
        res_create = self.client.post(
            "/items/new",
            data={
                "name": "Gula Pasir Putih 1kg",
                "category": "Kebutuhan Pokok",
                "price": "17500",
                "stock": "20",
                "shelf_location": "RAK-A05",
                "barcode": "8991001009999",
                "csrf_token": csrf,
            },
            follow_redirects=True,
        )
        self.assertEqual(res_create.status_code, 200)
        self.assertIn("Gula Pasir Putih 1kg", res_create.data.decode("utf-8"))

        conn = db.get_connection()
        created = conn.execute("SELECT * FROM items WHERE name = ?", ("Gula Pasir Putih 1kg",)).fetchone()
        conn.close()
        self.assertIsNotNone(created)
        item_id = created["id"]

        # UPDATE
        csrf = self._get_csrf(f"/items/{item_id}/edit")
        res_edit = self.client.post(
            f"/items/{item_id}/edit",
            data={
                "name": "Gula Pasir Kristal 1kg",
                "category": "Kebutuhan Pokok",
                "price": "18000",
                "stock": "25",
                "shelf_location": "RAK-A06",
                "barcode": "8991001009999",
                "csrf_token": csrf,
            },
            follow_redirects=True,
        )
        self.assertEqual(res_edit.status_code, 200)
        self.assertIn("Gula Pasir Kristal 1kg", res_edit.data.decode("utf-8"))

        # MUTASI STOK (OUTBOUND)
        csrf = self._get_csrf(f"/items/{item_id}/mutate")
        res_mutate = self.client.post(
            f"/items/{item_id}/mutate",
            data={
                "mutation_type": "OUTBOUND",
                "quantity": "5",
                "notes": "Terjual ke pembeli",
                "csrf_token": csrf,
            },
            follow_redirects=True,
        )
        self.assertEqual(res_mutate.status_code, 200)
        self.assertIn("Stok sekarang: 20", res_mutate.data.decode("utf-8"))

        # DELETE
        csrf = self._get_csrf("/")
        res_del = self.client.post(
            f"/items/{item_id}/delete",
            data={"csrf_token": csrf},
            follow_redirects=True,
        )
        self.assertEqual(res_del.status_code, 200)
        self.assertIn("telah dihapus", res_del.data.decode("utf-8"))
        print("[PASS] Test 6: Siklus CRUD lengkap (Create, Read, Update, Mutasi, Delete) berjalan lancar.")

    def test_7_admin_can_change_user_password(self):
        """Test 7 — ADMIN bisa mengubah password kasir lewat /admin, USER biasa ditolak (403)."""
        self._login(self.admin_user, self.admin_pass)
        conn = db.get_connection()
        kasir = conn.execute("SELECT id FROM users WHERE username = ?", (self.normal_user,)).fetchone()
        conn.close()
        self.assertIsNotNone(kasir)

        csrf = self._get_csrf("/admin")
        new_pass = "KasirBaru#999"
        res = self.client.post(
            f"/admin/users/{kasir['id']}/password",
            data={"new_password": new_pass, "csrf_token": csrf},
            follow_redirects=True,
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn("berhasil diubah", res.data.decode("utf-8"))

        # Logout lalu login dengan password baru kasir
        csrf = self._get_csrf("/")
        self.client.post("/logout", data={"csrf_token": csrf})
        res_new_login = self._login(self.normal_user, new_pass)
        self.assertEqual(res_new_login.status_code, 200)
        self.assertIn("Mode", res_new_login.data.decode("utf-8"))

        # USER biasa tidak boleh ubah password lewat endpoint admin
        csrf = self._get_csrf("/")
        res_denied = self.client.post(
            f"/admin/users/{kasir['id']}/password",
            data={"new_password": "HackerPass123", "csrf_token": csrf},
        )
        self.assertEqual(res_denied.status_code, 403)
        print("[PASS] Test 7: ADMIN berhasil mengubah password dari /admin dan USER biasa ditolak (403).")


if __name__ == "__main__":
    try:
        unittest.main(verbosity=1)
    finally:
        if os.path.exists(TEMP_DB.name):
            try:
                os.remove(TEMP_DB.name)
            except OSError:
                pass
