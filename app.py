"""
====================================================================
APLIKASI UTAMA: MANAJEMEN INVENTARIS RETAIL (CRUD + SECURITY)
====================================================================
Aplikasi web Manajemen Inventaris Retail (CRUD) berbasis
Python + Flask + SQLite yang siap di-containerize
dan dilengkapi kontrol keamanan (Auth, RBAC, Least Privilege,
Secret Management, Audit Logging, dan Security Headers).
====================================================================
"""

import os
import secrets
from datetime import datetime
from functools import wraps

from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

import config
import db


def load_env_file(env_path=".env"):
    """
    Membaca file .env secara otomatis saat dijalankan lokal tanpa library tambahan.
    Environment variable yang sudah diset dari Docker/OS tidak akan ditimpa.
    """
    full_path = os.path.join(config.BASE_DIR, env_path)
    if not os.path.exists(full_path):
        return
    with open(full_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            os.environ.setdefault(key, value)


load_env_file()

app = Flask(__name__)

# Secret key diambil dari environment variable (atau dibuat acak saat runtime jika belum diset)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)

# Pengaturan cookie session yang lebih aman
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

# Inisialisasi database SQLite saat aplikasi dimulai
db.init_db()


# ----------------- HELPER KEAMANAN & CONTEXT -----------------

@app.context_processor
def inject_globals():
    """Mengirim variabel global ke seluruh halaman HTML agar mudah diubah."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return {
        "app_name": config.APP_NAME,
        "store_name": config.STORE_NAME,
        "app_subtitle": config.APP_SUBTITLE,
        "low_stock_threshold": config.LOW_STOCK_THRESHOLD,
        "csrf_token": session.get("csrf_token"),
        "current_user": {
            "username": session.get("username"),
            "role": session.get("role"),
            "full_name": session.get("full_name"),
        },
    }


@app.after_request
def add_security_headers(response):
    """Menambahkan HTTP Security Headers dasar di setiap respons."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


def verify_csrf():
    """Validasi sederhana CSRF token untuk form POST."""
    token_form = request.form.get("csrf_token")
    token_session = session.get("csrf_token")
    if not token_session or token_form != token_session:
        abort(403, description="ACCESS DENIED: CSRF token tidak valid.")


def login_required(view_func):
    """Decorator: wajib login sebelum mengakses halaman."""
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if "username" not in session:
            flash("Silakan login terlebih dahulu untuk mengakses sistem.", "warning")
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)
    return wrapped


def role_required(allowed_roles):
    """Decorator RBAC: hanya role tertentu yang boleh mengakses endpoint."""
    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            if "username" not in session:
                flash("Silakan login terlebih dahulu.", "warning")
                return redirect(url_for("login"))
            user_role = session.get("role", "GUEST")
            if user_role not in allowed_roles:
                db.add_audit_log(
                    username=session.get("username", "unknown"),
                    role=user_role,
                    action=f"ACCESS {request.path}",
                    status="DENIED",
                    detail=f"Role {user_role} mencoba mengakses fitur khusus {allowed_roles}",
                )
                abort(403, description="ACCESS DENIED: Anda tidak memiliki hak akses (khusus ADMIN).")
            return view_func(*args, **kwargs)
        return wrapped
    return decorator


@app.errorhandler(403)
def forbidden_error(error):
    return (
        render_template(
            "error.html",
            code=403,
            title="ACCESS DENIED (403 Forbidden)",
            message=getattr(error, "description", "Anda tidak memiliki izin mengakses halaman ini."),
        ),
        403,
    )


@app.errorhandler(404)
def not_found_error(error):
    return (
        render_template(
            "error.html",
            code=404,
            title="Halaman Tidak Ditemukan (404)",
            message="Data atau halaman yang Anda cari tidak tersedia.",
        ),
        404,
    )


# ----------------- ROUTES AUTENTIKASI -----------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if "username" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        verify_csrf()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = db.get_connection()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        conn.close()

        if user and check_password_hash(user["password_hash"], password):
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["full_name"] = user["full_name"]
            session["csrf_token"] = secrets.token_hex(16)

            db.add_audit_log(
                username=user["username"],
                role=user["role"],
                action="LOGIN",
                status="SUCCESS",
                detail="Login berhasil masuk ke dashboard.",
            )
            flash(f"Selamat datang, {user['full_name']} ({user['role']})!", "success")
            return redirect(url_for("dashboard"))

        db.add_audit_log(
            username=username or "anonymous",
            role="UNKNOWN",
            action="LOGIN",
            status="FAILED",
            detail="Percobaan login gagal (username atau password salah).",
        )
        flash("Login ditolak! Username atau password salah.", "danger")
        return render_template("login.html"), 401

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    verify_csrf()
    username = session.get("username", "unknown")
    role = session.get("role", "UNKNOWN")
    db.add_audit_log(username, role, "LOGOUT", "SUCCESS", "User keluar dari sistem.")
    session.clear()
    flash("Anda berhasil keluar dari aplikasi.", "info")
    return redirect(url_for("login"))


# ----------------- ROUTES MANAJEMEN INVENTARIS (CRUD) -----------------

@app.route("/")
@login_required
def dashboard():
    """Halaman utama: membaca/melihat daftar inventaris (READ - bisa diakses USER & ADMIN)."""
    search_query = request.args.get("q", "").strip()
    selected_category = request.args.get("category", "").strip()

    conn = db.get_connection()
    sql = "SELECT * FROM items WHERE 1=1"
    params = []

    if search_query:
        sql += " AND (LOWER(name) LIKE ? OR LOWER(sku) LIKE ? OR LOWER(shelf_location) LIKE ?)"
        like = f"%{search_query.lower()}%"
        params.extend([like, like, like])

    if selected_category:
        sql += " AND category = ?"
        params.append(selected_category)

    sql += " ORDER BY id ASC"
    items = conn.execute(sql, params).fetchall()

    # Ringkasan statistik untuk kartu atas dashboard
    all_items = conn.execute("SELECT stock, price FROM items").fetchall()
    total_products = len(all_items)
    total_units = sum(row["stock"] for row in all_items)
    low_stock_count = sum(1 for row in all_items if row["stock"] <= config.LOW_STOCK_THRESHOLD)
    total_asset_value = sum(row["stock"] * row["price"] for row in all_items)
    conn.close()

    return render_template(
        "dashboard.html",
        items=items,
        categories=config.CATEGORIES,
        search_query=search_query,
        selected_category=selected_category,
        total_products=total_products,
        total_units=total_units,
        low_stock_count=low_stock_count,
        total_asset_value=total_asset_value,
    )


@app.route("/items/new", methods=["GET", "POST"])
@role_required(["ADMIN"])
def create_item():
    """Tambah barang baru ke inventaris (CREATE - khusus ADMIN)."""
    if request.method == "POST":
        verify_csrf()
        name = request.form.get("name", "").strip()
        category = request.form.get("category", config.CATEGORIES[0]).strip()
        shelf_location = request.form.get("shelf_location", "").strip()
        barcode = request.form.get("barcode", "").strip()

        try:
            price = float(request.form.get("price", 0))
            stock = int(request.form.get("stock", 0))
            if price < 0 or stock < 0:
                raise ValueError("Harga dan stok tidak boleh bernilai negatif.")
        except ValueError as exc:
            flash(f"Input tidak valid: {exc}", "danger")
            return render_template("item_form.html", mode="create", item=None, categories=config.CATEGORIES), 400

        if not name or not shelf_location:
            flash("Nama produk dan lokasi rak wajib diisi.", "danger")
            return render_template("item_form.html", mode="create", item=None, categories=config.CATEGORIES), 400

        conn = db.get_connection()
        sku = db.generate_next_sku(conn)
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            """
            INSERT INTO items (sku, name, category, price, stock, shelf_location, barcode, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (sku, name, category, price, stock, shelf_location, barcode, now, now),
        )
        conn.commit()
        conn.close()

        db.add_audit_log(
            session["username"],
            session["role"],
            f"CREATE ITEM {sku}",
            "SUCCESS",
            f"Menambahkan '{name}' (stok awal: {stock})",
        )
        flash(f"Produk '{name}' ({sku}) berhasil ditambahkan!", "success")
        return redirect(url_for("dashboard"))

    return render_template("item_form.html", mode="create", item=None, categories=config.CATEGORIES)


@app.route("/items/<int:item_id>/edit", methods=["GET", "POST"])
@role_required(["ADMIN"])
def edit_item(item_id):
    """Ubah informasi barang (UPDATE - khusus ADMIN)."""
    conn = db.get_connection()
    item = conn.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
    if not item:
        conn.close()
        abort(404)

    if request.method == "POST":
        verify_csrf()
        name = request.form.get("name", "").strip()
        category = request.form.get("category", item["category"]).strip()
        shelf_location = request.form.get("shelf_location", "").strip()
        barcode = request.form.get("barcode", "").strip()

        try:
            price = float(request.form.get("price", item["price"]))
            stock = int(request.form.get("stock", item["stock"]))
            if price < 0 or stock < 0:
                raise ValueError("Harga dan stok tidak boleh bernilai negatif.")
        except ValueError as exc:
            conn.close()
            flash(f"Input tidak valid: {exc}", "danger")
            return render_template("item_form.html", mode="edit", item=item, categories=config.CATEGORIES), 400

        if not name or not shelf_location:
            conn.close()
            flash("Nama produk dan lokasi rak wajib diisi.", "danger")
            return render_template("item_form.html", mode="edit", item=item, categories=config.CATEGORIES), 400

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            """
            UPDATE items
            SET name = ?, category = ?, price = ?, stock = ?, shelf_location = ?, barcode = ?, updated_at = ?
            WHERE id = ?
            """,
            (name, category, price, stock, shelf_location, barcode, now, item_id),
        )
        conn.commit()
        conn.close()

        db.add_audit_log(
            session["username"],
            session["role"],
            f"UPDATE ITEM {item['sku']}",
            "SUCCESS",
            f"Memperbarui '{name}' (harga: Rp {price:,.0f}, stok: {stock})",
        )
        flash(f"Data produk '{name}' ({item['sku']}) berhasil diperbarui!", "success")
        return redirect(url_for("dashboard"))

    conn.close()
    return render_template("item_form.html", mode="edit", item=item, categories=config.CATEGORIES)


@app.route("/items/<int:item_id>/mutate", methods=["GET", "POST"])
@role_required(["ADMIN"])
def mutate_stock(item_id):
    """Mutasi stok masuk/keluar INBOUND & OUTBOUND (UPDATE stok - khusus ADMIN)."""
    conn = db.get_connection()
    item = conn.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
    if not item:
        conn.close()
        abort(404)

    if request.method == "POST":
        verify_csrf()
        mutation_type = request.form.get("mutation_type", "INBOUND").upper()
        notes = request.form.get("notes", "").strip()

        try:
            qty = int(request.form.get("quantity", 0))
            if qty <= 0:
                raise ValueError("Jumlah mutasi harus lebih dari 0.")
        except ValueError as exc:
            conn.close()
            flash(f"Input tidak valid: {exc}", "danger")
            return render_template("mutate_form.html", item=item), 400

        if mutation_type == "INBOUND":
            new_stock = item["stock"] + qty
        elif mutation_type == "OUTBOUND":
            if item["stock"] < qty:
                conn.close()
                flash(f"Stok tidak mencukupi! Stok saat ini {item['stock']} unit.", "danger")
                return render_template("mutate_form.html", item=item), 400
            new_stock = item["stock"] - qty
        else:
            conn.close()
            flash("Jenis mutasi tidak dikenal.", "danger")
            return render_template("mutate_form.html", item=item), 400

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            "UPDATE items SET stock = ?, updated_at = ? WHERE id = ?",
            (new_stock, now, item_id),
        )
        conn.execute(
            """
            INSERT INTO stock_mutations (item_id, mutation_type, quantity, notes, performed_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (item_id, mutation_type, qty, notes, session["username"], now),
        )
        conn.commit()
        conn.close()

        db.add_audit_log(
            session["username"],
            session["role"],
            f"STOCK {mutation_type} {item['sku']}",
            "SUCCESS",
            f"Mutasi {mutation_type} {qty} unit (stok baru: {new_stock})",
        )
        flash(
            f"Mutasi {mutation_type} sebanyak {qty} unit untuk '{item['name']}' berhasil! Stok sekarang: {new_stock}.",
            "success",
        )
        return redirect(url_for("dashboard"))

    conn.close()
    return render_template("mutate_form.html", item=item)


@app.route("/items/<int:item_id>/delete", methods=["POST"])
@role_required(["ADMIN"])
def delete_item(item_id):
    """Hapus produk dari inventaris (DELETE - khusus ADMIN)."""
    verify_csrf()
    conn = db.get_connection()
    item = conn.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
    if not item:
        conn.close()
        abort(404)

    conn.execute("DELETE FROM items WHERE id = ?", (item_id,))
    conn.commit()
    conn.close()

    db.add_audit_log(
        session["username"],
        session["role"],
        f"DELETE ITEM {item['sku']}",
        "SUCCESS",
        f"Menghapus produk '{item['name']}'",
    )
    flash(f"Produk '{item['name']}' ({item['sku']}) telah dihapus.", "info")
    return redirect(url_for("dashboard"))


# ----------------- HALAMAN ADMIN & MONITORING (RBAC TEST) -----------------

@app.route("/admin")
@role_required(["ADMIN"])
def admin_panel():
    """
    Halaman khusus ADMIN: melihat Audit Log keamanan, riwayat mutasi stok,
    dan status konfigurasi container (non-root user & secret management).
    Jika role USER mencoba mengakses /admin -> 403 ACCESS DENIED.
    """
    conn = db.get_connection()
    logs = conn.execute(
        "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 30"
    ).fetchall()
    mutations = conn.execute(
        """
        SELECT m.*, i.sku, i.name AS item_name
        FROM stock_mutations m
        JOIN items i ON m.item_id = i.id
        ORDER BY m.id DESC LIMIT 20
        """
    ).fetchall()
    users = conn.execute(
        "SELECT id, username, role, full_name, created_at FROM users ORDER BY id ASC"
    ).fetchall()
    conn.close()

    # Informasi runtime container / OS user (aman, tidak membocorkan secret)
    process_user = os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"
    uid = os.getuid() if hasattr(os, "getuid") else "Windows"

    return render_template(
        "admin.html",
        logs=logs,
        mutations=mutations,
        users=users,
        process_user=process_user,
        uid=uid,
        secret_configured=bool(os.environ.get("FLASK_SECRET_KEY")),
    )


@app.route("/admin/users/<int:user_id>/password", methods=["POST"])
@role_required(["ADMIN"])
def change_user_password(user_id):
    """Ubah password akun (admin / kasir) langsung dari Panel Admin (khusus ADMIN)."""
    verify_csrf()
    new_password = request.form.get("new_password", "").strip()
    if len(new_password) < 6:
        flash("Password baru minimal 6 karakter.", "danger")
        return redirect(url_for("admin_panel"))

    conn = db.get_connection()
    target_user = conn.execute(
        "SELECT id, username, role FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if not target_user:
        conn.close()
        abort(404)

    conn.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (generate_password_hash(new_password), user_id),
    )
    conn.commit()
    conn.close()

    db.add_audit_log(
        session["username"],
        session["role"],
        f"CHANGE PASSWORD {target_user['username']}",
        "SUCCESS",
        f"Password akun '{target_user['username']}' diperbarui oleh admin.",
    )
    flash(f"Password untuk akun '{target_user['username']}' berhasil diubah!", "success")
    return redirect(url_for("admin_panel"))


# ----------------- HEALTHCHECK & API JSON SEDERHANA -----------------

@app.route("/health")
def health():
    """Endpoint pengecekan status aplikasi untuk Docker/monitoring."""
    return jsonify({"status": "healthy", "service": config.APP_NAME}), 200


@app.route("/api/items")
@login_required
def api_items():
    """Endpoint JSON daftar inventaris (wajib login)."""
    conn = db.get_connection()
    rows = conn.execute(
        "SELECT id, sku, name, category, price, stock, shelf_location, barcode, updated_at FROM items ORDER BY id ASC"
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows]), 200


if __name__ == "__main__":
    # Mode pengembangan lokal: reloader aktif agar perubahan kode langsung terlihat
    debug_mode = os.environ.get("FLASK_DEBUG", "true").lower() == "true"
    app.run(host="0.0.0.0", port=config.PORT, debug=debug_mode)
