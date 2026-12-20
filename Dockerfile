# ====================================================================
# DOCKERFILE - SECURE CONTAINERIZED RETAIL INVENTORY APP
# ====================================================================
# 1. Menggunakan base image Python yang ringan dan minimal (python:3.12-slim)
FROM python:3.12-slim

# 2. Mencegah Python membuat file .pyc & membuat log langsung tampil di terminal
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV FLASK_DEBUG=false

# 3. Menentukan folder kerja di dalam container
WORKDIR /app

# 4. Menyalin dan menginstal dependensi terlebih dahulu (memanfaatkan Docker cache)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 5. Membuat user non-root (Security Hardening: Least Privilege Container)
RUN adduser --disabled-password --gecos "" appuser

# 6. Menyalin source code aplikasi (file sensitif seperti .env diabaikan oleh .dockerignore)
COPY app.py config.py db.py ./
COPY templates ./templates
COPY static ./static

# 7. Menyiapkan folder data SQLite dengan kepemilikan untuk user non-root
RUN mkdir -p /app/data && chown -R appuser:appuser /app

# 8. Menjalankan container sebagai non-root user (bukan root!)
USER appuser

# 9. Membuka port aplikasi Flask (5000)
EXPOSE 5000

# 10. Perintah utama saat container dijalankan
CMD ["python", "app.py"]
