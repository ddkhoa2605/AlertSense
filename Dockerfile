# ---- Stage 1: Build ----
FROM python:3.11-slim AS builder

WORKDIR /app

# Cài vào virtualenv /opt/venv: user không phải root đọc được (bản cũ cài vào /root/.local, appuser không đọc được)
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# ---- Stage 2: Production ----
FROM python:3.11-slim

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONUTF8=1 \
    PYTHONUNBUFFERED=1

# Security: run as non-root user
RUN useradd -m appuser

# Copy application code (.dockerignore loại data/, .env, log AI, plans, web)
COPY . .

# Create data directory with correct ownership
RUN mkdir -p /app/data && chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" || exit 1

# Sau reverse proxy (Caddy): tin header X-Forwarded-* để log đúng IP / scheme
CMD ["uvicorn", "src.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
