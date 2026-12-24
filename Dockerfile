# VulnBank lab image. INTENTIONALLY VULNERABLE. Local/isolated use only.
FROM python:3.11-slim

LABEL org.opencontainers.image.description="VulnBank - OWASP Top 10:2025 intentionally vulnerable lab. Not for production or public exposure."

WORKDIR /app

# Only needed for the PostgreSQL profile; the app runs stdlib-only against SQLite.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ backend/
COPY internal/ internal/
COPY frontend/ frontend/
COPY run.py .
COPY __init__.py .

RUN useradd -m vulnbank && mkdir -p /data && chown -R vulnbank:vulnbank /app /data
USER vulnbank

ENV LAB_DATA_DIR=/data \
    BIND_HOST=0.0.0.0 \
    PORT=8000 \
    VULNBANK_DEBUG=1 \
    EMBED_INTERNAL_SERVICE=0

EXPOSE 8000
VOLUME ["/data"]

CMD ["python3", "run.py"]
