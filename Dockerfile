FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000 \
    DATA_DIR=/app/data

WORKDIR /app

# Install Python dependencies first for better layer caching
COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

# Copy backend and static frontend folders
COPY backend ./backend
COPY frontend ./frontend

# Create persistent data directory and non-root user
RUN mkdir -p /app/data \
    && useradd --uid 1000 --create-home --shell /bin/bash appuser \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python3 -c "import os, urllib.request; p = os.getenv('PORT') or os.getenv('WEB_PORT') or '8000'; urllib.request.urlopen(f'http://127.0.0.1:{p}/api/health')" || exit 1

CMD ["python", "-u", "backend/bot.py"]
