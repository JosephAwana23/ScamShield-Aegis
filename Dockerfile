FROM python:3.12-slim
COPY pwa/ ./pwa/

WORKDIR /app

# Minimal system lib required by headless OpenCV on Linux
RUN apt-get update && apt-get install -y --no-install-recommends libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements-server.txt .
RUN pip install --no-cache-dir -r requirements-server.txt

COPY ai_explainer.py evidence_log.py media_scanner.py relay_server.py scam_analyzer.py url_scanner.py ./



ENV PORT=8080
EXPOSE 8080

CMD ["sh", "-c", "uvicorn relay_server:app --host 0.0.0.0 --port ${PORT}"]