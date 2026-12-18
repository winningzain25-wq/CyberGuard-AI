FROM node:24-bookworm-slim AS frontend
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.11-slim
ENV PYTHONUNBUFFERED=1
WORKDIR /app
COPY backend/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && useradd --create-home cyberguard && mkdir /data && chown cyberguard /data
COPY backend /app/backend
COPY knowledge_base /app/knowledge_base
COPY lab /app/lab
COPY --from=frontend /build/dist /app/frontend/dist
USER cyberguard
ENV DATABASE_URL=sqlite:////data/cyberguard.sqlite3
ENV CYBERGUARD_EVIDENCE_DB=/data/evidence-review.sqlite3
EXPOSE 8765
CMD ["python", "-m", "uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8765"]

