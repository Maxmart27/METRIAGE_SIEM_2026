# Gateway de ingesta (FastAPI #1). Build context = raíz del repo.
FROM python:3.11-slim

WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app

COPY services/common/requirements.txt services/common/requirements.txt
COPY services/ingest_gateway/requirements.txt services/ingest_gateway/requirements.txt
RUN pip install --no-cache-dir \
      -r services/common/requirements.txt \
      -r services/ingest_gateway/requirements.txt

# Raíz de imports: /app
COPY services/__init__.py services/__init__.py
COPY services/common/ services/common/
COPY services/ingest_gateway/ services/ingest_gateway/

EXPOSE 8000
CMD ["uvicorn", "services.ingest_gateway.app:app", "--host", "0.0.0.0", "--port", "8000"]
