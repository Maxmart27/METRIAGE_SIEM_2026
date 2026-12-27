# Worker de normalización. Build context = raíz del repo.
FROM python:3.11-slim

WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app

COPY services/common/requirements.txt services/common/requirements.txt
COPY services/workers/requirements.txt services/workers/requirements.txt
RUN pip install --no-cache-dir \
      -r services/common/requirements.txt \
      -r services/workers/requirements.txt

COPY services/__init__.py services/__init__.py
COPY services/common/ services/common/
COPY services/workers/ services/workers/

CMD ["python", "-m", "services.workers.consumer"]
