# SOC API (FastAPI #2). El contexto de build es la raíz del repo.
FROM python:3.11-slim

WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app

COPY services/common/requirements.txt services/common/requirements.txt
COPY services/soc_api/requirements.txt services/soc_api/requirements.txt
RUN pip install --no-cache-dir \
      -r services/common/requirements.txt \
      -r services/soc_api/requirements.txt

COPY services/__init__.py services/__init__.py
COPY services/common/ services/common/
COPY services/soc_api/ services/soc_api/

EXPOSE 8001
CMD ["uvicorn", "services.soc_api.app:app", "--host", "0.0.0.0", "--port", "8001"]
