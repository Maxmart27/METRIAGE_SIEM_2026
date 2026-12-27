# XAI + NLG. El contexto de build es la raíz del repo; torch se instala en su versión para CPU.
FROM python:3.11-slim

WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app

RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu

COPY services/common/requirements.txt services/common/requirements.txt
COPY services/xai_nlg/requirements.txt services/xai_nlg/requirements.txt
RUN pip install --no-cache-dir \
      -r services/common/requirements.txt \
      -r services/xai_nlg/requirements.txt

# explain.py y run.py reutilizan el loader y el scoring de la inferencia
COPY services/__init__.py services/__init__.py
COPY services/common/ services/common/
COPY services/inference/ services/inference/
COPY services/xai_nlg/ services/xai_nlg/
COPY models/ models/

# Una sola pasada: docker compose run --rm xai-nlg python -m services.xai_nlg.run --once
CMD ["python", "-m", "services.xai_nlg.run", "--loop"]
