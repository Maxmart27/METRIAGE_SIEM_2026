# Inferencia STGCN. Build context = raíz del repo.
# torch se instala como wheel CPU; para GPU, cambiar su índice por el build CUDA.
FROM python:3.11-slim

WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app

# torch CPU primero: así pip no arrastra el build CUDA (~2 GB)
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu

COPY services/common/requirements.txt services/common/requirements.txt
COPY services/inference/requirements.txt services/inference/requirements.txt
RUN pip install --no-cache-dir \
      -r services/common/requirements.txt \
      -r services/inference/requirements.txt

# Código: común + inferencia + modelos (raíz de imports: /app)
COPY services/__init__.py services/__init__.py
COPY services/common/ services/common/
COPY services/inference/ services/inference/
COPY models/ models/

# Bucle cada INFERENCE_INTERVAL_SEC. Para una sola ventana:
#   docker compose run --rm inference python -m services.inference.runner --once
CMD ["python", "-m", "services.inference.runner", "--loop"]
