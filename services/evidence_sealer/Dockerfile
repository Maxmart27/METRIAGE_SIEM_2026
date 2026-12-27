# Sellador de la cadena de custodia (perfil `custodia`). Build context = raíz del repo.
FROM python:3.11-slim

WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app

COPY services/common/requirements.txt services/common/requirements.txt
COPY services/evidence_sealer/requirements.txt services/evidence_sealer/requirements.txt
RUN pip install --no-cache-dir -r services/common/requirements.txt \
                               -r services/evidence_sealer/requirements.txt

COPY services/__init__.py services/__init__.py
COPY services/common/ services/common/
COPY services/evidence_sealer/ services/evidence_sealer/

# Sin root: la clave se monta de sólo lectura y /worm es lo único escribible (el volumen
# hereda este dueño la primera vez).
RUN useradd --system --uid 10001 sellador && mkdir /worm && chown sellador /worm
USER sellador

CMD ["python", "-m", "services.evidence_sealer.sellador", "--loop"]
