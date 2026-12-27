# Mantenimiento del grafo (retención, SLA, período de observación y directorio).
# Build context = raíz del repo.

# python-ldap no publica ruedas: se compila acá y la imagen final queda sin compilador.
FROM python:3.11-slim AS ldap-build
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential libldap-dev libsasl2-dev \
    && rm -rf /var/lib/apt/lists/*
COPY services/maintenance/requirements.txt /tmp/requirements.txt
RUN pip wheel --no-cache-dir --wheel-dir /wheels -r /tmp/requirements.txt

FROM python:3.11-slim

WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app

RUN apt-get update \
    && apt-get install -y --no-install-recommends libldap2 libsasl2-2 \
    && rm -rf /var/lib/apt/lists/*

COPY services/common/requirements.txt services/common/requirements.txt
RUN pip install --no-cache-dir -r services/common/requirements.txt
COPY --from=ldap-build /wheels /wheels
RUN pip install --no-cache-dir --no-index /wheels/*.whl && rm -rf /wheels

COPY services/__init__.py services/__init__.py
COPY services/common/ services/common/
COPY services/maintenance/ services/maintenance/

CMD ["python", "-m", "services.maintenance.retention", "--loop"]
