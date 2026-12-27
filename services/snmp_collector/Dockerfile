# Colector SNMPv3 (perfil `snmp`). Build context = raíz del repo.
FROM python:3.11-slim

WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app

COPY services/common/requirements.txt services/common/requirements.txt
COPY services/snmp_collector/requirements.txt services/snmp_collector/requirements.txt
RUN pip install --no-cache-dir -r services/common/requirements.txt \
                               -r services/snmp_collector/requirements.txt

COPY services/__init__.py services/__init__.py
COPY services/common/ services/common/
COPY services/snmp_collector/ services/snmp_collector/

# Sin root: escucha en 1162/udp y el compose publica el 162 del host.
RUN useradd --system --uid 10002 snmp
USER snmp

EXPOSE 1162/udp
CMD ["python", "-m", "services.snmp_collector.colector"]
