# Cadena de custodia de la evidencia — runbook

> El procedimiento de la cadena de custodia ([ADR-26](design-decisions.md#adr-26--cadena-de-custodia-evidencia-detectable-si-se-altera)).
> Para quien opera el SOC, quien custodia la evidencia y quien la recibe (perito,
> fiscalía, auditor). Todo corre **dentro de la red**: ningún paso consulta un
> servicio externo.

## 1. Qué garantiza y qué no

La evidencia queda **detectable si se altera**, no inalterable. Alterar un evento, una
decisión o una fila de auditoría —o borrarlos— se detecta, salvo que quien lo haga
controle **a la vez** las bases y la clave privada del sellador. Por eso la clave vive
fuera de las bases, su pública queda anotada en un acta y la cabeza de los sellos se
copia cada día a un almacenamiento WORM.

No prueba que un evento sea *verdadero*: prueba que es el que el sistema recibió de
ese agente, a esa hora del gateway, y que no cambió desde entonces. La validez en un
proceso depende además del **procedimiento** (ISO/IEC 27037, RFC 3227): actas,
responsables, fuente de hora. Este documento es ese procedimiento.

## 2. Las piezas

| Qué | Cómo | Dónde |
|---|---|---|
| Quién envió cada evento | una clave por agente; el gateway arma un sobre con agente, recepción y evento, y guarda su SHA-256 | `services/common/ingest_auth.py`, `streams.py`; ClickHouse 07 |
| Que la cola no pierda nada | 503 en vez de recortar; el lote de un request entra entero o no entra; descartes a una cola aparte **y** una copia durable con el sobre y su huella; fsync de cada INSERT de evidencia antes del ACK | `services/ingest_gateway/app.py`, `services/workers/` (ADR-32); ClickHouse 11 y 12 |
| Que un reproceso no duplique | antes de escribir, el worker pregunta qué eventos del lote ya están y escribe sólo los que faltan, como lote propio con su raíz; si un lote quedó sin raíz (el proceso murió entre los dos INSERT), la repone desde sus hojas | `services/workers/sinks.py` (ADR-32) |
| Registro de auditoría | cada fila sella la anterior (SHA-256) en un trigger; `TRUNCATE` bloqueado | PostgreSQL 0017, `services/common/audit_chain.py` |
| Cada lote de eventos | raíz de Merkle (RFC 6962) de las huellas de sus sobres | ClickHouse 08, `services/common/merkle.py` |
| Cada decisión | un trigger asienta en la auditoría la huella de cada versión de una alerta, una explicación o una resolución, con el servicio que la escribió | PostgreSQL 0021 |
| Sellos de época | cada minuto, una declaración firmada (Ed25519) con la cabeza y la raíz de la auditoría de la época y las raíces de los lotes; encadenada; con token RFC 3161 si hay TSA interna | PostgreSQL 0022, `services/evidence_sealer/` |
| Copia WORM | la cabeza de cada día con sellos, escrita una sola vez | volumen `evidence_worm` |
| Preservación legal | pedida por una persona, aprobada por otra; copia a una bóveda sin vencimiento con la prueba de inclusión de cada evento | PostgreSQL 0023, ClickHouse 09 |
| Paquete pericial | ZIP con eventos, pruebas, sellos, decisiones, auditoría, un verificador autónomo y un manifiesto para firmar | `GET /evidence/holds/{id}/package` |

La retención es de **un año** desde que el evento entró (`ingest_time`); lo preservado
no vence.

## 3. Puesta en marcha

### 3.1 Ceremonia de claves del sellador

La hacen **dos personas** (el responsable de la custodia y un testigo), en la máquina
donde va a correr el sellador:

1. Generar el par. Con frase de paso si la clave va a quedar en un disco compartido:

   ```bash
   python -m services.evidence_sealer.claves generar --destino secrets/sellador
   ```

   Escribe `secrets/sellador/sellador_ed25519.pem` (privada, `0600`) y
   `sellador_ed25519.pub.pem`, y muestra el **identificador** (16 hex). No pisa una
   clave existente.
2. Labrar el **acta**: fecha, quiénes, identificador y la clave pública completa
   (impresa). Firmarla las dos personas. Es lo que el verificador y el perito usan para
   saber que un sello es auténtico: **no** la tabla `evidence_keys`, que vive en la base
   que se quiere proteger.
3. Respaldar la privada fuera de línea (sobre lacrado en caja fuerte, o HSM) y dejarla
   montada **sólo** en el contenedor del sellador. `secrets/` está en `.gitignore`: la
   clave no va al repositorio.

**Rotación**: otra ceremonia y otra acta. La pública vieja no se borra del acta: los
sellos viejos se siguen verificando con ella (`--clave` se repite).

### 3.2 Levantar el sellador

```bash
docker compose --profile custodia up -d evidence-sealer
docker compose --profile custodia logs -f evidence-sealer   # «época N sellada…»
```

Sin clave, o con una TSA que resuelva fuera de la red, **no arranca**. El primer sello
cubre todo lo anterior; los siguientes, lo de cada minuto. Una época sin novedades
(ningún lote nuevo y la misma auditoría) no se sella: la siguiente cubre el intervalo.

### 3.3 Autoridad de sellado de tiempo interna (opcional)

Si la organización tiene una TSA RFC 3161 en su PKI, se configura en `.env`:

```
EVIDENCE_TSA_URL=http://tsa.corp.local/tsr
```

Tiene que resolver a direcciones privadas, de loopback o de enlace local; el pedido no
pasa por proxies del entorno. Si la TSA no responde, el sello se emite igual sin token y
queda registrado. **Conservar la cadena de certificados de la TSA**: es lo que el perito
necesita para validar los tokens.

### 3.4 Almacenamiento WORM

El volumen `evidence_worm` recibe `clave-<id>.pub.pem` y, cada día,
`sellos-AAAA-MM-DD.json` (la cabeza del día anterior), escritos una vez y en sólo
lectura. Si el sellador estuvo caído, al volver copia los días que faltan.

En producción, ese volumen tiene que ser un montaje con **retención bloqueada** (NAS con
WORM, o almacenamiento de objetos interno con bloqueo de objetos en modo *compliance*). Sin
eso, quien controle el host puede borrar las copias.

## 4. Verificación periódica

```bash
python -m services.common.custodia --clave acta/sellador_ed25519.pub.pem \
                                   --worm /montaje/worm
```

| Hallazgo | Qué significa | Qué hacer |
|---|---|---|
| `audit_log: …` | una fila de auditoría se alteró o se borró | §7 |
| `decisiones · … alterada sin asiento` | una alerta, explicación o resolución cambió con el trigger apagado | §7 |
| `… existe sin asiento` / `borrada sin asiento` | se escribió o se borró por fuera del trigger | §7 |
| `lote …: la raíz no coincide` | faltan, sobran o cambiaron eventos del lote | §7 |
| `sello …: la firma no verifica` / `clave no confiable` | un sello se editó o se refirmó con otra clave | §7 |
| `… cambió después de sellado` | se reescribió algo ya sellado | §7 |
| `sello …: el lote … ya no existe y todavía no vencía` | se borró un lote entero, con su raíz, antes del año de retención | §7 |
| `lote …: sin sellar` | el sellador no lo cubrió (estuvo caído o muy atrasado) | revisar el sellador |

Un aviso (`!`) no cambia el resultado. `WORM: … día(s) con sellos y sin copia` dice qué días
faltan en la carpeta: el sellador todavía no los copió o alguien borró el archivo.

Los eventos y su lote vencen por separado, así que un lote cuya época terminó hace 363 días o
más cuenta como vencido y no se compara. La fecha sale del sello firmado: sin sellos, un lote a
medio vencer aparece como hallazgo.

Un borrado deliberado de eventos —por ejemplo, limpiar un escenario de prueba— aparece igual:
sus lotes quedan con la raíz que no coincide. Es correcto, y por eso en un despliegue
productivo no se corren escenarios de prueba.

## 5. Preservación legal

1. **Pedir** (`evidence:hold`, Configuración → Custodia): causa o expediente, motivo,
   alertas y/o activos, y opcionalmente el rango. Sin rango se toma la ventana de las
   alertas con una hora de margen.
2. **Aprobar** (`evidence:approve`), **otra persona**: copia a la bóveda los eventos de
   esos activos en ese rango, la fila de cada lote y la prueba de inclusión de cada
   evento. Si algún lote ya no verifica, la respuesta lo dice.
3. **Liberar** cuando la causa termina, con motivo: deja de estar vigente, pero la bóveda
   **no se borra**. Purgarla es un procedimiento aparte: lo pide el área legal por
   escrito, lo ejecutan dos personas con la cuenta dueña de ClickHouse
   (`ALTER TABLE siem.evidence_vault DELETE WHERE hold_id = N`, y lo mismo en
   `evidence_vault_batches` y `evidence_vault_proofs`), y se labra un acta.

Un usuario con alcance (ADR-27) sólo puede pedir, y sobre lo de su alcance: ver, decidir,
liberar y descargar son de personal sin alcance.

Todo queda en la auditoría (`hold.*`).

## 6. Paquete pericial

Desde la preservación aprobada, **Descargar paquete pericial** (`evidence:approve`). El
ZIP trae su `LEEME.txt`, el verificador (`verificar_paquete.py`) y `MANIFIESTO.sha256`.
La descarga queda auditada con la huella del manifiesto.

Entrega:

1. Firmar el manifiesto con el certificado del responsable de la custodia (§8).
2. Labrar el acta de entrega: quién entrega, a quién, cuándo, la huella del manifiesto
   (`sha256sum MANIFIESTO.sha256`) y el identificador de la clave del sellador.
3. Entregar el ZIP, la firma (`.p7s`) y una copia del acta de la ceremonia de claves.

Quien lo recibe verifica:

```bash
python verificar_paquete.py preservacion-N/ --clave acta/sellador_ed25519.pub.pem
openssl cms -verify -binary -inform DER -in MANIFIESTO.sha256.p7s \
        -content MANIFIESTO.sha256 -CAfile cadena_del_certificador.pem
```

El verificador sale con 0 («EL PAQUETE VERIFICA»), con 1 si algo no cierra, o con 3
(«VERIFICACIÓN INCOMPLETA») si falta el paquete `cryptography`: todo lo demás cierra y las
firmas se comprueban con OpenSSL, como explica `LEEME.txt`.

## 7. Ante un hallazgo

No corregir nada en el lugar: corregir borra la evidencia de la alteración.

1. Correr el verificador otra vez y guardar la salida.
2. Preservar el estado: copia de las bases (`pg_dump`, `BACKUP` de ClickHouse) y de la
   carpeta WORM, con su SHA-256 en un acta.
3. Avisar al responsable de seguridad; si la alteración afecta evidencia de una causa,
   también al área legal.
4. Revisar en la auditoría quién tuvo acceso (`GET /audit`), y en PostgreSQL quién apagó
   triggers (los asientos de decisión dicen `application_name` y rol de la sesión).

## 8. Firma con certificado de un certificador licenciado (Ley 25.506)

Los sellos usan una clave del sistema: prueban que la evidencia no cambió desde que se
selló. Para que además el **paquete** tenga la presunción de autoría e integridad de la
firma digital (Ley 25.506, arts. 7 y 8), lo firma una **persona**, el responsable de la
custodia, con un certificado emitido por un **certificador licenciado**. El sistema no
guarda esa clave a propósito: la firma digital exige que esté bajo el control exclusivo
del firmante (art. 9). Por eso **este trámite lo tiene que hacer esa persona**; el
sistema no lo puede hacer por ella.

Trámite:

1. **Elegir el certificador** del listado oficial de certificadores licenciados que
   publica la autoridad de aplicación de la Infraestructura de Firma Digital (verificarlo
   al momento del trámite). Para el sector público existe la AC ONTI; para personas, la
   Plataforma de Firma Digital Remota (AC MODERNIZACIÓN-PFDR).
2. **Elegir el soporte**: token criptográfico (la clave privada se genera en el
   dispositivo y no sale de él) o firma remota. Para firmar paquetes desde la estación
   del custodio, el token es lo más simple.
3. **Validar la identidad** ante la autoridad de registro del certificador (presencial o
   a distancia, según el certificador), con DNI.
4. **Emitir el certificado**: el par se genera en el token o en la plataforma; el
   certificador firma el certificado.
5. **Anotar** en el acta de custodia: titular, emisor, número de serie y vigencia.
   Renovarlo antes de que venza.

Uso:

- Con el software del certificador: firmar `MANIFIESTO.sha256` en formato CMS/PKCS#7
  separado (`.p7s`).
- Con OpenSSL, si el certificado está en un archivo:

  ```bash
  openssl cms -sign -binary -in MANIFIESTO.sha256 -signer certificado.pem \
          -inkey clave.pem -outform DER -out MANIFIESTO.sha256.p7s
  ```

  Con un token, a través de su módulo PKCS#11 (el proveedor de OpenSSL o la herramienta
  del certificador).

## 9. Límites conocidos

- **Hora**: los sellos usan el reloj de ClickHouse y la hora del gateway la pone su
  contenedor. En producción, todos contra un servidor NTP interno; con TSA interna, el
  token aporta una hora de un tercero de confianza de la organización.
- **Columnas normalizadas**: derivan del sobre; ante una diferencia, vale el sobre. El
  verificador del paquete no las compara, pero rechaza un evento al que le quitaron el sobre.
- **El primer sello** cubre todo lo anterior a él: si el sellador se activó bastante después de
  la instalación, sus lotes más viejos vencen antes de que se cumpla un año del sello y hasta
  entonces aparecen como hallazgo. Conviene activarlo desde el primer día.
- **Eventos sin lote**: los cargados directamente (datasets) no tienen raíz: su
  integridad no está anclada a un sello.
- **La cuarentena no se procesa sola**: lo que está en `siem.ingest_descartes` se
  recibió, se puede probar qué fue, y no entró al análisis. Volver a encolarlo es una
  decisión del operador, y crea un evento con otra posición en la cola.
- **Secretos del MFA** en la base, sin cifrar: cifrarlos en reposo queda para
  cuando `cryptography` esté en la imagen de la SOC API.
