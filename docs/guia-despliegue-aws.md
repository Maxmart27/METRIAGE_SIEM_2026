# Guía de despliegue de METRIAGE en AWS EC2

> Manual operativo (oct-2026). Dos objetivos: completar las 5 actividades de **Explore AWS →
> Earn AWS credits** (USD 20 cada una) y correr METRIAGE completo con Docker Compose en una
> EC2, con la **demo remota** lanzada desde la PC.
>
> Precios: us-east-1 (N. Virginia), Linux, on-demand, oct-2026. Confirmalos en la consola
> antes de decidir: AWS los cambia sin aviso.

---

## 0. Lo que hay que saber antes de tocar nada

### 0.1 Tu cuenta está en el esquema nuevo del Free Tier

El panel «Earn AWS credits» sólo existe en las cuentas creadas **desde el 15-jul-2025**. En
ese esquema no hay «750 horas gratis de t2.micro»: **EC2, EBS, RDS, Bedrock y la IPv4
pública descuentan de los créditos**. Al alta AWS acredita USD 100 y las actividades suman
hasta otros 100, así que podés tener hasta **USD 200** (mirá *Billing and Cost Management →
Credits*).

Hay dos planes de cuenta:

| | **Free plan** | **Paid plan** |
|---|---|---|
| Cobro a la tarjeta | Imposible: no factura nada | Lo que exceda el crédito |
| Duración | 6 meses desde el alta o hasta agotar el crédito | No vence |
| Al terminar | La cuenta se cierra; 90 días para pasar a Paid o se borra todo | — |
| Tipos de EC2 | **Sólo los *Free tier eligible*** | Todos |
| Volver atrás | — | **No se puede** volver a Free |

Los *Free tier eligible* de EC2 son `t3.micro`, `t3.small`, `t4g.micro`, `t4g.small`,
`c7i-flex.large` y `m7i-flex.large`. **`t3.large` y `t3.xlarge` no están**: con Free plan,
el cambio de tipo a cualquiera de los dos falla.

### 0.2 Los dos caminos (la elección es tuya; ver §3.1)

| Camino | Plan | Instancia | RAM | USD/h (+ IPv4) | Riesgo de pagar de tu bolsillo |
|---|---|---|---|---|---|
| **A (recomendado)** | Free | `m7i-flex.large` | 8 GiB + 8 GiB de swap | 0,0958 + 0,005 | Ninguno: la cuenta no puede facturar |
| **B** | Paid | `t3.xlarge` | 16 GiB | 0,1664 + 0,005 | Sí, cuando se acaba el crédito (por eso los Budgets) |
| B' | Paid | `t3.large` | 8 GiB + 8 GiB de swap | 0,0832 + 0,005 | Ídem |

`m7i-flex.large` es la variante de «8 GB + swap» que el Free plan admite, y además no tiene
créditos de CPU, así que tampoco existe el recargo *Unlimited* de las T3. Si en el ensayo no
le alcanza la memoria, el salto a 16 GiB pasa por el Paid plan: ningún tipo de 16 GiB está en
la lista del Free plan.

### 0.3 Región

**us-east-1 (N. Virginia)**: es la más barata y tiene todos los modelos de Bedrock. São Paulo
baja la latencia (~40 ms contra ~150 ms) pero cuesta ~50 % más, y a la demo la latencia no le
afecta. Hacé las 5 actividades y la EC2 **en la misma región**, y mirá el selector de arriba a
la derecha cada vez que abras un servicio: un recurso olvidado en otra región sigue cobrando y
no lo ves.

### 0.4 Encaje con las restricciones del proyecto

- La EC2 es una VM: el sistema corre igual que on-premise, sin consumir servicios de AWS ni
  consultar nada afuera. Los datos de la demo son sintéticos (namespace `demo`).
- Bedrock se usa **sólo en la consola y sólo para el crédito**. No toca METRIAGE ni entra como
  dependencia, así que la restricción «cero LLM generativo» del `CLAUDE.md` sigue intacta.

---

## 1. Qué asume hoy el repositorio

### 1.1 Puertos de `docker-compose.yml`

| Servicio | Publicación | En AWS |
|---|---|---|
| `frontend` (nginx, perfil `web`) | `0.0.0.0:5173 → 80` | Security Group: My IP |
| `ingest-gateway` | `0.0.0.0:8000` | Security Group: My IP |
| `soc-api` | `0.0.0.0:8001` | Security Group: My IP |
| `clickhouse` | `127.0.0.1:8123`, `127.0.0.1:9000` | ninguna |
| `neo4j` | `127.0.0.1:7474`, `127.0.0.1:7687` | ninguna |
| `redis` | `127.0.0.1:6379` | ninguna |
| `postgres` | `127.0.0.1:5432` | ninguna |
| `snmp-collector` (perfil `snmp`) | `162/udp` | no se levanta |

### 1.2 Hallazgos

- **El frontend no tiene `localhost` en el código.** `frontend/src/api/client.ts:9` usa
  `VITE_SOC_API_URL ?? "/api"`; sin esa variable en el build, todas las llamadas son relativas
  (`/api/...`) y el nginx del contenedor las reenvía a `soc-api:8001` por la red interna de
  Docker (`frontend/nginx.conf`). **El navegador nunca habla con el 8001**: no necesita CORS y
  la IP cambiante de la EC2 no rompe nada.
- `frontend/vite.config.ts:19` apunta a `localhost:8001`, pero sólo para `npm run dev`.
- **CORS** (`services/soc_api/app.py:167-173`): `allow_origins=[settings.frontend_origin]`,
  con default `http://localhost:5173` (`services/common/config.py:294`, `.env.example:242`).
  Sólo rige para requests de navegador entre orígenes distintos. El frontend usa el mismo
  origen y el script de demo (httpx) no manda `Origin`, así que no bloquea nada. Ponerle la IP
  en el `.env` es prolijidad, no un requisito.
- **Las bases escuchan en `127.0.0.1`**: aunque el Security Group quede mal, no se alcanzan
  desde afuera.
- **Docker esquiva `ufw`** (publica puertos con reglas de iptables propias). El firewall real
  es el Security Group.
- **Secretos:** el gateway no arranca sin `INGEST_API_KEY` y la SOC API no arranca sin
  `SOC_JWT_SECRET` (≥ 32 bytes). Las contraseñas `siem_dev_pass` sólo generan un aviso: en AWS
  hay que cambiarlas.
- **`admin` / `admin`** (migración 0006) tiene `must_change_password = FALSE`: el sistema no
  obliga a cambiarla. En AWS se cambia en el primer ingreso (§3.9).
- **Sandbox de la demo:** `SOC_DEMO_SANDBOX_ENABLED=false` por defecto, y en ese estado
  `/admin/demo/seed|reset` responden 404. Se enciende sólo para la demo.
- **Demo remota** (`demo/remota/demo_remota.py`): lee `METRIAGE_*` o flags, toma la hora del
  servidor de la cabecera `Date` (la hora de tu PC no importa) y sólo necesita `httpx`. El
  `ciclo` dura ~37 min, evalúa 86 criterios y firma los veredictos solo.
- **El checkpoint servido** (`models/checkpoints/stgcn-t37s-s11.pt`) está versionado en git,
  sin LFS, y se monta por volumen (`./models`). Llega con el clone y `model-init` lo promueve
  en cada `up`.
- **El build en la EC2 descarga de internet:** imágenes de Docker Hub, torch CPU (~2 GB),
  paquetes de pip y npm, y el plugin APOC que Neo4j baja al arrancar. La salida a internet de
  la EC2 queda abierta (es el default).

---

## 2. Las 5 actividades: de USD 0 a USD 100

**Reglas comunes**

- Empezá cada actividad **desde el widget Explore AWS** (Console Home → clic en el nombre),
  para seguir el recorrido que AWS rastrea.
- AWS no documenta cuánto tarda en marcar *Completed*. **No borres el recurso hasta verlo
  *Completed*** (refrescá cada 15–30 min). Mientras esperás, el recurso consume centavos de
  crédito.
- Si pasaron 24 h y no se acreditó: *Support → Create case → Account and billing*, que es
  gratis en todas las cuentas.

### 2.1 Primero: *Set up a cost budget using AWS Budgets* (USD 20)

**Costo:** USD 0. Los presupuestos sin *actions* no cobran.

**Budget 1, «bolsillo»: lo que pagarías vos**

1. Buscá **Budgets** → *Billing and Cost Management → Budgets → Create budget*.
2. *Budget setup*: **Customize (advanced)** → *Budget types*: **Cost budget** → *Next*.
3. *Budget name*: `metriage-bolsillo`.
4. *Period*: **Monthly** · *Recurring budget* · inicio: mes actual · *Budgeting method*:
   **Fixed** · monto: **5.00**.
5. *Budget scope*: *All AWS services* → *Advanced options*: **Use net unblended costs**
   (el costo después de créditos y descuentos, o sea lo que iría a la tarjeta).
6. *Next* → *Add an alert threshold*:
   - **1** · *Absolute value* · **Actual** → tu email.
   - *Add an alert threshold*: **5** · *Absolute value* · **Actual** → tu email.
   - *Add an alert threshold*: **100** · *% of budgeted amount* · **Forecasted** → tu email.
7. *Next* → *Attach actions*: ninguna → *Next* → **Create budget**.
8. Si llega un email de verificación, confirmalo.

**Budget 2, «créditos»: cuánto crédito consumís**

1. *Create budget* → *Customize (advanced)* → *Cost budget*.
2. Nombre `metriage-creditos` · *Monthly* · *Fixed* · monto **40**.
3. *Budget scope → Filters → Add filter* → **Charge type = Usage**, que cuenta el uso sin
   restarle los créditos.
4. Alertas: **50 %** *Actual*, **80 %** *Actual*, **100 %** *Forecasted*.
5. *Create budget*.

Con Free plan, el Budget 1 no debería dispararse nunca porque la cuenta no puede facturar. Se
vuelve la protección real si pasás al Paid plan. El Budget 2 sirve en los dos casos. El saldo
exacto siempre está en *Billing and Cost Management → Credits*.

**Limpieza:** ninguna; los budgets quedan.

### 2.2 *Launch an instance using EC2* (USD 20)

> Esta instancia **no se borra**: es la que después se agranda para METRIAGE.

1. Región: **US East (N. Virginia)**.
2. *EC2 → Instances → Launch instances*.
3. *Name*: `metriage`.
4. AMI: *Quick Start → Ubuntu →* **Ubuntu Server 24.04 LTS (HVM), SSD Volume Type**,
   arquitectura **64-bit (x86)**. No elijas Arm: una instancia Graviton (`t4g`) no se puede
   pasar a `m7i`/`t3` cambiando el tipo.
5. *Instance type*: **t3.micro** (*Free tier eligible*).
6. *Key pair → Create new key pair*: nombre `metriage-aws` · RSA · `.pem`. Se descarga:
   guardala en `%USERPROFILE%\.ssh\metriage-aws.pem`.
7. *Network settings → Edit*:
   - *Auto-assign public IP*: **Enable**.
   - *Firewall*: **Create security group** · nombre `metriage-sg` · descripción
     `METRIAGE demo`.
   - Regla: **SSH · TCP 22 · Source type: My IP**. El resto de los puertos se agrega en §3.3.
8. *Configure storage*: **30 GiB gp3**. El disco también descuenta crédito: ~USD 2,40/mes, con
   la instancia encendida o apagada.
9. *Advanced details*:
   - *Shutdown behavior*: **Stop**.
   - *Termination protection*: **Enable**.
   - *Credit specification*: **Standard** (en las T3 evita el recargo *Unlimited*).
   - *Metadata version*: IMDSv2 *required* (default).
10. **Launch instance**.
11. Cuando el widget diga *Completed*: *Instance state →* **Stop instance** (no *Terminate*).
    Detenida, sólo cuesta el disco.

- **Si falla por límite de vCPU** (algunas cuentas nuevas lo traen bajo): *Service Quotas →
  Amazon EC2 → «Running On-Demand Standard (A, C, D, H, I, M, R, T, Z) instances» → Request
  increase* a 8.
- **Si no se marca *Completed*** tras lanzarla y esperar: la documentación oficial sólo dice
  que la actividad consiste en lanzar una instancia y aprender a limpiarla, sin aclarar qué
  evento acredita. En ese caso abrí la actividad desde el widget y seguí su recorrido con
  **otra** `t3.micro` descartable, que sí podés terminar.

**Limpieza:** ninguna (se reutiliza). Sólo vigilá que quede **Stopped** hasta §3.

### 2.3 *Use a foundation model in the Amazon Bedrock playground* (USD 20)

**Costo:** fracciones de centavo de crédito.

1. Región us-east-1 → **Amazon Bedrock**.
2. Menú izquierdo: *Playgrounds* (o *Test*) → **Chat / Text playground**.
3. *Select model* → *Amazon* → **Nova Micro** (o Nova Lite). Evitá Anthropic y otros: pueden
   pedir un formulario de caso de uso.
4. Un prompt corto («Decí hola en una línea») → *Run*, una sola vez.
5. Esperá *Completed*.

**No toques nunca** *Provisioned Throughput* (cobra por hora: miles de USD por mes),
*Knowledge Bases* (crea una colección de OpenSearch Serverless que cobra por hora aunque no la
uses), *Agents*, *Custom models / fine-tuning* ni *Batch inference*.

**Limpieza obligatoria:** el playground no deja nada corriendo. Igual verificá:

- *Bedrock → Provisioned Throughput*: vacío.
- *Bedrock → Knowledge Bases*: vacío. Si creaste una por error, borrala y además borrá la
  colección en *Amazon OpenSearch Service → Serverless → Collections*.
- *Bedrock → Settings → Model invocation logging*: desactivado.

### 2.4 *Create a web app using AWS Lambda* (USD 20)

**Costo:** USD 0. Lambda tiene una capa siempre gratuita de 1 M de requests por mes.

1. *Lambda → Create function → Author from scratch*.
2. Nombre `metriage-credito-web` · *Runtime*: Python 3.13 (o el más nuevo) ·
   *Architecture*: x86_64.
3. *Permissions*: **Create a new role with basic Lambda permissions**.
4. *Additional configurations* (o *Advanced settings*) → **Enable function URL** → *Auth
   type*: **NONE**, sólo para abrirla durante la actividad. Si no aparece ahí, después de
   crearla: *Configuration → Function URL → Create function URL*.
5. **Create function**. El código por defecto devuelve «Hello from Lambda!».
6. Abrí la *Function URL* en el navegador una vez.
7. Esperá *Completed*.

**Limpieza obligatoria:**

1. *Lambda → Functions →* seleccioná la función *→ Actions → Delete*. La URL se borra con
   ella.
2. *CloudWatch → Logs → Log groups →* `/aws/lambda/metriage-credito-web` *→ Actions →
   Delete*.
3. *IAM → Roles →* `metriage-credito-web-role-…` *→ Delete*. En *IAM → Policies* (filtro
   *Customer managed*), borrá `AWSLambdaBasicExecutionRole-…` si quedó.

### 2.5 *Create an Aurora or RDS database* (USD 20): la más peligrosa

**Costo mientras exista:** `db.t4g.micro` ~USD 0,016/h más 20 GiB de disco; unas horas cuestan
menos de USD 0,20 de crédito. Las trampas reales son Secrets Manager (USD 0,40/mes por
secreto), los snapshots retenidos, las versiones con *Extended Support*, Multi-AZ y Aurora.

1. *Aurora and RDS → Databases → Create database*.
2. *Creation method*: **Standard create**. No uses *Easy create*: elige opciones por vos.
3. *Engine*: **PostgreSQL** (no Aurora). Versión: la que viene por defecto. Nunca una vieja
   con *Extended Support*, que cobra aparte.
4. *Templates*: **Free tier**. Si no aparece, elegí *Dev/Test* y ajustá a mano lo que sigue.
5. *Availability*: **Single-AZ DB instance deployment**.
6. *Settings*: identificador `metriage-credito-rds` · usuario `postgres` · **Credentials
   management: Self managed** (no *Managed in AWS Secrets Manager*) · contraseña descartable.
7. *Instance configuration*: *Burstable classes* → **db.t4g.micro** (o `db.t3.micro`).
8. *Storage*: gp2/gp3 · **20 GiB** · *Additional storage configuration →* **desmarcá *Enable
   storage autoscaling***.
9. *Connectivity*: *Don't connect to an EC2 compute resource* · **Public access: No** · *VPC
   security group*: default.
10. *Monitoring*: *Database Insights* **Standard** (gratis) · **desmarcá *Enhanced
    Monitoring*** · *Performance Insights* apagado si aparece.
11. *Additional configuration*:
    - *Backup*: **desmarcá *Enable automated backups*** (o *retention* = 0 días).
    - **Desmarcá *Enable deletion protection***.
12. Revisá el panel *Estimated monthly costs* → **Create database**. Si aparece un popup de
    *add-ons*, cerralo.
13. Esperá *Status = Available* (5–15 min) y *Completed* en el widget.

**Limpieza obligatoria (apenas se acredite):**

1. *Databases →* `metriage-credito-rds` *→ Actions → Delete*.
2. **Desmarcá *Create final snapshot***.
3. **Desmarcá *Retain automated backups***.
4. Marcá la casilla de confirmación (avisa que se pierden los backups y el *point-in-time
   recovery*), escribí `delete me` → *Delete*.
5. A los ~10 min, verificá que estén vacíos:
   - *Databases*.
   - *Snapshots → Manual* y *System*.
   - *Automated backups → Retained*.
   - *Secrets Manager*: ningún secreto `rds!db-…`. Si se creó, *Actions → Delete secret*
     con la espera mínima (7 días).
   - El *subnet group* y el SG *default* no cuestan; pueden quedar.

### 2.6 Cierre de las actividades

- *Billing and Cost Management → Credits*: USD 100 ganados (más los 100 del alta, si están).
- *Billing and Cost Management* (inicio): **fecha de fin del Free plan** (6 meses desde el
  alta). Anotala: pasada esa fecha sin pasar a Paid, la cuenta se cierra.
- *EC2 → Global View*: la única instancia es `metriage`, en estado *Stopped*.
- 24 h después, en *Billing → Bills* por servicio: Bedrock, Lambda y RDS en centavos, y nada
  más.

---

## 3. Preparación y despliegue de METRIAGE en EC2

### 3.1 Agrandar la instancia

**Camino A (Free plan, recomendado)**

1. *EC2 → Instances →* `metriage`. Si está corriendo: *Instance state → Stop instance* →
   esperá **Stopped**.
2. *Actions → Instance settings → Change instance type →* **`m7i-flex.large`** → *Apply*.
3. *Instance state →* **Start instance**. Anotá la *Public IPv4 address* nueva.

**Camino B (Paid plan, 16 GiB)**

1. Con los dos budgets de §2.1 ya creados: *Billing →* [**Upgrade plan**](https://console.aws.amazon.com/billing/home?#/freetier/upgrade)
   → *Upgrade account*. Es irreversible; el crédito se sigue usando primero (vale 12 meses
   desde el alta).
2. *Stop* → *Change instance type →* **`t3.xlarge`** (o `t3.large`).
3. *Actions → Instance settings →* **Change credit specification** → desmarcá *Unlimited*
   (queda *Standard*). Así una T3 sin créditos de CPU se frena en vez de cobrar USD 0,05 por
   cada vCPU-hora extra.
4. *Start*.

### 3.2 Cuánto rinde el crédito y el protocolo de apagado

Cálculo con USD 100, contando la IPv4 pública (USD 0,005/h) y el disco de 30 GiB
(USD 2,40/mes, también apagada):

| Instancia | USD/h total | Horas encendida (sin disco) | Horas descontando 3 meses de disco | Sesión de 3 h | Si queda encendida 24/7 |
|---|---|---|---|---|---|
| `m7i-flex.large` | 0,1008 | ~990 h | **~920 h** | USD 0,30 | ~USD 76/mes: el crédito dura ~5,5 semanas |
| `t3.large` | 0,0882 | ~1.130 h | ~1.050 h | USD 0,26 | ~USD 67/mes |
| `t3.xlarge` | 0,1714 | ~580 h | **~540 h** | USD 0,51 | ~USD 128/mes: el crédito dura ~3,5 semanas |

Con los USD 100 del alta, las horas se duplican. Un uso realista (dos sesiones de 3 h por
semana durante 8 semanas) en el camino A consume ~USD 10 en total.

**Protocolo:**

- **Al terminar, siempre *Stop*, nunca *Terminate*.** Con *Termination protection*
  habilitada, *Terminate* falla aunque te equivoques de botón.
- **Red de seguridad al empezar cada sesión:** `sudo shutdown -h +240`. La instancia se apaga
  sola a las 4 h y, con *Shutdown behavior = Stop*, queda detenida (no terminada). Para
  cancelarlo: `sudo shutdown -c`.
- **IPv4 pública:**
  - La autoasignada cuesta USD 0,005/h sólo mientras la instancia corre. Al hacer *Stop* se
    libera (USD 0) y al hacer *Start* cambia.
  - Una **Elastic IP** cuesta lo mismo encendida y **también apagada** (~USD 3,60/mes). Sólo
    se justifica si querés una URL fija para la defensa: asignala unos días antes y liberala
    después (*Elastic IPs → Disassociate → Release*).
  - Como el frontend usa `/api` relativo, una IP cambiante no rompe nada: cambiás la URL que
    abrís y las variables de la demo.
- **Lo que cuesta apagada:** el disco (~USD 2,40/mes) y una Elastic IP, si la tuvieras.

### 3.3 Security Group (mínimo privilegio)

*EC2 → Security Groups →* `metriage-sg` *→ Inbound rules → Edit inbound rules*:

| Tipo | Puerto | Origen | Descripción |
|---|---|---|---|
| SSH | 22 | My IP | Administración |
| Custom TCP | 5173 | My IP | Frontend METRIAGE (nginx) |
| Custom TCP | 8000 | My IP | Ingest Gateway (demo remota, `X-Ingest-Key`) |
| Custom TCP | 8001 | My IP | SOC API (demo remota, JWT) |

- **Sin reglas** para 5432, 7474, 7687, 8123, 9000, 6379 ni 162/udp. El compose publica las
  bases en `127.0.0.1` (y el colector SNMP no se levanta), así que ni con un error en el SG se
  alcanzan.
- Reglas de salida: dejá la que viene por defecto.
- El 8001 no lo usa el navegador (el frontend pasa por nginx en el 5173 → `/api`). Lo
  necesita sólo el script de la demo.
- **My IP** es la IP pública de tu conexión de ese momento. **El día de la defensa, desde otra
  red, hay que editar las 4 reglas** y volver a elegir *My IP*. Si la red de la facultad sale
  por varias IPs, usá el túnel SSH de §3.12, que sólo necesita el 22.
- **Va por HTTP plano:** la clave de ingesta, el JWT y la contraseña viajan sin cifrar entre
  tu PC y AWS. El SG limita quién llega, no quién mira en el camino. Para ensayar alcanza;
  para la defensa conviene el túnel SSH (§3.12).

### 3.4 Conectarse por SSH desde Windows (PowerShell)

```powershell
# una sola vez: OpenSSH rechaza una clave que otros usuarios pueden leer
icacls "$HOME\.ssh\metriage-aws.pem" /inheritance:r
icacls "$HOME\.ssh\metriage-aws.pem" /grant:r "${env:USERNAME}:(R)"

$IP = "<IP_PUBLICA_EC2>"
ssh -i "$HOME\.ssh\metriage-aws.pem" ubuntu@$IP
```

### 3.5 Preparar Ubuntu: swap, Docker y rotación de logs

En la EC2:

```bash
sudo apt-get update && sudo apt-get -y upgrade

# --- swap de 8 GiB ---
sudo fallocate -l 8G /swapfile
sudo chmod 600 /swapfile
sudo mkswap /swapfile
sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
echo 'vm.swappiness=10' | sudo tee /etc/sysctl.d/99-swappiness.conf
sudo sysctl --system
free -h

# --- Docker Engine + plugin Compose (repositorio oficial de Docker) ---
sudo apt-get install -y ca-certificates curl git
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}") stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

# --- rotación de logs de los contenedores (el disco es de 30 GiB) ---
echo '{"log-driver":"json-file","log-opts":{"max-size":"10m","max-file":"3"}}' \
  | sudo tee /etc/docker/daemon.json
sudo systemctl enable docker
sudo systemctl restart docker

sudo usermod -aG docker ubuntu
exit   # volvé a entrar por SSH para que tome el grupo docker
```

Al volver a entrar: `docker version && docker compose version`.

El swap ocupa 8 de los 30 GiB del disco, así que el margen es chico: después de cada build
hay que limpiar la caché (§3.8, «Limpieza obligatoria después de cada build»).

### 3.6 Traer el proyecto

**Opción 1: `git clone`** (repo público, o privado con un token):

```bash
git clone --depth 1 https://github.com/Maxmart27/METRIAGE_SIEM_2026.git
cd METRIAGE_SIEM_2026
```

Si el repo es privado: en GitHub, *Settings → Developer settings → Fine-grained tokens*, con
acceso sólo a este repo, *Contents: Read-only* y vencimiento de 30 días. Pegalo como
contraseña cuando git la pida y no lo guardes en la instancia.

**Opción 2: copiarlo desde tu PC** (sin token; empaqueta lo commiteado en `main`, sin `.env`):

```powershell
cd C:\ruta\a\METRIAGE_SIEM_2026
git -c core.autocrlf=false archive --format=tar.gz -o "$env:TEMP\metriage.tar.gz" main
scp -i "$HOME\.ssh\metriage-aws.pem" "$env:TEMP\metriage.tar.gz" "ubuntu@${IP}:~"
```

```bash
mkdir -p ~/METRIAGE_SIEM_2026 && tar -xzf ~/metriage.tar.gz -C ~/METRIAGE_SIEM_2026
cd ~/METRIAGE_SIEM_2026
```

`git archive` toma lo commiteado en `main`, no los cambios sin commitear. En los dos casos,
verificá el checkpoint: `ls -la models/checkpoints/stgcn-t37s-s11.pt`.

**No copies tu `.env` local:** tiene las claves de desarrollo. En AWS se genera uno nuevo.

### 3.7 `.env` de despliegue: secretos nuevos, generados en la instancia

```bash
cd ~/METRIAGE_SIEM_2026
cp .env.example .env
chmod 600 .env

# hexadecimal a propósito: nunca empieza con «-», que cypher-shell leería como una opción
gen() { python3 -c "import secrets; print(secrets.token_hex($1))"; }
put() { sed -i "s|^$1=.*|$1=$2|" .env; }

TOKEN=$(curl -sX PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 60")
IP=$(curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4)

NEO=$(gen 16)
put SOC_JWT_SECRET "$(gen 32)"           # 64 caracteres (la API exige ≥ 32 bytes)
put INGEST_API_KEY "$(gen 24)"
put CLICKHOUSE_PASSWORD "$(gen 16)"
put NEO4J_PASSWORD "$NEO"
put NEO4J_AUTH "neo4j/$NEO"              # tiene que coincidir con NEO4J_PASSWORD
put POSTGRES_PASSWORD "$(gen 16)"
put REDIS_PASSWORD "$(gen 16)"
put CLICKHOUSE_INGEST_PASSWORD "$(gen 16)"
put CLICKHOUSE_READER_PASSWORD "$(gen 16)"
put POSTGRES_APP_PASSWORD "$(gen 16)"
put SOC_DEMO_SANDBOX_ENABLED true
put FRONTEND_ORIGIN "http://$IP:5173"
put REDIS_MAXMEMORY 512mb               # techo de la cola en el camino A (8 GiB); en el B, el default (1gb)

grep -E '^(SOC_JWT_SECRET|INGEST_API_KEY|NEO4J_AUTH|SOC_DEMO_SANDBOX_ENABLED|FRONTEND_ORIGIN|SOC_ALLOW_HEADER_AUTH|API_DOCS_ENABLED)=' .env
```

Tienen que quedar `SOC_ALLOW_HEADER_AUTH=false` y `API_DOCS_ENABLED=false` (los defaults).
Generá el `.env` **antes del primer `up`**: las contraseñas de las bases se fijan al crear
los volúmenes. Cambiarlas después exige recrearlos (`docker compose down -v`, que borra los
datos).

### 3.8 Build y arranque

```bash
cd ~/METRIAGE_SIEM_2026
docker compose --profile web build     # 1ª vez: 15–30 min (torch CPU, npm)
docker builder prune -af               # OBLIGATORIO tras cada build: ver abajo
docker compose --profile web up -d
docker compose ps -a
```

Estado esperado:

- `clickhouse`, `neo4j`, `redis`, `postgres`: *healthy*. Neo4j y PostgreSQL pueden tardar
  1–3 min.
- `clickhouse-init`, `neo4j-init`, `postgres-init`: *Exited (0)*.
- `model-init`: *Exited (0)*, con `stgcn-t37s-s11` promovido (`docker compose logs model-init`).
- `ingest-gateway`, `soc-api`, `workers`, `inference` y `xai-nlg`: *Up (healthy)*. Mientras
  corre su `start_period` figuran *health: starting*: hasta 3 min `soc-api` y 4 min
  `workers`, porque esperan a sus bases.
- `graph-maintenance` y `frontend`: *Up* (no tienen healthcheck). `frontend` arranca recién
  con `soc-api` *healthy*.

Chequeos en la EC2:

```bash
curl -s localhost:8000/health; echo
curl -s localhost:8001/health; echo
sudo ss -tlnp | grep -E ':(5432|6379|7474|7687|8123|9000)\b'   # todas en 127.0.0.1
docker stats --no-stream
free -h; df -h /
```

El aviso `sandbox de demo HABILITADO` en el log de `soc-api` es esperado.

#### Limpieza obligatoria después de cada build

El build deja una **caché de unos 5 GB** (capas de pip, torch y npm) que sólo sirve para
acelerar el build siguiente. En un disco de 30 GiB con 8 de swap, eso es lo que separa el
margen cómodo del disco lleno. Medido en el primer despliegue (26-oct-2026):

| | Antes de limpiar | Después de `docker builder prune -af` |
|---|---|---|
| Caché de build | 5,04 GB | 0 |
| Disco usado | 22 GB (77 %) | 18 GB (64 %) |
| Disco libre | 6,5 GB | 11 GB |

Corré la limpieza **cada vez que hagas `docker compose --profile web build`**, también cuando
reconstruyas después de traer código nuevo:

```bash
docker system df             # «Build Cache» muestra cuánto se puede recuperar
docker builder prune -af     # borra sólo la caché de build: no toca imágenes, contenedores ni volúmenes
df -h /
```

La contra: el build siguiente arranca sin caché y vuelve a bajar torch y los paquetes de npm
(unos minutos más).

Lo demás que lista `docker system df` **no se toca**:

| Tipo | Por qué se queda |
|---|---|
| Images (~6,6 GB) | Son las de los servicios en uso; `RECLAIMABLE` da 0 B |
| Containers inactivos | Son los de inicialización (`clickhouse-init`, `neo4j-init`, `postgres-init`, `model-init`): terminan solos y vuelven a correr en cada `up` |
| Local Volumes | Son los datos de las bases |

**Nunca** corras `docker system prune -a --volumes` ni `docker volume prune`: borran los
volúmenes, es decir ClickHouse, Neo4j, PostgreSQL y el estado de Drain3.

Después de la limpieza, el disco sólo crece por los volúmenes (los eventos de cada `ciclo`,
que vencen por TTL) y por los logs, que tienen tope (10 MB × 3 por contenedor, §3.5). Lo único
que vuelve a sumar varios GB de golpe es otro build.

### 3.9 Primer ingreso: cambiar la clave de `admin`

1. En el navegador: `http://<IP_PUBLICA_EC2>:5173` → `admin` / `admin`.
2. **Cambiala en el acto:** menú de usuario (barra superior) → **Cambiar mi contraseña**. La
   credencial `admin`/`admin` está publicada en la migración 0006 y el sistema no obliga a
   cambiarla.

### 3.10 Demo remota desde tu PC

Variables (la clave de ingesta se lee de la EC2, sin copiarla a ningún archivo):

```powershell
$IP  = "<IP_PUBLICA_EC2>" # La IP cambia cada vez que levantes el EC2
$KEY = ssh -i "$HOME\.ssh\metriage-aws.pem" ubuntu@$IP "grep '^INGEST_API_KEY=' ~/METRIAGE_SIEM_2026/.env | cut -d= -f2-"
$env:METRIAGE_INGEST_URL = "http://${IP}:8000"
$env:METRIAGE_SOC_URL    = "http://${IP}:8001"
$env:METRIAGE_INGEST_KEY = $KEY
$env:METRIAGE_USER       = "admin"
# Sin METRIAGE_PASSWORD el script pide la contraseña (y no queda en el historial)
cd C:\ruta\a\METRIAGE_SIEM_2026
```

**a) Con Python en la PC:**

```powershell
python -m pip install "httpx>=0.27"
python demo\remota\demo_remota.py --escena preflight
python demo\remota\demo_remota.py --escena ciclo --reporte-json "$env:TEMP\reporte-aws.json"
```

**b) Sin dependencias en la PC (con Docker):**

```powershell
docker run --rm -it `
  -e METRIAGE_INGEST_URL -e METRIAGE_SOC_URL -e METRIAGE_INGEST_KEY -e METRIAGE_USER `
  -v "${PWD}\demo\remota:/demo:ro" -v "${env:TEMP}:/out" `
  python:3.11-slim sh -c "pip install -q 'httpx>=0.27' && python /demo/demo_remota.py --escena preflight"
# para el ensayo completo: --escena ciclo --reporte-json /out/reporte-aws.json
```

**Escenas:**

| Escena | Qué hace |
|---|---|
| `preflight` | Salud de las dos APIs, login, ventana, umbral, motor y sandbox. Tiene que salir con 0 |
| `ciclo` | Todo de un tirón (~37 min, 86 criterios, veredictos automáticos). Mirá *Incidentes* en el frontend mientras corre |
| `reset --esperar-ventana` → `seed` → `p3` → `replay --pilar p3` | En vivo: el analista resuelve en el frontend |
| `reset` | Deja limpio el namespace `demo` |

Cada escena, cómo generar alertas de un solo pilar, la limpieza de alertas y backbone, y el
guion para la defensa están en **§4**.

**Códigos de salida:** 0 todo cumplido · 1 algún criterio sin cumplir · 2 problema de entorno
(no responde, credenciales, sandbox apagado) · 130 interrumpido.

**Si algo falla:**

- *Timeout al conectar*: cambió tu IP (editá *My IP* en el SG) o la instancia se reinició con
  una IP nueva.
- *401 en la ingesta*: la clave se copió mal.
- *503 «cola no disponible» en la ingesta*: Redis no responde o llegó a `REDIS_MAXMEMORY`.
  No entró ningún evento del lote, así que reenviarlo no duplica. Mirá si el worker confirma
  (`docker compose logs workers`) y la memoria de Redis
  (`docker compose exec redis sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli INFO memory'`).
- *Un servicio `unhealthy`*: su bucle no late. El worker se reinicia solo; para `inference` o
  `xai-nlg`, `docker compose logs <servicio>` y, si sigue trabado,
  `docker compose restart <servicio>`.
- *404 en `/admin/demo/*`*: `SOC_DEMO_SANDBOX_ENABLED` no está en `true` → editá el `.env` y
  corré `docker compose up -d soc-api`.
- *Login bloqueado*: tras 10 fallos la cuenta queda bloqueada 30 min, aunque después pongas
  la clave correcta.
- *Las alertas no llegan en el `ciclo`*: `docker compose logs inference xai-nlg` y
  `docker stats`. Si el swap está muy usado, a la instancia le falta memoria (camino B).

### 3.11 Inicio y cierre de cada sesión

**Al empezar:**

1. Consola → *Start instance* → anotá la IP nueva.
2. Si cambió tu IP: editá *My IP* en las 4 reglas del SG.
3. En la EC2:
   ```bash
   sudo shutdown -h +240
   cd ~/METRIAGE_SIEM_2026
   sed -i 's|^SOC_DEMO_SANDBOX_ENABLED=.*|SOC_DEMO_SANDBOX_ENABLED=true|' .env
   docker compose --profile web up -d
   ```
   Los servicios ya se relanzan solos (`restart: unless-stopped`). El `up -d` además vuelve a
   correr las inicializaciones y `model-init`, y aplica el `.env`.
4. En la PC, actualizá `$IP` y las variables de §3.10.

**Al terminar:**

```powershell
python demo\remota\demo_remota.py --escena reset    # opcional: namespace demo limpio
```

```bash
cd ~/METRIAGE_SIEM_2026
sed -i 's|^SOC_DEMO_SANDBOX_ENABLED=.*|SOC_DEMO_SANDBOX_ENABLED=false|' .env
docker compose up -d soc-api
sudo shutdown -h now        # con Shutdown behavior = Stop queda detenida, no terminada
```

Confirmá en la consola que la instancia diga **Stopped**.

### 3.12 Alternativa más segura: túnel SSH (sólo el puerto 22 abierto)

```powershell
ssh -i "$HOME\.ssh\metriage-aws.pem" -N `
  -L 15173:localhost:5173 -L 18000:localhost:8000 -L 18001:localhost:8001 ubuntu@$IP
```

Con el túnel abierto: frontend en `http://localhost:15173` y demo con
`METRIAGE_INGEST_URL=http://localhost:18000` y `METRIAGE_SOC_URL=http://localhost:18001`. Todo
viaja cifrado por SSH y podés quitar del SG las reglas 5173, 8000 y 8001. Los puertos locales
15173/18000/18001 evitan chocar con tu stack local.

---

## 4. Presentación: un pilar por vez, limpieza y recuperación

Todo se corre desde la terminal PowerShell de la PC, con las variables de §3.10 cargadas.

### 4.1 Un atajo para no tipear la ruta

```powershell
# Python en la PC
function demo { python C:\ruta\a\METRIAGE_SIEM_2026\demo\remota\demo_remota.py @args }

# o, sin dependencias en la PC (reinstala httpx en cada llamada: ~5 s más)
function demo {
  docker run --rm -it -e METRIAGE_INGEST_URL -e METRIAGE_SOC_URL -e METRIAGE_INGEST_KEY -e METRIAGE_USER `
    -v "C:\ruta\a\METRIAGE_SIEM_2026\demo\remota:/demo:ro" python:3.11-slim `
    sh -c "pip install -q 'httpx>=0.27' && python /demo/demo_remota.py $args"
}

demo --escena preflight
```

La función dura lo que dura la ventana de PowerShell, igual que las variables. Todos los
ejemplos de esta sección usan `demo`.

### 4.2 Tres reglas que explican todo lo demás

1. **Una escena por ventana de inferencia.** La inferencia corre cada 60 s y mira los
   últimos 5 min. Si inyectás un pilar mientras el anterior sigue en la ventana, comparten el
   z-score entre nodos y el caso más chico se hunde. Entre el último envío de una escena y la
   inyección de la siguiente tienen que pasar **~5 min 15 s**. El `ciclo` hace esa pausa solo;
   con escenas sueltas la controlás vos. La excepción es el `replay` de un pilar, que puede ir
   apenas firmás sus dos veredictos (así lo hace el `ciclo`).
2. **Un veredicto cambia el grafo, así que el mismo caso no se puede repetir sin limpiar.**
   - El falso positivo pasa sus relaciones al backbone (`[:MANTIENE_AUTORIZADO]`) y deja de
     ser novedad.
   - La amenaza marca las suyas como `[:CONFIRMADO_MALICIOSO]` y la próxima vez vuelve
     escalada.
   - Para repetir un pilar desde cero: `reset --esperar-ventana` y `seed` (§4.5).
3. **Sin `seed` no hay backbone.** Las 100 relaciones `[:VALIDADO]` son lo «normal» contra lo
   que se mide la novedad. Sin ellas todo es nuevo y alerta cualquier activo. Después de cada
   `reset` va siempre un `seed`.

### 4.3 Las escenas

| Escena | Pilar · arista | Falso positivo | Amenaza | Duración |
|---|---|---|---|---|
| `p1` | Identidad · `[:AUTENTICO_EN]` | `u.soporte`: ronda de Mesa de Ayuda en 6 puestos | `u.corp016`: fallos y después éxito en 6 servidores de negocio (T1078) | ~1–2 min hasta las 2 alertas |
| `p2` | Endpoints · `[:EJECUTO]` | `WS-ADMIN-01`: agente de inventario nuevo | `WS-CORP-017`: mimikatz, psexec, procdump, rclone (T1204) | ~1–2 min |
| `p3` | Red · `[:CONECTO]` | `SRV-BACKUP-02`: 9 conexiones SMB que nunca existieron | `WS-CONTA-014`: barrido SMB y RDP a tesorería y ERP (T1021.002, T1021.001, T1046) | **~8 min: dos ventanas** (FP, pausa, amenaza) |
| `p4-web` | Aplicaciones · `[:PIDIO]` | `SRV-REPORTES-01`: estrena la API v2 | `WS-CORP-012`: `/admin/export`, `/rrhh/export`, `/api/v1/dump`… (T1213) | ~1–2 min |
| `p4-db` | Bases de datos · `[:CONSULTO]` | `SRV-ETL-01`: 6 tablas contables (cierre) | `svc_bi`: salarios, legajos, pagos, tarjetas… (T1213.006) | ~1–2 min |

Antes de inyectar, cada escena imprime la ficha del presentador: **[Negocio]**,
**[Telemetría]**, **[Observá]** y **[Veredicto]**. Cuando aparece cada alerta, la narra. Al
final muestra su propia tabla PASA/FALLA.

Las escenas de apoyo:

| Escena | Qué hace | Requisito |
|---|---|---|
| `reset` | Limpia el namespace `demo` (§4.5) | Sandbox encendido |
| `seed` | Siembra 79 activos con ficha (rol, criticidad, dueño) y 100 relaciones `[:VALIDADO]` | Después de cada `reset` |
| `baseline` | Tráfico normal de los cuatro pilares (el «Acto 0») | Opcional: cada pilar ya mezcla tráfico normal |
| `replay --pilar pX` | El mismo tráfico del pilar: el FP no vuelve y la amenaza vuelve escalada | Los dos veredictos de ese pilar firmados |
| `supresion` | `SRV-REPORTES-01` hace el cierre de mes con 5× el volumen y sin pares nuevos; la regla determinista la cierra | El FP de `p4-web` resuelto, y `p4-web` y su replay fuera de la ventana (~5 min 15 s) |

Una escena siempre inyecta los dos casos de su pilar, el falso positivo y la amenaza: no se
puede pedir sólo uno.

### 4.4 Generar alertas de un solo pilar

Receta completa, con `p1` como ejemplo:

```powershell
demo --escena reset --esperar-ventana   # escenario virgen; espera hasta ~5 min si hubo tráfico reciente
demo --escena seed                      # topología + 100 relaciones validadas
demo --escena p1                        # inyecta el FP y la amenaza de identidad y espera las 2 alertas
demo --escena replay --pilar p1         # mismo tráfico tras los veredictos
```

**Firmar los veredictos.** Con `demo --escena p1`, el script espera a que el analista
resuelva. Imprime `resolvé INC-000X en el frontend como «Falso positivo»` y espera hasta
15 min por alerta (`--espera-manual` lo cambia). En el frontend: *Incidentes* → clic en el
incidente → **IA Análisis** → panel de resolución → *Falso positivo* o *Amenaza confirmada*,
con una nota. El script detecta el veredicto y sigue solo.

| Variante | Cómo |
|---|---|
| Que firme el script, dejando tiempo para mostrarla | `demo --escena p1 --veredictos auto --pausa-veredicto 30` |
| Sólo mostrar las alertas, sin resolver | Corré la escena y cortá con Ctrl+C cuando pida el veredicto: las alertas quedan abiertas. Antes de repetir ese pilar hacé `reset --esperar-ventana` + `seed` |
| Otro pilar a continuación, sin limpiar | Esperá ~5 min 15 s desde el último envío (replay incluido) y corré `demo --escena p2`. Los casos no comparten activos, así que no hace falta reset |
| Repetir el mismo pilar | `reset --esperar-ventana` + `seed` + `pX` |
| Mostrar la regla de supresión | `p4-web` → resolver → `replay --pilar p4-web` → esperar ~5 min 15 s → `supresion`. En *Incidentes*, tildá **«Ver cerradas por regla determinista de supresión»**: la alerta aparece cerrada, con el motivo y el incidente del FP que la originó |

### 4.5 Limpieza de alertas y del backbone

`demo --escena reset` borra **sólo** lo que pertenece al namespace `demo`. Nunca toca IPs ni
otros namespaces:

| Base | Qué borra |
|---|---|
| Neo4j | Los nodos `tipo:demo:*` con **todas** sus aristas: las `[:VALIDADO]` sembradas, la actividad, las `[:MANTIENE_AUTORIZADO]` (FP graduados) y las `[:CONFIRMADO_MALICIOSO]` |
| PostgreSQL | Las alertas del namespace (con sus resoluciones y explicaciones) y las fichas de activos y conexiones |
| ClickHouse | **Nada.** Los eventos están sellados en la cadena de custodia: salen solos de la ventana de inferencia (`window_clear_at`) y vencen por TTL |
| `audit_log` | **Nunca.** Queda el asiento `demo.reset` con el resumen de lo borrado |

Opciones:

- `--esperar-ventana`: espera a que los eventos de la corrida anterior salgan de la ventana
  (como mucho ~5 min). **Usalo siempre que vayas a correr algo después.** Sin esa espera, la
  inferencia vuelve a puntuar esos eventos contra un grafo vacío y aparecen alertas que nadie
  anunció.
- `--dry-run`: sólo cuenta lo que borraría.

Después del reset, el backbone del escenario queda vacío: **siempre `seed` a continuación**
(regla 3 de §4.2). Si responde **409**, una preservación legal cita algo del namespace: hay
que liberarla primero en *Configuración → Custodia*.

**No limpies nunca con Docker en medio de una presentación.** `docker compose down -v` borra
los volúmenes completos: usuarios, auditoría y la contraseña nueva de `admin`, que vuelve a
`admin`/`admin`.

La franja roja **«El backbone vivo está vacío»** no tiene relación con esto. Mira el tráfico
real (sin namespace), y en esta instalación no hay. El reset no la cambia; no abras el
período de observación durante la demo.

### 4.6 Recuperarse en vivo

| Qué pasó | Qué hacer |
|---|---|
| Firmaste el veredicto equivocado | En el panel de resolución, **Revertir veredicto** (admin o lead) deshace la consecuencia en el grafo; después firmá el correcto. Si el script ya siguió y anotó el criterio como fallido, para dejarlo prolijo: `reset --esperar-ventana` + `seed` + el pilar de nuevo |
| Repetís un pilar y el script espera hasta el timeout | La alerta anterior del mismo activo seguía abierta y **absorbió** la reobservación: la deduplicación suma `occurrences` en vez de crear otra. Resolvela, o `reset --esperar-ventana` + `seed` |
| Repetís un pilar ya resuelto y no alerta nada | Sus relaciones ya son backbone: `reset --esperar-ventana` + `seed` |
| Aparece una alerta que no anunciaste | Es un colateral o un falso positivo del modelo. Resolvela como FP: es otra demostración del bucle |
| No llega ninguna alerta en 240 s | El script diagnostica la causa. En la EC2: `docker compose logs --tail 40 inference xai-nlg` |
| Cortaste con Ctrl+C | Sale con código 130. Lo inyectado sigue en la ventana ~5 min: esperá antes de la próxima escena |

### 4.7 Guion sugerido para la defensa en AWS

**Antes de entrar (al menos 20 min antes):**

1. *Start instance*. Si estás en la red de la facultad, poné *My IP* en las 4 reglas del SG
   (o abrí el túnel de §3.12).
2. En la EC2: `sudo shutdown -h +240`, sandbox en `true` y
   `docker compose --profile web up -d` (§3.11).
3. En la PC: las variables de §3.10, la función `demo` (§4.1) y `demo --escena preflight`,
   que tiene que salir con 0.
4. `demo --escena reset --esperar-ventana`, `demo --escena seed` y `demo --escena baseline`.
5. El frontend abierto en *Incidentes*, con la sesión de `admin` iniciada.

**En vivo:**

| Acto | Comando | Tiempo | Qué mostrar |
|---|---|---|---|
| 1 | `demo --escena p1` | ~2 min + resolución | La bandeja que se llena sola → **Grafo** (relaciones nuevas en rosa punteado) → **IA Análisis** (GNNExplainer, Integrated Gradients y la justificación). Resolvé `u.soporte` como FP y `u.corp016` como amenaza |
| 2 | `demo --escena replay --pilar p1` | ~1–2 min | `u.soporte` no vuelve. `u.corp016` vuelve **critical** con `▲ criticidad escalada por veredicto previo` |
| — | pausa de ~5 min | | Preguntas, o recorrer el grafo y el XAI |
| 3 | `demo --escena p4-web` | ~2 min + resolución | Otro pilar con el mismo grafo y el mismo modelo. Resolvé `SRV-REPORTES-01` como FP y `WS-CORP-012` como amenaza |
| 4 | `demo --escena replay --pilar p4-web`, ~5 min de pausa, `demo --escena supresion` | ~8 min | La regla determinista cierra la alerta sin entrar a la bandeja: tildá «Ver cerradas por regla determinista de supresión» |

`p3` (movimiento lateral) es el caso más vistoso, pero ocupa dos ventanas (~8 min). Usalo en
lugar de `p1` si tenés tiempo.

**Al salir:** `demo --escena reset`, el sandbox en `false` y *Stop* (§3.11).

---

## 5. Diagnóstico de ajustes al código (pre-Fase 2)

**Ningún archivo bloquea el despliegue.** Con el `.env` de §3.7, el stack funciona en EC2 sin
tocar el código. Estas son todas las referencias a `localhost` / `127.0.0.1` fuera de los
tests:

| Archivo | Qué asume | ¿Bloquea en AWS? | Ajuste |
|---|---|---|---|
| `services/common/config.py:294` | `frontend_origin = "http://localhost:5173"` (CORS) | No: el frontend usa el mismo origen | Ninguno en código; lo fija el `.env` |
| `.env.example:242` | `FRONTEND_ORIGIN=http://localhost:5173` | No | Aclarar en el comentario que sólo rige entre orígenes distintos |
| `frontend/vite.config.ts:19` | proxy de dev a `localhost:8001` | No: sólo `npm run dev` | Ninguno |
| `frontend/src/api/client.ts:9` | `BASE = "/api"` relativo | No: es lo que tolera la IP cambiante | No definir `VITE_SOC_API_URL` en el build |
| `docker-compose.yml:33-34, 80-81, 131, 151` | bases en `127.0.0.1` | No: es lo deseado | Ninguno |
| `docker-compose.yml` (8000, 8001, 5173) | publicados en `0.0.0.0` | No: filtra el SG | Ninguno |
| `frontend/nginx.conf:88` | `resolver 127.0.0.11` | No: es el DNS interno de Docker | Ninguno |

**Mejoras opcionales para la Fase 2** (ninguna toca `services/`):

1. `deploy/aws/preparar_host.sh`: automatiza §3.5 (swap, Docker y rotación de logs).
2. `deploy/aws/generar_env.sh`: automatiza §3.7. Los secretos se generan en la instancia y nada
   secreto entra al repo.
3. `docker-compose.aws.yml` (override, sólo para el camino A): topes de memoria para Neo4j
   (heap y page cache) y ClickHouse, pensados para 8 GiB. Sin configurar, Neo4j dimensiona
   su memoria como fracción de la RAM total, sin saber que comparte la máquina con ClickHouse
   y con dos procesos de torch.
4. `.env.example`: aclarar el alcance de `FRONTEND_ORIGIN`.
5. Un puntero a esta guía desde `README.md` («Demo remota»).
