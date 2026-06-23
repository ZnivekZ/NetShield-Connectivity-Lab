# Guía completa de despliegue real de NetShield Connectivity Lab

> Este archivo nació como nota de la integración pendiente con IA. Ahora también contiene la guía operativa de despliegue real. La sección original de IA se conserva al final.

## 1. Objetivo y alcance

Esta guía explica desde cero cómo instalar y operar el proyecto con Docker Compose, servicios reales y datos no simulados. Cubre la preparación del servidor, secretos, conectividad, despliegue, TLS, validación, actualización, rollback y diagnóstico.

El proyecto es un monitor de conectividad. No instala MikroTik, Wazuh, CrowdSec, GLPI, Suricata ni Telegram: esas herramientas deben existir previamente y aceptar conexiones desde el servidor de NetShield.

## 2. Advertencias antes de producción

El código actual funciona como laboratorio y monitor interno, pero no debe exponerse directamente a Internet sin resolver estos puntos:

1. No hay inicio de sesión, RBAC ni rate limiting.
2. Los endpoints de comprobación y OpenAPI no requieren autenticación.
3. El historial vive en memoria y se pierde al reiniciar.
4. Wazuh usa `verify=False`; actualmente no valida el certificado TLS.
5. MikroTik usa RouterOS API en texto claro por 8728. Debe viajar por VLAN de gestión, VPN o red privada, o adaptarse a API-SSL.
6. `GLPI_VERIFY_SSL=false` sólo es aceptable en laboratorio.
7. El Compose base publica `3000` y `8000` en todas las interfaces y selecciona `.env.mock` de manera predeterminada.
8. Docker ejecuta este frontend y backend; no crea las herramientas externas ni descarga GeoLite2.

Para la primera puesta real, publicar únicamente el frontend mediante HTTPS dentro de una VPN o red administrativa. Mantener el backend en la red privada de Docker.

## 3. Arquitectura

```text
Usuario
  |
  | HTTPS 443
  v
Reverse proxy del servidor
  |
  | HTTP local 127.0.0.1:3000
  v
frontend (Nginx, puerto interno 80)
  |
  | /api y WebSocket por la red Docker
  v
backend (FastAPI/Uvicorn, puerto interno 8000)
  |
  +--> MikroTik RouterOS API
  +--> Wazuh HTTPS API
  +--> CrowdSec LAPI
  +--> GLPI REST API
  +--> socket Unix de Suricata
  +--> Telegram Bot API
  +--> archivos locales GeoLite2
```

El frontend se compila con Node 22 y se sirve con Nginx. El backend se ejecuta con Python 3.12. Docker evita depender de las versiones de Python y Node instaladas en el host.

## 4. Servidor recomendado

### 4.1 Sistema operativo

Se recomienda una VM o servidor Linux dedicado:

- Ubuntu Server 24.04 LTS o una distribución soportada por Docker Engine;
- arquitectura x86_64/amd64;
- reloj sincronizado por NTP;
- IP fija o reserva DHCP;
- DNS directo y un nombre DNS para el portal;
- SSH restringido a administradores.

Windows con Docker Desktop es válido para desarrollo, pero no es la opción recomendada para Suricata real porque la integración requiere un socket Unix.

### 4.2 Recursos iniciales

| Escenario | CPU | RAM | Disco |
|---|---:|---:|---:|
| Prueba interna | 2 vCPU | 4 GB | 20 GB |
| Producción pequeña recomendada | 4 vCPU | 8 GB | 40 GB SSD |
| Logging o concurrencia mayores | 4-8 vCPU | 8-16 GB | 80 GB o más |

El disco debe contemplar imágenes, caché de builds y logs. El historial actual no ocupa disco porque permanece en memoria.

### 4.3 Red y firewall

El servidor debe ubicarse en una red de administración con rutas hacia todas las herramientas. Flujos salientes mínimos:

| Destino | Puerto/protocolo | Uso |
|---|---|---|
| MikroTik | TCP 8728 | RouterOS API |
| Wazuh | TCP 55000/TLS | API del manager |
| CrowdSec | TCP 8080/HTTP | LAPI, configurable |
| GLPI | TCP 80 o 443 | REST API |
| Telegram | TCP 443/TLS | `api.telegram.org` |
| DNS | UDP/TCP 53 | Resolución |
| NTP | UDP 123 | Hora y validación TLS |

Suricata y GeoIP usan recursos locales, no `SURICATA_HOST` ni una API remota.

Entradas recomendadas al servidor:

- TCP 22 sólo desde administración;
- TCP 443 desde usuarios autorizados;
- TCP 80 únicamente para redirección o ACME;
- no exponer TCP 3000 ni 8000 a redes no confiables.
## 5. Instalar y entender Docker

Docker Engine ejecuta procesos aislados llamados contenedores. Docker Compose lee un archivo YAML y administra conjuntamente el backend, frontend, red y verificaciones de salud.

### 5.1 Instalación en Ubuntu

Seguir siempre la documentación oficial de [Docker Engine para Ubuntu](https://docs.docker.com/engine/install/ubuntu/). Una instalación típica mediante el repositorio oficial es:

```bash
sudo apt update
sudo apt install -y ca-certificates curl git
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
  -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc

echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}") stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null

sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io \
  docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker
sudo docker run --rm hello-world
```

Verificar:

```bash
sudo systemctl status docker --no-pager
docker --version
sudo docker compose version
```

Si aparece `Cannot connect to the Docker daemon`, iniciar el servicio:

```bash
sudo systemctl start docker
sudo journalctl -u docker --since "10 minutes ago" --no-pager
```

Puede agregarse el usuario al grupo `docker`, pero ese grupo equivale prácticamente a privilegios root. En servidores sensibles es preferible utilizar `sudo` o Docker rootless. Si se decide usar el grupo:

```bash
sudo usermod -aG docker "$USER"
newgrp docker
docker ps
```

Referencia: [postinstalación oficial de Docker](https://docs.docker.com/engine/install/linux-postinstall/).

### 5.2 Docker Desktop

En Windows o macOS hay que abrir Docker Desktop y esperar a que indique que el motor está activo antes de ejecutar `docker compose`. Es una opción de desarrollo, no la recomendada para este despliegue real con Suricata.

### 5.3 Comandos cotidianos

Ejecutarlos desde la raíz del repositorio. Los ejemplos siguientes asumen que el operador tiene acceso autorizado al daemon; de lo contrario, anteponer `sudo`:

```bash
# Construir imágenes
docker compose build

# Iniciar en segundo plano
docker compose up -d

# Estado de contenedores
docker compose ps

# Logs recientes
docker compose logs --tail=200

# Logs en vivo
docker compose logs -f backend frontend

# Reiniciar sin reconstruir
docker compose restart

# Detener y eliminar contenedores y red
docker compose down

# Detener sin eliminar
docker compose stop

# Volver a iniciar contenedores detenidos
docker compose start
```

No usar `docker compose down -v` sin revisar los volúmenes: elimina volúmenes administrados por Compose y puede destruir datos en otros proyectos.

### 5.4 Qué hace el Compose incluido

El archivo `docker-compose.yml`:

- construye `backend/` con Python 3.12;
- construye `frontend/` y lo sirve con Nginx;
- usa `.env.mock` si no se especifica `NETSHIELD_ENV_FILE`;
- publica backend en `8000` y frontend en `3000`;
- espera que `/health` del backend responda antes de iniciar el frontend;
- agrega `host.docker.internal` para alcanzar servicios del host;
- reinicia los contenedores con `restart: unless-stopped`.

En Docker, `localhost` significa el contenedor actual. Si CrowdSec corre en el host, su URL debe ser `http://host.docker.internal:8080`, no `http://localhost:8080`.

## 6. Obtener y preparar el proyecto

Ejemplo de estructura recomendada:

```bash
sudo mkdir -p /opt/netshield/app /opt/netshield/geoip /etc/netshield
sudo chown -R "$USER":"$USER" /opt/netshield/app
cd /opt/netshield/app
git clone URL_DEL_REPOSITORIO .
```

Si el código se entrega como archivo comprimido, copiarlo a `/opt/netshield/app` y verificar que existan:

```bash
ls -la
ls backend frontend docker-compose.yml
```

Antes de continuar:

```bash
cp .env.example /etc/netshield/netshield.env
chmod 600 /etc/netshield/netshield.env
```

No colocar secretos en `.env.example`, `.env.mock`, el historial de shell, tickets, capturas o commits. El `.gitignore` actual ignora `.env`, pero no garantiza que todos los nombres alternativos queden excluidos; por eso el archivo real se recomienda fuera del repositorio.
## 7. Configuración real y secretos

Editar `/etc/netshield/netshield.env`. Nunca copiar literalmente los valores de este ejemplo:

```dotenv
APP_ENV=production
LOG_LEVEL=INFO
CONNECTIVITY_TIMEOUT_SECONDS=12
CORS_ORIGINS=["https://netshield.ejemplo.com"]

MOCK_ALL=false
MOCK_MIKROTIK=false
MOCK_WAZUH=false
MOCK_GLPI=false
MOCK_CROWDSEC=false
MOCK_GEOIP=false
MOCK_SURICATA=false
MOCK_TELEGRAM=false

MIKROTIK_HOST=10.10.10.1
MIKROTIK_PORT=8728
MIKROTIK_USER=netshield_monitor
MIKROTIK_PASSWORD=REEMPLAZAR

WAZUH_HOST=wazuh.interno.ejemplo.com
WAZUH_PORT=55000
WAZUH_USER=netshield_monitor
WAZUH_PASSWORD=REEMPLAZAR

CROWDSEC_URL=http://host.docker.internal:8080
CROWDSEC_API_KEY=REEMPLAZAR

GLPI_URL=https://glpi.interno.ejemplo.com
GLPI_APP_TOKEN=REEMPLAZAR
GLPI_USER_TOKEN=REEMPLAZAR
GLPI_VERIFY_SSL=true

GEOIP_CITY_DB=data/geoip/GeoLite2-City.mmdb
GEOIP_ASN_DB=data/geoip/GeoLite2-ASN.mmdb
GEOIP_AUTO_DOWNLOAD=true
MAXMIND_LICENSE_KEY=REEMPLAZAR
MAXMIND_DOWNLOAD_URL=https://download.maxmind.com/app/geoip_download
GEOIP_DOWNLOAD_TIMEOUT_SECONDS=300
GEOIP_MAX_DOWNLOAD_BYTES=268435456

SURICATA_SOCKET=/var/run/suricata/suricata.socket
SURICATA_EVE_LOG=/var/log/suricata/eve.json
SURICATA_HOST=127.0.0.1

TELEGRAM_BOT_TOKEN=REEMPLAZAR
TELEGRAM_CHAT_ID=REEMPLAZAR
TELEGRAM_WEBHOOK_SECRET=
TELEGRAM_ADMIN_CHAT_IDS=
```

Comprobar permisos sin imprimir secretos:

```bash
sudo chown root:docker /etc/netshield/netshield.env
sudo chmod 640 /etc/netshield/netshield.env
sudo stat -c '%U %G %a %n' /etc/netshield/netshield.env
```

El modo `root:docker 640` corresponde a los comandos sin `sudo` de esta guía. Los miembros de `docker` ya poseen privilegios equivalentes a root. Si la política exige `root:root 600`, ejecutar Compose mediante `sudo` y preservar explícitamente `NETSHIELD_ENV_FILE` y `SURICATA_GID`.

### 7.1 Reglas de los mocks

`MOCK_ALL=true` fuerza simulación para todo. Con `MOCK_ALL=false`, cada `MOCK_SERVICIO` decide individualmente. Para un despliegue completamente real, los ocho valores anteriores deben ser `false`.

Después de cambiar variables hay que recrear el backend; un simple reload del navegador no recarga la configuración:

```bash
export NETSHIELD_ENV_FILE=/etc/netshield/netshield.env
docker compose up -d --force-recreate backend
```

### 7.2 Credenciales mínimas

El backend evita conexiones y devuelve `unconfigured` cuando faltan:

- MikroTik: usuario y contraseña;
- Wazuh: usuario y contraseña;
- CrowdSec: API key;
- GLPI: App Token y User Token;
- Telegram: Bot Token.

GeoIP y Suricata no requieren credenciales, pero sí archivos o socket y permisos válidos.

Crear usuarios técnicos de sólo lectura, exclusivos para NetShield, con rotación y revocación documentadas. No reutilizar cuentas administrativas. La excepción es CrowdSec, donde la clave debe tener sólo los permisos requeridos para consultar decisiones.

### 7.3 Particularidades de seguridad

- **MikroTik:** limitar `/ip service api` a la IP del servidor. El cliente actual usa login y transporte sin TLS; proteger el camino con red privada/VPN.
- **Wazuh:** el código actual desactiva la verificación TLS. Antes de una exposición productiva se debe agregar configuración de CA y activar verificación.
- **GLPI:** usar HTTPS y `GLPI_VERIFY_SSL=true`; instalar la CA interna en la imagen si no es pública.
- **Telegram:** el token permite operar el bot. Rotarlo de inmediato si se filtra.
- **Archivo env:** Docker Compose inyecta sus valores como variables; administradores con acceso al daemon pueden inspeccionarlas. Para mayor madurez, adaptar la aplicación a Docker Secrets o un vault.

## 8. Preparar GeoIP y Suricata

### 8.1 MaxMind GeoLite2

El flujo implementado comprueba las bases durante el chequeo GeoIP. Si falta una o es inválida y `GEOIP_AUTO_DOWNLOAD=true`, descarga únicamente las necesarias desde `MAXMIND_DOWNLOAD_URL` usando `MAXMIND_LICENSE_KEY`. El frontend muestra conexión, descarga, porcentaje, extracción, validación, instalación, éxito o causa del fallo. La carpeta debe ser persistente y escribible por UID 10001. La descarga manual siguiente queda como alternativa.

Descargar legalmente desde una cuenta de MaxMind:

- `GeoLite2-City.mmdb`;
- `GeoLite2-ASN.mmdb`.

Ubicarlas fuera del repositorio:

```bash
sudo install -d -o 10001 -g 10001 -m 0750 /opt/netshield/geoip
sudo install -o 10001 -g 10001 -m 0644 GeoLite2-City.mmdb /opt/netshield/geoip/
sudo install -o 10001 -g 10001 -m 0644 GeoLite2-ASN.mmdb /opt/netshield/geoip/
ls -lh /opt/netshield/geoip
```

No versionar estas bases. Deben actualizarse periódicamente según las condiciones de MaxMind. Si sólo una base carga, la aplicación mostrará GeoIP como degradado.

### 8.2 Suricata

La implementación no consulta un host remoto: abre `SURICATA_SOCKET` mediante `asyncio.open_unix_connection`. Por lo tanto:

- Suricata debe correr en el mismo host Linux, o su socket debe estar disponible localmente mediante una arquitectura adicional;
- configurar `SURICATA_HOST` no hace remota esta comprobación;
- el socket debe existir y ser accesible por UID 10001 o por un grupo suplementario del contenedor.

Comprobar en el host:

```bash
sudo test -S /var/run/suricata/suricata.socket && echo "socket presente"
sudo stat -c 'tipo=%F uid=%u gid=%g modo=%a ruta=%n' \
  /var/run/suricata/suricata.socket
```

Anotar el GID del socket:

```bash
export SURICATA_GID=$(stat -c '%g' /var/run/suricata/suricata.socket)
echo "$SURICATA_GID"
```

Una prueba funcional opcional con `socat`:

```bash
printf '{"command":"dump-counters"}\n' \
  | sudo socat - UNIX-CONNECT:/var/run/suricata/suricata.socket
```

Si el socket no existe, revisar la configuración del command socket de Suricata y sus logs. No ejecutar el contenedor como root sólo para eludir permisos.
## 9. Preflight: comprobar acceso desde el servidor

Las pruebas deben ejecutarse primero en el host y luego dentro del contenedor. Un `ping` exitoso no garantiza que la API o el puerto estén disponibles; muchos equipos bloquean ICMP.

Instalar utilidades de diagnóstico en Ubuntu:

```bash
sudo apt update
sudo apt install -y dnsutils netcat-openbsd curl openssl socat
```

### 9.1 Método general

Para cualquier host:

```bash
# Resolver DNS
getent hosts NOMBRE_O_IP

# Ver por qué interfaz y gateway saldría el tráfico
ip route get DIRECCION_IP

# Probar apertura TCP sin enviar credenciales
nc -vz -w 5 DIRECCION_IP PUERTO

# Ver la ruta si hay pérdida intermedia
traceroute DIRECCION_IP
```

Interpretación:

- `succeeded` o `open`: la conexión TCP llegó al destino;
- `Connection refused`: hay ruta, pero nada escucha o un firewall rechaza activamente;
- `timed out`: firewall silencioso, ruta ausente, NAT o servicio caído;
- `Name or service not known`: problema de DNS;
- HTTP `401` o `403`: la red y TLS funcionan, pero la autenticación no.

### 9.2 MikroTik

```bash
getent hosts 10.10.10.1
ip route get 10.10.10.1
nc -vz -w 5 10.10.10.1 8728
```

En RouterOS verificar que el servicio API esté habilitado, restringido a la IP de NetShield y permitido por el firewall. La comprobación de la aplicación autentica mediante RouterOS API y ejecuta `print /system/resource`; no es HTTP.

### 9.3 Wazuh

```bash
getent hosts wazuh.interno.ejemplo.com
nc -vz -w 5 wazuh.interno.ejemplo.com 55000
curl -skS -o /dev/null -w 'HTTP %{http_code}\n' \
  https://wazuh.interno.ejemplo.com:55000/security/user/authenticate
```

La aplicación realiza:

1. `POST /security/user/authenticate` con Basic Auth;
2. `GET /manager/status` con JWT Bearer;
3. `GET /manager/info` con JWT Bearer.

Un certificado autofirmado puede probarse temporalmente con `curl -k`, pero no debe normalizarse como solución productiva. Revisar cadena y nombre:

```bash
openssl s_client -connect wazuh.interno.ejemplo.com:55000 \
  -servername wazuh.interno.ejemplo.com -showcerts </dev/null
```

### 9.4 CrowdSec

Si CrowdSec corre en el mismo host:

```bash
sudo systemctl status crowdsec --no-pager
sudo ss -lntp | grep ':8080'
curl -sS -o /dev/null -w 'HTTP %{http_code}\n' \
  http://127.0.0.1:8080/v1/decisions
```

El acceso autenticado utiliza `X-Api-Key`. La URL del contenedor debe ser `http://host.docker.internal:8080`. Si CrowdSec sólo escucha `127.0.0.1`, el contenedor normalmente no podrá acceder mediante la interfaz del bridge; hay que ajustar de forma controlada el bind de LAPI y el firewall, o ejecutar ambos servicios en una red Docker apropiada.

No abrir CrowdSec 8080 hacia toda la LAN. Permitir únicamente la dirección o red Docker necesaria.

### 9.5 GLPI

```bash
getent hosts glpi.interno.ejemplo.com
nc -vz -w 5 glpi.interno.ejemplo.com 443
curl -sS -o /dev/null -w 'HTTP %{http_code}\n' \
  https://glpi.interno.ejemplo.com/apirest.php/
```

La tarjeta de conectividad hace un `GET /apirest.php/` con `App-Token`. La configuración, sin embargo, exige también `GLPI_USER_TOKEN` para marcar la integración como configurada. Verificar que la API REST esté habilitada en GLPI y que los rangos IP autorizados incluyan al servidor/contenedor.

### 9.6 Telegram

```bash
getent hosts api.telegram.org
nc -vz -w 5 api.telegram.org 443
curl -sS -o /dev/null -w 'HTTP %{http_code}\n' https://api.telegram.org/
```

La aplicación llama al método Bot API `getMe`; no envía mensajes durante la prueba de conexión. No colocar el token directamente en una línea de comandos compartida porque puede quedar en el historial o listado de procesos.

### 9.7 GeoIP y Suricata

Ya que son recursos locales:

```bash
test -r /opt/netshield/geoip/GeoLite2-City.mmdb
test -r /opt/netshield/geoip/GeoLite2-ASN.mmdb
test -S /var/run/suricata/suricata.socket
```

### 9.8 PowerShell para una estación Windows

Estas pruebas sirven para comparar si el servicio es visible desde otra estación, pero la validación definitiva debe hacerse desde el servidor Docker:

```powershell
Resolve-DnsName wazuh.interno.ejemplo.com
Test-NetConnection wazuh.interno.ejemplo.com -Port 55000
Test-NetConnection 10.10.10.1 -Port 8728
Test-NetConnection glpi.interno.ejemplo.com -Port 443
Test-NetConnection api.telegram.org -Port 443
```

Si funciona desde la notebook pero no desde el servidor, revisar rutas, VLAN, ACL, proxy de salida y firewall asociados específicamente a la IP del servidor.
## 10. Compose recomendado para producción

No usar el Compose base sin revisar su publicación de puertos. Crear un archivo local `compose.production.yml` con este punto de partida:

```yaml
name: netshield-connectivity-prod

services:
  backend:
    build:
      context: ./backend
    env_file:
      - ${NETSHIELD_ENV_FILE:?Definir NETSHIELD_ENV_FILE}
    expose:
      - "8000"
    extra_hosts:
      - "host.docker.internal:host-gateway"
    volumes:
      - /opt/netshield/geoip:/app/data/geoip
      - /var/run/suricata:/var/run/suricata:ro
    group_add:
      - "${SURICATA_GID:?Definir SURICATA_GID}"
    security_opt:
      - no-new-privileges:true
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=3)"]
      interval: 15s
      timeout: 5s
      retries: 3
      start_period: 10s
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "5"

  frontend:
    build:
      context: ./frontend
    ports:
      - "127.0.0.1:3000:80"
    depends_on:
      backend:
        condition: service_healthy
    security_opt:
      - no-new-privileges:true
    restart: unless-stopped
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "5"
```

Este archivo:

- no publica directamente el backend;
- publica el frontend sólo en loopback para que lo consuma un reverse proxy;
- monta GeoIP con escritura restringida a UID 10001 para permitir la descarga automática;
- monta el directorio de runtime de Suricata para tolerar la recreación del socket;
- agrega el GID del socket al usuario no root del backend;
- limita la rotación de logs;
- impide ganar privilegios adicionales.

Si Suricata está deliberadamente desactivado, quitar su volumen y `group_add`, y establecer `MOCK_SURICATA=true`. Eso ya no sería un despliegue completamente real.

Validar el YAML antes de iniciar:

```bash
cd /opt/netshield/app
export NETSHIELD_ENV_FILE=/etc/netshield/netshield.env
export SURICATA_GID=$(stat -c '%g' /var/run/suricata/suricata.socket)

docker compose -f compose.production.yml config --quiet
```

No compartir la salida completa de `docker compose config`: puede materializar variables sensibles.

## 11. Construir y probar desde el contenedor

Construir usando imágenes base actualizadas:

```bash
docker compose -f compose.production.yml build --pull
```

La imagen del backend es deliberadamente Python 3.12; esto evita problemas de compatibilidad que pueden aparecer al instalar las versiones fijadas con Python 3.14.

### 11.1 Preflight TCP desde el backend

La prueba desde el host no basta: NAT, DNS de Docker o reglas FORWARD pueden diferir. Ejecutar:

```bash
docker compose -f compose.production.yml run --rm -T --no-deps backend python - <<'PY'
import os
import socket
from urllib.parse import urlparse


def endpoint_from_url(value):
    parsed = urlparse(value)
    default_port = 443 if parsed.scheme == "https" else 80
    return parsed.hostname, parsed.port or default_port


targets = [
    ("MikroTik", os.environ["MIKROTIK_HOST"], int(os.environ.get("MIKROTIK_PORT", "8728"))),
    ("Wazuh", os.environ["WAZUH_HOST"], int(os.environ.get("WAZUH_PORT", "55000"))),
    ("CrowdSec", *endpoint_from_url(os.environ["CROWDSEC_URL"])),
    ("GLPI", *endpoint_from_url(os.environ["GLPI_URL"])),
    ("Telegram", "api.telegram.org", 443),
]

for name, host, port in targets:
    try:
        addresses = sorted({item[4][0] for item in socket.getaddrinfo(host, port)})
        with socket.create_connection((host, port), timeout=5):
            print(f"OK   {name:10} {host}:{port} DNS={','.join(addresses)}")
    except Exception as exc:
        print(f"FAIL {name:10} {host}:{port} {type(exc).__name__}: {exc}")

for path in (
    os.environ["GEOIP_CITY_DB"],
    os.environ["GEOIP_ASN_DB"],
    os.environ["SURICATA_SOCKET"],
):
    print("OK  " if os.path.exists(path) else "FAIL", path)
PY
```

Todos los destinos deben mostrar `OK`. Una conexión TCP exitosa todavía no valida credenciales; esa validación se realiza con la API de la aplicación.

### 11.2 Comprobar permisos del socket dentro del contenedor

```bash
docker compose -f compose.production.yml run --rm -T --no-deps backend python - <<'PY'
import asyncio
import json
import os

async def main():
    path = os.environ["SURICATA_SOCKET"]
    reader, writer = await asyncio.open_unix_connection(path)
    writer.write((json.dumps({"command": "dump-counters"}) + "\n").encode())
    await writer.drain()
    print((await asyncio.wait_for(reader.read(4096), 5)).decode())
    writer.close()
    await writer.wait_closed()

asyncio.run(main())
PY
```

Un `PermissionError` indica que el GID o modo del socket no permite acceso. Un `FileNotFoundError` indica que el bind mount o la ruta es incorrecta.

### 11.3 Comprobar GeoIP dentro de la imagen

```bash
docker compose -f compose.production.yml run --rm -T --no-deps backend python - <<'PY'
import os
import geoip2.database

for key in ("GEOIP_CITY_DB", "GEOIP_ASN_DB"):
    path = os.environ[key]
    with geoip2.database.Reader(path) as reader:
        metadata = reader.metadata()
        print(key, path, metadata.database_type, metadata.build_epoch)
PY
```
## 12. Iniciar y validar la aplicación

### 12.1 Arranque

```bash
export NETSHIELD_ENV_FILE=/etc/netshield/netshield.env
export SURICATA_GID=$(stat -c '%g' /var/run/suricata/suricata.socket)

docker compose -f compose.production.yml up -d
docker compose -f compose.production.yml ps
```

Resultado esperado: backend `healthy` y frontend `Up`. Si el frontend queda en `Created`, normalmente está esperando que el backend alcance el estado saludable.

### 12.2 Revisar logs

```bash
docker compose -f compose.production.yml logs --tail=200 backend
docker compose -f compose.production.yml logs --tail=100 frontend
```

No deberían aparecer tracebacks, reinicios continuos ni `mock_mode_active`. El arranque real del backend registra `mode=hybrid_or_real`.

### 12.3 Verificar health y frontend

Desde el host:

```bash
curl -fsS http://127.0.0.1:3000/ >/dev/null && echo "frontend OK"

docker compose -f compose.production.yml exec -T backend \
  python -c "import urllib.request; print(urllib.request.urlopen('http://localhost:8000/health').read().decode())"
```

La salud debe incluir:

```json
{"status":"ok","service":"connectivity-lab","mock_all":false}
```

`mock_all:false` sólo confirma el interruptor global. Revisar también que cada `MOCK_SERVICIO=false`.

### 12.4 Ejecutar las comprobaciones reales

A través del proxy del frontend:

```bash
curl -fsS -X POST http://127.0.0.1:3000/api/connectivity/check
```

Rutas individuales:

```bash
curl -fsS -X POST http://127.0.0.1:3000/api/connectivity/check/mikrotik
curl -fsS -X POST http://127.0.0.1:3000/api/connectivity/check/wazuh
curl -fsS -X POST http://127.0.0.1:3000/api/connectivity/check/crowdsec
curl -fsS -X POST http://127.0.0.1:3000/api/connectivity/check/glpi
curl -fsS -X POST http://127.0.0.1:3000/api/connectivity/check/suricata
curl -fsS -X POST http://127.0.0.1:3000/api/connectivity/check/telegram
curl -fsS -X POST http://127.0.0.1:3000/api/connectivity/check/geoip
```

Las siete pruebas globales se ejecutan en paralelo. Cada una tiene el timeout definido en `CONNECTIVITY_TIMEOUT_SECONDS`. El frontend usa un timeout HTTP de 30 segundos.

Estados posibles:

| Estado | Significado |
|---|---|
| `online` | Respuesta real válida |
| `degraded` | Recurso parcialmente disponible, por ejemplo una sola base GeoIP |
| `offline` | Fallo de red, autenticación, archivo, socket o respuesta |
| `unconfigured` | Faltan variables obligatorias y no se realizó conexión |
| `mock` | Esa integración aún está simulada |
| `pending` | Todavía no se comprobó |

Si aparece `mock`, revisar el archivo real, recrear el backend y repetir. Si aparece `unconfigured`, completar las credenciales indicadas por el diagnóstico.

### 12.5 Qué consulta cada tarjeta

- MikroTik: conexión RouterOS API y `print /system/resource`.
- Wazuh: autenticación, `/manager/status` y `/manager/info`.
- CrowdSec: `GET /v1/decisions` con `X-Api-Key`.
- GLPI: `GET /apirest.php/` con `App-Token`.
- Suricata: `{"command":"dump-counters"}` por socket Unix.
- Telegram: Bot API `getMe`; no envía mensajes.
- GeoIP: abre las dos bases `.mmdb` y consulta metadatos.

Cada resultado se difunde por WebSocket en `/api/connectivity/ws`.

## 13. Publicar mediante HTTPS

### 13.1 DNS

Crear un registro `A` o `AAAA`, por ejemplo:

```text
netshield.ejemplo.com -> IP_DEL_SERVIDOR
```

Comprobar desde el cliente y el servidor:

```bash
getent hosts netshield.ejemplo.com
```

Para un portal exclusivamente interno puede usarse DNS corporativo y una CA interna. Para certificados públicos, el nombre y el desafío ACME deben ser alcanzables según el método elegido.

### 13.2 Opción simple: Caddy

Caddy puede terminar TLS y renovar certificados automáticamente. Ejemplo de `Caddyfile`:

```caddyfile
netshield.ejemplo.com {
    reverse_proxy 127.0.0.1:3000
}
```

Caddy debe ser el único proceso escuchando 80/443. Mantener el contenedor frontend en `127.0.0.1:3000`.

### 13.3 Opción Nginx

Instalar primero Nginx y el mecanismo de certificados aprobado. Con Certbot en Ubuntu: `sudo apt install nginx certbot python3-certbot-nginx`. Provisionar el certificado mediante una configuración HTTP válida antes de referenciar sus archivos; los archivos indicados abajo deben existir para que `nginx -t` tenga éxito.

Ejemplo final conceptual para `/etc/nginx/sites-available/netshield`:

```nginx
server {
    listen 80;
    server_name netshield.ejemplo.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name netshield.ejemplo.com;

    ssl_certificate     /etc/letsencrypt/live/netshield.ejemplo.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/netshield.ejemplo.com/privkey.pem;

    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy no-referrer always;
    add_header X-Frame-Options DENY always;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 3600s;
    }
}
```

Validar antes de recargar:

```bash
sudo nginx -t
sudo systemctl reload nginx
curl -I https://netshield.ejemplo.com
```

Usar Certbot, una CA corporativa o el mecanismo institucional aprobado para emitir el certificado. No copiar claves privadas dentro del repositorio.

### 13.4 Control de acceso

HTTPS cifra, pero no autentica usuarios. Como el proyecto no tiene login, añadir al menos uno de estos controles antes de dar acceso:

- VPN con ACL por grupos;
- proxy de identidad/OIDC;
- autenticación del reverse proxy;
- allowlist de redes administrativas.

La opción recomendada es un proxy de identidad con MFA y registro de accesos. La autenticación básica puede servir como barrera temporal, pero no sustituye RBAC dentro de la aplicación.

### 13.5 Firewall del host

Ejemplo con UFW:

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from RED_ADMINISTRACION to any port 22 proto tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
sudo ufw status verbose
```

Docker puede interactuar con reglas de firewall de manera distinta a UFW. Publicar el frontend sólo en `127.0.0.1` reduce esa superficie. Consultar [Docker y packet filtering/firewalls](https://docs.docker.com/engine/network/packet-filtering-firewalls/) antes de publicar otros puertos.
## 14. Endurecimiento recomendado

Antes de considerar el entorno productivo:

1. Implementar autenticación y autorización en la aplicación o un proxy de identidad obligatorio.
2. Corregir la verificación TLS de Wazuh y usar una CA confiable.
3. Migrar MikroTik a API-SSL o encapsular el tráfico en una red segura.
4. Usar HTTPS válido en GLPI y eliminar `GLPI_VERIFY_SSL=false`.
5. Ejecutar el servidor con parches de seguridad automáticos controlados.
6. Restringir SSH, deshabilitar login root y usar claves, MFA o bastión.
7. Mantener Docker Engine y Compose actualizados desde el repositorio oficial.
8. Escanear las imágenes y dependencias en CI antes de desplegar.
9. Fijar versiones y producir imágenes inmutables en un registry para despliegues repetibles.
10. Centralizar logs y alertar por reinicios, healthcheck fallido y crecimiento de errores.
11. Persistir resultados en PostgreSQL o una plataforma de métricas si se requiere auditoría histórica.
12. Registrar quién ejecuta cada comprobación; hoy no existe identidad de usuario.
13. Aplicar egress filtering: permitir al backend únicamente los destinos requeridos.
14. Rotar credenciales y documentar dueño, fecha y procedimiento de revocación.
15. Probar restauración y rollback, no sólo la creación de respaldos.

No agregar `privileged: true`, `network_mode: host` ni ejecutar como root para resolver conectividad sin analizar el riesgo. La imagen backend ya utiliza el usuario no privilegiado UID 10001.

## 15. Operación diaria

### 15.1 Estado y recursos

```bash
docker compose -f compose.production.yml ps
docker stats --no-stream
docker system df
docker compose -f compose.production.yml logs --since=1h backend
```

Comprobar desde un sistema de monitoreo:

```bash
curl -fsS https://netshield.ejemplo.com/ >/dev/null
curl -fsS https://netshield.ejemplo.com/api/connectivity/status >/dev/null
```

El healthcheck interno del contenedor valida `/health`. El endpoint `status` sólo devuelve el último estado; no inicia conexiones externas.

### 15.2 Actualización controlada

1. Confirmar respaldo y commit/tag actual.
2. Leer cambios y migraciones.
3. Probar en staging con herramientas de prueba.
4. Actualizar código.
5. Construir imágenes nuevas.
6. Validar configuración.
7. Recrear y revisar health/logs.

```bash
cd /opt/netshield/app
git status
git rev-parse HEAD
git pull --ff-only

docker compose -f compose.production.yml build --pull
docker compose -f compose.production.yml config --quiet
docker compose -f compose.production.yml up -d --remove-orphans
docker compose -f compose.production.yml ps
docker compose -f compose.production.yml logs --since=5m
```

`docker compose up -d` recrea sólo lo que cambió. El frontend puede quedar esperando mientras el backend recupera su healthcheck.

### 15.3 Rollback

Guardar el commit anterior antes de actualizar:

```bash
PREVIOUS_COMMIT=$(git rev-parse HEAD)
echo "$PREVIOUS_COMMIT"
```

Si la versión nueva falla:

```bash
git checkout COMMIT_ANTERIOR
docker compose -f compose.production.yml build
docker compose -f compose.production.yml up -d --remove-orphans
```

En una operación madura, publicar imágenes etiquetadas por commit en un registry y cambiar sólo la etiqueta del Compose. Así el rollback no depende de reconstruir.

### 15.4 Rotación de secretos

1. Crear la credencial nueva en la herramienta externa.
2. Actualizar `/etc/netshield/netshield.env`.
3. Recrear backend.
4. Probar sólo la integración afectada.
5. Revocar la credencial anterior.
6. Registrar la rotación sin copiar el secreto.

```bash
docker compose -f compose.production.yml up -d --force-recreate backend
curl -fsS -X POST \
  https://netshield.ejemplo.com/api/connectivity/check/NOMBRE_SERVICIO
```

### 15.5 Respaldos

Respaldar de forma cifrada y con acceso restringido:

- `/etc/netshield/netshield.env` o, preferiblemente, la referencia del vault;
- `compose.production.yml` y configuración del reverse proxy;
- certificados si la organización los administra manualmente;
- bases GeoIP si se necesita restauración sin descarga;
- documentación de DNS, firewall, GID de Suricata y cuentas técnicas;
- commit o etiquetas de imágenes desplegadas.

El proyecto no tiene una base persistente propia. Su historial en memoria no puede respaldarse y se pierde en cada reinicio. Los datos de las herramientas externas deben respaldarse con sus procedimientos respectivos.

### 15.6 Limpieza de Docker

Primero inspeccionar:

```bash
docker system df
docker image ls
docker container ls -a
```

Eliminar únicamente imágenes no utilizadas, durante mantenimiento:

```bash
docker image prune
```

Evitar `docker system prune -a --volumes` en producción salvo revisión y aprobación explícitas.

## 16. Diagnóstico de fallos

### 16.1 Docker no inicia

```bash
sudo systemctl status docker --no-pager
sudo journalctl -u docker -n 200 --no-pager
sudo systemctl restart docker
```

Verificar espacio (`df -h`), inodos (`df -i`) y que no haya otro runtime ocupando recursos.

### 16.2 Backend `unhealthy`

```bash
docker compose -f compose.production.yml ps
docker inspect --format '{{json .State.Health}}' \
  netshield-connectivity-prod-backend-1
docker compose -f compose.production.yml logs --tail=300 backend
```

Causas usuales: error al importar dependencias, archivo env inválido, puerto interno incorrecto o proceso reiniciándose.

### 16.3 Frontend muestra 502/504

```bash
docker compose -f compose.production.yml ps
docker compose -f compose.production.yml exec -T frontend \
  wget -qO- http://backend:8000/health
docker compose -f compose.production.yml logs --tail=100 frontend backend
```

Revisar que ambos servicios pertenezcan al mismo proyecto/red y que el backend esté saludable.

### 16.4 Estado `unconfigured`

No se hizo ninguna petición externa. Falta una variable obligatoria. Corregir el env y recrear backend. No basta con `docker compose restart` si se cambió la definición de entorno; utilizar `up -d --force-recreate backend`.

### 16.5 Timeout o conexión rechazada

Ejecutar en este orden:

1. `getent hosts` para DNS;
2. `ip route get` para ruta;
3. `nc -vz` desde el host;
4. el script TCP desde el contenedor;
5. logs del firewall del servidor y destino;
6. estado del servicio externo;
7. captura de red autorizada si sigue siendo necesario.

`Connection refused` suele significar servicio apagado o puerto incorrecto. Un timeout suele ser ACL/firewall/ruta.

### 16.6 DNS funciona en host, no en contenedor

```bash
docker compose -f compose.production.yml run --rm -T --no-deps backend \
  python -c "import socket; print(socket.getaddrinfo('HOST', None))"
```

Revisar `/etc/resolv.conf`, DNS corporativo accesible desde Docker y configuración del daemon. No fijar IPs permanentes si el servicio depende de DNS dinámico.

### 16.7 Errores TLS

- validar fecha/hora;
- confirmar que el nombre usado aparece en SAN del certificado;
- revisar cadena completa con `openssl s_client`;
- instalar CA interna en la imagen y en el código cliente;
- no dejar `verify=False` como arreglo definitivo.

### 16.8 CrowdSec no accesible desde Docker

- `localhost:8080` dentro del backend apunta al propio backend;
- usar `host.docker.internal:8080` si CrowdSec vive en el host;
- confirmar que LAPI escucha en una dirección alcanzable desde el bridge;
- restringir el firewall a la red Docker;
- probar `GET /v1/decisions` desde un contenedor.

### 16.9 Suricata: archivo ausente o permiso denegado

```bash
stat /var/run/suricata/suricata.socket
docker compose -f compose.production.yml exec -T backend id
docker compose -f compose.production.yml exec -T backend \
  python -c "import os; p=os.environ['SURICATA_SOCKET']; print(p, os.path.exists(p))"
```

Si Suricata recrea el socket con otro GID, actualizar `SURICATA_GID` y recrear backend. Montar el directorio permite ver sockets recreados.

### 16.10 GeoIP ausente o degradado

```bash
ls -lh /opt/netshield/geoip
docker compose -f compose.production.yml exec -T backend \
  ls -lh /app/data/geoip
```

Verificar nombres exactos, permisos de lectura, mount y rutas configuradas. Una sola base disponible produce estado degradado.

### 16.11 Telegram offline

Verificar salida HTTPS, DNS, token vigente y que no exista un proxy corporativo bloqueando `api.telegram.org`. La prueba de conexión no envía mensajes: sólo usa `getMe`.

### 16.12 MikroTik o Wazuh autentican desde host pero no desde la aplicación

Comparar exactamente host, puerto y usuario cargados dentro del contenedor sin imprimir contraseñas:

```bash
docker compose -f compose.production.yml exec -T backend python - <<'PY'
import os
for key in ("MIKROTIK_HOST", "MIKROTIK_PORT", "MIKROTIK_USER", "WAZUH_HOST", "WAZUH_PORT", "WAZUH_USER"):
    print(key, os.environ.get(key))
for key in ("MIKROTIK_PASSWORD", "WAZUH_PASSWORD"):
    print(key, "configurado" if os.environ.get(key) else "VACÍO")
PY
```

Comprobar permisos de las cuentas, allowlists de origen y caracteres especiales correctamente representados en el archivo env.

## 17. Lista de aceptación

Antes de entregar el entorno, confirmar:

- [ ] servidor Linux parchado, NTP correcto e IP estable;
- [ ] Docker Engine y Compose instalados desde fuente oficial;
- [ ] archivo de secretos fuera del repositorio, modo `600`;
- [ ] los ocho flags `MOCK_*` están en `false`;
- [ ] rutas y puertos probados desde host y contenedor;
- [ ] usuarios técnicos de mínimo privilegio;
- [ ] GeoLite2 City y ASN montadas y legibles;
- [ ] socket Suricata montado y accesible sin root;
- [ ] backend saludable y `mock_all:false`;
- [ ] siete comprobaciones sin estado `mock` ni `unconfigured`;
- [ ] frontend accesible sólo por HTTPS;
- [ ] backend 8000 no expuesto públicamente;
- [ ] VPN/proxy de identidad o control de acceso activo;
- [ ] firewall entrante y saliente documentado;
- [ ] logs rotados y monitorizados;
- [ ] procedimiento de actualización, rollback y rotación probado;
- [ ] responsables y vencimientos de credenciales documentados;
- [ ] limitaciones de TLS de Wazuh y RouterOS resueltas o aceptadas formalmente;
- [ ] prueba de restauración realizada.

## 18. Referencias operativas

- [Instalar Docker Engine en Ubuntu](https://docs.docker.com/engine/install/ubuntu/)
- [Plugin Docker Compose](https://docs.docker.com/compose/install/linux/)
- [Uso de Compose en producción](https://docs.docker.com/compose/how-tos/production/)
- [Variables de entorno en Compose](https://docs.docker.com/compose/how-tos/environment-variables/)
- [Postinstalación y grupo docker](https://docs.docker.com/engine/install/linux-postinstall/)
- [Docker, iptables y firewalls](https://docs.docker.com/engine/network/packet-filtering-firewalls/)

---

## 19. Pendiente: integración con un modelo de IA

La integración original con Claude/Anthropic fue retirada del alcance por decisión de producto. El clon actual no contiene API keys, dependencias, rutas, chequeos ni componentes vinculados a un proveedor de IA.

### 19.1 Objetivo futuro

Incorporar un modelo todavía no seleccionado para explicar fallos de conectividad, resumir tendencias y sugerir pasos de remediación. La aplicación debe seguir funcionando completamente cuando el proveedor no esté disponible.

### 19.2 Diseño recomendado

1. Definir una interfaz `AIProvider` con operaciones independientes del SDK: `health_check()`, `summarize_incident()` y `suggest_remediation()`.
2. Implementar adaptadores por proveedor fuera del router de conectividad.
3. Usar variables genéricas (`AI_PROVIDER`, `AI_MODEL`, `AI_API_KEY`, `AI_BASE_URL`) y nunca incluir secretos en archivos versionados.
4. Ejecutar el chequeo real únicamente bajo acción manual, porque puede tener costo y límites de cuota.
5. Mostrar antes de cada operación si consume tokens o genera cargos.
6. Enviar solo resultados sanitizados; nunca credenciales, tokens, configuraciones completas o datos personales.
7. Registrar proveedor, modelo, latencia y consumo, sin guardar prompts sensibles.
8. Añadir timeout, circuit breaker y fallback local basado en reglas.

### 19.3 Criterios para retomarlo

- Proveedor y modelo seleccionados.
- Política de costos y cuotas aprobada.
- Política de privacidad y retención definida.
- Casos de uso priorizados y evaluables.
- Contrato de respuesta estable para el frontend.
- Pruebas que demuestren que la IA no puede ejecutar acciones destructivas.
