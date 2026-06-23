# NetShield Connectivity Lab

Aplicación independiente para centralizar el estado de conexión de herramientas de ciberseguridad. Monitorea MikroTik, Wazuh, CrowdSec, GLPI, Suricata, Telegram y las bases locales MaxMind GeoIP desde una única vista.

El clon vive completamente dentro de `clonServicios/` y no modifica el dashboard NetShield original.

## Capacidades

- Chequeo global automático cada 30 segundos y chequeo manual por servicio.
- Estados `online`, `degraded`, `offline`, `mock`, `unconfigured` y `pending`.
- Latencia por integración y muestras de respuesta sanitizadas.
- Diagnóstico de timeout, DNS, autenticación, TLS, permisos, archivos y conexiones rechazadas.
- WebSocket para sincronizar resultados entre clientes en tiempo real.
- Historial reciente en memoria.
- Siete integraciones y perfiles real, híbrido o completamente simulado.
- Seis temas y escala tipográfica persistente.

La integración con IA fue retirada del alcance actual. Su diseño pendiente está en [PENDIENTE_INTEGRACION_IA.md](PENDIENTE_INTEGRACION_IA.md).

## Inicio rápido con Docker

Desde `clonServicios/`:

```bash
docker compose up --build
```

- Frontend: http://localhost:3000
- Backend: http://localhost:8000
- OpenAPI: http://localhost:8000/docs

Docker usa `.env.mock` por defecto, por lo que funciona sin infraestructura externa.

Para seleccionar otra configuración:

```bash
cp .env.example .env.real
# completar .env.real sin commitear secretos
NETSHIELD_ENV_FILE=.env.real docker compose up --build
```

En PowerShell:

```powershell
Copy-Item .env.example .env.real
$env:NETSHIELD_ENV_FILE = '.env.real'
docker compose up --build
```

## Ejecución nativa

### Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item ..\.env.mock .env
python main.py
```

En Linux/macOS, activar con `source .venv/bin/activate` y copiar con `cp ../.env.mock .env`.

### Frontend

```bash
cd frontend
npm install
npm run dev
```

El proxy de Vite deriva `/api` y el WebSocket al backend en el puerto 8000.

## API

| Método | Ruta | Función |
|---|---|---|
| `GET` | `/api/connectivity/services` | Catálogo y último estado conocido |
| `GET` | `/api/connectivity/status` | Snapshot sin ejecutar conexiones |
| `POST` | `/api/connectivity/check` | Verifica todas las integraciones en paralelo |
| `POST` | `/api/connectivity/check/{service}` | Verifica una integración |
| `GET` | `/api/connectivity/sample/{service}` | Obtiene una muestra sanitizada |
| `WS` | `/api/connectivity/ws` | Difunde snapshots y actualizaciones |

## Aprovisionamiento automático de GeoLite2

En modo real, el chequeo GeoIP descarga las bases City y ASN que falten o sean inválidas cuando `GEOIP_AUTO_DOWNLOAD=true` y existe `MAXMIND_LICENSE_KEY`. El progreso y los errores se muestran en la tarjeta GeoIP. Docker conserva las bases en el volumen `geoip_data`; en despliegues con bind mount, la carpeta debe ser escribible por UID 10001.

## Modos de operación

- `MOCK_ALL=true`: todos los servicios utilizan datos simulados.
- `MOCK_ALL=false` y `MOCK_<SERVICIO>=true`: entorno híbrido.
- Todos los mocks en `false`: conexiones reales; requiere credenciales, rutas y archivos válidos.

Nunca guardes secretos en `.env.example`. Usá un archivo local ignorado por Git o un gestor de secretos.

## Alcance

Esta aplicación verifica conectividad y salud básica. No expone las operaciones destructivas o CRUD del dashboard original. Consultá [consideraciones de implementacion.md](consideraciones%20de%20implementacion.md) antes de usar integraciones reales o desplegar en producción.
