"""API de observabilidad para las integraciones de ciberseguridad."""

from __future__ import annotations

import asyncio
import socket
import ssl
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

import httpx
import structlog
from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect

from config import get_settings
from services.crowdsec_service import get_crowdsec_service
from services.geoip_downloader import GeoIPDownloadError
from services.geoip_service import GeoIPService
from services.glpi_service import get_glpi_service
from services.mikrotik_service import get_mikrotik_service
from services.suricata_eve_service import get_suricata_eve_service
from services.suricata_service import get_suricata_service
from services.telegram_service import get_telegram_service
from services.wazuh_service import get_wazuh_service

logger = structlog.get_logger(__name__)
settings = get_settings()
router = APIRouter(prefix="/api/connectivity", tags=["Connectivity"])

SERVICE_CATALOG: dict[str, dict[str, str]] = {
    "mikrotik": {
        "label": "MikroTik RouterOS",
        "category": "Red y perímetro",
        "description": "Router, firewall y telemetría de red mediante RouterOS API.",
    },
    "wazuh": {
        "label": "Wazuh SIEM",
        "category": "SIEM y endpoints",
        "description": "Estado del manager y sus daemons de seguridad.",
    },
    "crowdsec": {
        "label": "CrowdSec",
        "category": "Reputación y respuesta",
        "description": "Local API, decisiones activas y reputación colaborativa.",
    },
    "glpi": {
        "label": "GLPI",
        "category": "Activos e ITSM",
        "description": "Inventario, activos y mesa de ayuda mediante API REST.",
    },
    "suricata": {
        "label": "Suricata IDS/IPS",
        "category": "Detección de red",
        "description": "Motor de inspección y métricas mediante Unix socket.",
    },
    "telegram": {
        "label": "Telegram Bot",
        "category": "Notificaciones",
        "description": "Canal de alertas y operación mediante Bot API.",
    },
    "geoip": {
        "label": "MaxMind GeoIP",
        "category": "Enriquecimiento",
        "description": "Bases locales GeoLite2 City y ASN.",
    },
}

_latest_results: dict[str, dict[str, Any]] = {}
_history: deque[dict[str, Any]] = deque(maxlen=100)
_check_locks = {name: asyncio.Lock() for name in SERVICE_CATALOG}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _mode(service: str) -> str:
    return "mock" if getattr(settings, f"should_mock_{service}") else "real"


def _redact(text: str) -> str:
    safe = text
    secrets = (
        settings.mikrotik_password,
        settings.wazuh_password,
        settings.glpi_app_token,
        settings.glpi_user_token,
        settings.crowdsec_api_key,
        settings.telegram_bot_token,
        settings.telegram_webhook_secret,
        settings.maxmind_license_key,
    )
    for secret in secrets:
        if secret:
            safe = safe.replace(secret, "***")
    return safe[:1200]


def _sample(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "…"
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in list(value.items())[:24]:
            lowered = str(key).lower()
            if any(marker in lowered for marker in ("password", "secret", "token", "api_key")):
                result[str(key)] = "***"
            else:
                result[str(key)] = _sample(item, depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [_sample(item, depth + 1) for item in list(value)[:5]]
    if isinstance(value, str):
        return _redact(value[:500])
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return _redact(str(value))


def classify_error(error: Exception | str) -> dict[str, Any]:
    raw = _redact(str(error))
    lowered = raw.lower()

    if isinstance(error, GeoIPDownloadError) and error.code == "configuration":
        code, title = "configuration", "Configuración de GeoLite2 incompleta"
        suggestions = ["Configurá MAXMIND_LICENSE_KEY.", "Confirmá que GEOIP_AUTO_DOWNLOAD esté activo.", "O instalá manualmente ambas bases .mmdb."]
    elif isinstance(error, GeoIPDownloadError) and error.code == "authentication":
        code, title = "authentication", "MaxMind rechazó la licencia"
        suggestions = ["Verificá la licencia de MaxMind.", "Confirmá acceso a GeoLite2.", "Rotá la licencia si fue revocada o expuesta."]
    elif isinstance(error, GeoIPDownloadError) and error.code == "permission":
        code, title = "permission", "No se pueden guardar las bases GeoLite2"
        suggestions = ["Revisá permisos del directorio de destino.", "En Docker, montá GeoIP con escritura para UID 10001.", "Confirmá espacio disponible."]
    elif isinstance(error, GeoIPDownloadError) and error.code == "timeout":
        code, title = "timeout", "La descarga de GeoLite2 agotó el tiempo"
        suggestions = ["Revisá salida HTTPS y proxy.", "Aumentá GEOIP_DOWNLOAD_TIMEOUT_SECONDS.", "Volvé a intentar cuando la conexión sea estable."]
    elif isinstance(error, GeoIPDownloadError):
        code, title = error.code, "Descarga o instalación de GeoLite2 fallida"
        suggestions = ["Leé la causa informada en la tarjeta.", "Revisá DNS, salida HTTPS y espacio en disco.", "Consultá los logs del backend para ubicar la fase exacta."]
    elif isinstance(error, (asyncio.TimeoutError, TimeoutError, httpx.TimeoutException)) or "timed out" in lowered or "timeout" in lowered:
        code, title = "timeout", "Tiempo de espera agotado"
        suggestions = ["Verificá que el servicio esté iniciado.", "Revisá rutas, firewall y latencia de red.", "Confirmá host y puerto configurados."]
    elif isinstance(error, socket.gaierror) or any(term in lowered for term in ("name or service not known", "getaddrinfo", "nodename nor servname", "no such host")):
        code, title = "dns", "No se pudo resolver el host"
        suggestions = ["Revisá el nombre DNS configurado.", "Probá resolver el host desde el backend.", "Usá una IP accesible si no existe DNS interno."]
    elif isinstance(error, ssl.SSLError) or any(term in lowered for term in ("certificate verify failed", "ssl", "tls")):
        code, title = "tls", "Error de certificado o TLS"
        suggestions = ["Validá el certificado del servicio.", "Comprobá fecha y hora del host.", "En laboratorio, revisá la opción de verificación SSL."]
    elif isinstance(error, PermissionError) or "permission denied" in lowered:
        code, title = "permission", "Permiso insuficiente"
        suggestions = ["Revisá permisos del usuario del backend.", "Para Suricata, habilitá lectura del Unix socket.", "Confirmá grupos y ownership del recurso."]
    elif isinstance(error, FileNotFoundError) or any(term in lowered for term in ("no such file", "not found", "base geoip no cargada")):
        code, title = "missing_resource", "Recurso local ausente"
        suggestions = ["Confirmá la ruta configurada.", "Montá el socket o las bases dentro del contenedor.", "Verificá que el archivo exista antes de iniciar el modo real."]
    elif isinstance(error, ConnectionRefusedError) or "connection refused" in lowered:
        code, title = "connection_refused", "Conexión rechazada"
        suggestions = ["Iniciá el servicio remoto.", "Confirmá que escucha en el puerto configurado.", "Revisá reglas de firewall y publicación de puertos."]
    elif isinstance(error, httpx.HTTPStatusError) and error.response.status_code in (401, 403) or any(term in lowered for term in ("401", "403", "unauthorized", "forbidden", "authentication")):
        code, title = "authentication", "Credenciales rechazadas"
        suggestions = ["Revisá usuario, contraseña o token.", "Confirmá que la credencial no haya expirado.", "Verificá permisos de API del usuario."]
    elif any(term in lowered for term in ("not configured", "no configurado", "credenciales incompletas")):
        code, title = "configuration", "Configuración incompleta"
        suggestions = ["Completá las variables requeridas en el archivo .env.", "Reiniciá el backend después del cambio.", "Usá modo mock mientras no haya credenciales reales."]
    else:
        code, title = "unavailable", "Servicio no disponible"
        suggestions = ["Revisá el detalle técnico y los logs del backend.", "Confirmá conectividad desde el host que ejecuta el backend.", "Probá nuevamente después de validar la configuración."]

    return {
        "code": code,
        "title": title,
        "message": raw or title,
        "suggestions": suggestions,
        "technical_detail": raw or error.__class__.__name__ if isinstance(error, Exception) else raw,
    }


def _configuration_problem(service: str) -> str | None:
    if _mode(service) == "mock":
        return None
    required: dict[str, tuple[tuple[str, str], ...]] = {
        "mikrotik": (("MIKROTIK_USER", settings.mikrotik_user), ("MIKROTIK_PASSWORD", settings.mikrotik_password)),
        "wazuh": (("WAZUH_USER", settings.wazuh_user), ("WAZUH_PASSWORD", settings.wazuh_password)),
        "crowdsec": (("CROWDSEC_API_KEY", settings.crowdsec_api_key),),
        "glpi": (("GLPI_APP_TOKEN", settings.glpi_app_token), ("GLPI_USER_TOKEN", settings.glpi_user_token)),
        "telegram": (("TELEGRAM_BOT_TOKEN", settings.telegram_bot_token),),
    }
    missing = [name for name, value in required.get(service, ()) if not value]
    return f"Credenciales incompletas: {', '.join(missing)}" if missing else None


async def _check_mikrotik() -> dict[str, Any]:
    data = await get_mikrotik_service().get_system_health()
    if not data:
        raise ConnectionError("MikroTik no devolvió métricas de sistema")
    return data


async def _check_wazuh() -> dict[str, Any]:
    data = await get_wazuh_service().get_health()
    if not data.get("services") and not data.get("version"):
        raise ConnectionError("Wazuh no devolvió información del manager")
    return data


async def _check_crowdsec() -> dict[str, Any]:
    service = get_crowdsec_service()
    if not settings.should_mock_crowdsec and service._client is None:  # cliente lazy del servicio original
        await service.connect()
    decisions = await service.get_decisions()
    return {"reachable": True, "active_decisions": len(decisions), "decisions": decisions[:3]}


async def _check_glpi() -> dict[str, Any]:
    available = await get_glpi_service().is_available()
    if not available:
        raise ConnectionError("GLPI no respondió al chequeo de disponibilidad")
    return {"reachable": True, "base_url": settings.glpi_base_url}


async def _check_suricata() -> dict[str, Any]:
    data = await get_suricata_service().get_engine_stats()
    if not data:
        raise ConnectionError("Suricata no devolvió contadores del motor")
    return data


async def _check_telegram() -> dict[str, Any]:
    service = get_telegram_service()
    if not settings.should_mock_telegram and service._bot is None:  # cliente lazy del servicio original
        await service.connect()
    data = await service.get_status()
    if not settings.should_mock_telegram and not data.get("connected"):
        raise ConnectionError("Telegram Bot API no confirmó la conexión")
    return data


async def _check_geoip() -> dict[str, Any]:
    if not GeoIPService._initialized:
        await asyncio.to_thread(GeoIPService.initialize)
    data = GeoIPService.get_db_status()
    if settings.should_mock_geoip:
        return data

    city_loaded = data.get("city_db", {}).get("loaded", False)
    asn_loaded = data.get("asn_db", {}).get("loaded", False)
    if not (city_loaded and asn_loaded):
        async def publish_progress(progress: dict[str, Any]) -> None:
            await hub.broadcast({"type": "geoip_download", "data": progress})

        await GeoIPService.ensure_databases(publish_progress)
        data = GeoIPService.get_db_status()
        city_loaded = data.get("city_db", {}).get("loaded", False)
        asn_loaded = data.get("asn_db", {}).get("loaded", False)

    if not city_loaded and not asn_loaded:
        raise FileNotFoundError("No se pudo cargar ninguna base GeoLite2 después del aprovisionamiento automático.")
    data["partial"] = not (city_loaded and asn_loaded)
    return data

CHECKERS: dict[str, Callable[[], Awaitable[dict[str, Any]]]] = {
    "mikrotik": _check_mikrotik,
    "wazuh": _check_wazuh,
    "crowdsec": _check_crowdsec,
    "glpi": _check_glpi,
    "suricata": _check_suricata,
    "telegram": _check_telegram,
    "geoip": _check_geoip,
}


class ConnectionHub:
    def __init__(self) -> None:
        self.connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.connections.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.connections:
            self.connections.remove(websocket)

    async def broadcast(self, message: dict[str, Any]) -> None:
        stale: list[WebSocket] = []
        for websocket in self.connections:
            try:
                await websocket.send_json(message)
            except Exception:
                stale.append(websocket)
        for websocket in stale:
            self.disconnect(websocket)


hub = ConnectionHub()


def _summary() -> dict[str, int]:
    counts = {"online": 0, "degraded": 0, "offline": 0, "mock": 0, "unconfigured": 0, "pending": 0}
    for service in SERVICE_CATALOG:
        status = _latest_results.get(service, {}).get("status", "pending")
        counts[status] = counts.get(status, 0) + 1
    counts["total"] = len(SERVICE_CATALOG)
    return counts


def _snapshot() -> dict[str, Any]:
    return {
        "services": [_latest_results.get(name, _pending_result(name)) for name in SERVICE_CATALOG],
        "summary": _summary(),
        "history": list(_history)[-30:][::-1],
        "updated_at": max((item.get("checked_at", "") for item in _latest_results.values()), default=None),
    }


def _pending_result(service: str) -> dict[str, Any]:
    return {
        "service": service,
        **SERVICE_CATALOG[service],
        "status": "pending",
        "mode": _mode(service),
        "checked_at": None,
        "latency_ms": None,
        "message": "Aún no verificado",
        "sample": _sample(GeoIPService.get_db_status()) if service == "geoip" else None,
        "diagnostic": None,
    }


async def check_service(service: str) -> dict[str, Any]:
    if service not in CHECKERS:
        raise HTTPException(status_code=404, detail=f"Servicio desconocido: {service}")

    async with _check_locks[service]:
        started = time.perf_counter()
        checked_at = _now()
        mode = _mode(service)
        problem = _configuration_problem(service)

        if problem:
            result = {
                "service": service,
                **SERVICE_CATALOG[service],
                "status": "unconfigured",
                "mode": mode,
                "checked_at": checked_at,
                "latency_ms": 0,
                "message": problem,
                "sample": None,
                "diagnostic": classify_error(problem),
            }
        else:
            try:
                timeout = (
                    settings.geoip_download_timeout_seconds + 30
                    if service == "geoip" and mode == "real"
                    else settings.connectivity_timeout_seconds
                )
                data = await asyncio.wait_for(CHECKERS[service](), timeout=timeout)
                status = "mock" if mode == "mock" else "degraded" if data.get("partial") else "online"
                latency = round((time.perf_counter() - started) * 1000, 1)
                result = {
                    "service": service,
                    **SERVICE_CATALOG[service],
                    "status": status,
                    "mode": mode,
                    "checked_at": checked_at,
                    "latency_ms": latency,
                    "message": "Datos simulados disponibles" if mode == "mock" else "Conexión verificada",
                    "sample": _sample(data),
                    "diagnostic": None,
                }
            except Exception as error:
                latency = round((time.perf_counter() - started) * 1000, 1)
                result = {
                    "service": service,
                    **SERVICE_CATALOG[service],
                    "status": (
                        "unconfigured"
                        if isinstance(error, GeoIPDownloadError) and error.code == "configuration"
                        else "offline"
                    ),
                    "mode": mode,
                    "checked_at": checked_at,
                    "latency_ms": latency,
                    "message": "No fue posible verificar la integración",
                    "sample": (
                        _sample(GeoIPService.get_db_status())
                        if service == "geoip"
                        else None
                    ),
                    "diagnostic": classify_error(error),
                }
                logger.warning("connectivity_check_failed", service=service, error=_redact(str(error)))

        _latest_results[service] = result
        _history.append({
            "service": service,
            "label": SERVICE_CATALOG[service]["label"],
            "status": result["status"],
            "mode": result["mode"],
            "checked_at": result["checked_at"],
            "latency_ms": result["latency_ms"],
            "message": result["message"],
        })
        await hub.broadcast({"type": "connectivity_update", "data": result})
        return result


@router.get("/services")
async def list_services() -> dict[str, Any]:
    return {"success": True, "data": _snapshot(), "error": None}


@router.get("/status")
async def latest_status() -> dict[str, Any]:
    return {"success": True, "data": _snapshot(), "error": None}


@router.post("/check")
async def check_all_services() -> dict[str, Any]:
    await asyncio.gather(*(check_service(service) for service in SERVICE_CATALOG))
    snapshot = _snapshot()
    await hub.broadcast({"type": "connectivity_snapshot", "data": snapshot})
    return {"success": True, "data": snapshot, "error": None}


@router.post("/check/{service}")
async def check_one_service(service: str) -> dict[str, Any]:
    result = await check_service(service.lower())
    return {"success": True, "data": result, "error": None}


@router.get("/sample/{service}")
async def get_service_sample(service: str) -> dict[str, Any]:
    service = service.lower()
    if service not in SERVICE_CATALOG:
        raise HTTPException(status_code=404, detail=f"Servicio desconocido: {service}")
    result = _latest_results.get(service)
    if result is None:
        result = await check_service(service)
    return {
        "success": True,
        "data": {
            "service": service,
            "checked_at": result["checked_at"],
            "status": result["status"],
            "sample": result["sample"],
        },
        "error": None,
    }


@router.websocket("/ws")
async def connectivity_websocket(websocket: WebSocket) -> None:
    await hub.connect(websocket)
    try:
        await websocket.send_json({"type": "connectivity_snapshot", "data": _snapshot()})
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        hub.disconnect(websocket)
    except Exception:
        hub.disconnect(websocket)

