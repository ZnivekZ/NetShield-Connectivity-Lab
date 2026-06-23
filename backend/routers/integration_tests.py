"""Explicit test runner for real external integrations."""

from __future__ import annotations

import asyncio
import ipaddress
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from config import get_settings
from routers.connectivity import classify_error
from services.advanced_integration_service import advanced_integrations
from services.crowdsec_service import get_crowdsec_service
from services.integration_event_hub import integration_event_hub
from services.mikrotik_service import get_mikrotik_service
from services.mock_data import MockData
from services.suricata_eve_service import get_suricata_eve_service
from services.telegram_service import get_telegram_service
from services.wazuh_service import get_wazuh_service

settings = get_settings()
router = APIRouter(prefix="/api/integrations", tags=["Integration tests"])


class TestRunRequest(BaseModel):
    params: dict[str, Any] = Field(default_factory=dict)
    confirm_side_effects: bool = False


def _test(
    test_id: str,
    label: str,
    description: str,
    category: str = "read_only",
    parameters: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "id": test_id,
        "label": label,
        "description": description,
        "category": category,
        "parameters": parameters or [],
    }


TEST_CATALOG: dict[str, dict[str, Any]] = {
    "mikrotik": {
        "label": "MikroTik RouterOS",
        "tests": [
            _test("interfaces", "Interfaces", "Nombre, tipo, estado y dirección MAC."),
            _test("ip_addresses", "Direcciones IP", "Tabla real de IPs asignadas."),
            _test("dhcp_sessions", "Sesiones DHCP activas", "Leases en estado bound o con dirección activa."),
            _test("logs", "Últimos logs", "Últimas 20 entradas del router."),
            _test("ping", "Ping desde el router", "Ejecución remota acotada desde RouterOS.", "active", [
                {"name": "address", "label": "IP destino", "type": "ip", "default": "8.8.8.8", "required": True},
                {"name": "count", "label": "Paquetes", "type": "number", "default": 4, "min": 1, "max": 5},
            ]),
        ],
    },
    "wazuh": {
        "label": "Wazuh",
        "tests": [
            _test("manager", "Manager y versión", "Valida JWT, información y daemons del manager."),
            _test("agents", "Agentes", "Nombre, IP, estado y sistema operativo."),
            _test("alerts", "Últimas alertas", "Consulta filtrada en el Wazuh Indexer.", parameters=[
                {"name": "min_level", "label": "Nivel mínimo", "type": "number", "default": 0, "min": 0, "max": 15},
                {"name": "agent_id", "label": "ID de agente", "type": "text", "default": ""},
            ]),
            _test("rules", "Top reglas activas", "Recorre paginación y ordena por nivel."),
            _test("indexer_stats", "Estadísticas del Indexer", "Prueba separada de cluster, nodos e índices."),
        ],
    },
    "crowdsec": {
        "label": "CrowdSec",
        "tests": [
            _test("version", "Versión y autenticación", "Valida la API key y obtiene build cuando está expuesto."),
            _test("decisions", "Decisiones activas", "IPs actualmente bloqueadas."),
            _test("metrics", "Métricas Prometheus", "Endpoint de métricas separado de la LAPI."),
            _test("ip_blocked", "Consultar IP", "Busca decisiones para una IP concreta.", parameters=[
                {"name": "ip", "label": "Dirección IP", "type": "ip", "default": "8.8.8.8", "required": True},
            ]),
            _test("alerts", "Alertas recientes", "Alertas ordenadas por timestamp."),
        ],
    },
    "glpi": {
        "label": "GLPI",
        "tests": [
            _test("session", "Iniciar sesión", "App Token + User Token con fingerprint seguro.", "lifecycle"),
            _test("computers", "Últimas computadoras", "Diez activos recientes del inventario."),
            _test("tickets", "Tickets abiertos", "Últimos cinco tickets no resueltos."),
            _test("ticket_detail", "Detalle de ticket", "Recurso completo por ID.", parameters=[
                {"name": "ticket_id", "label": "ID de ticket", "type": "number", "default": 1, "min": 1, "required": True},
            ]),
            _test("logout", "Cerrar sesión", "Invalida limpiamente un session token.", "lifecycle"),
        ],
    },
    "suricata": {
        "label": "Suricata eve.json",
        "tests": [
            _test("file", "Archivo eve.json", "Existencia, permisos, tamaño y lectura."),
            _test("alerts", "Últimas alertas", "Últimos diez eventos event_type=alert."),
            _test("signature_summary", "Resumen por firma", "Firmas con mayor cantidad de ocurrencias."),
            _test("source_ip", "Filtrar IP origen", "Busca detecciones de una IP concreta.", parameters=[
                {"name": "ip", "label": "IP origen", "type": "ip", "default": "192.168.1.10", "required": True},
            ]),
            _test("recent", "Últimas dos horas", "Alertas recientes ordenadas por timestamp."),
            _test("stream", "Stream WebSocket", "Estado del tailer de alertas en vivo.", "stream"),
        ],
    },
    "telegram": {
        "label": "Telegram Bot",
        "tests": [
            _test("identity", "Información y permisos", "Valida token, getMe y permisos en el chat."),
            _test("send_text", "Enviar texto", "Mensaje real al chat configurado.", "active", [
                {"name": "text", "label": "Mensaje", "type": "text", "default": "Prueba de conectividad NetShield"},
            ]),
            _test("send_buttons", "Enviar botones inline", "Valida markup enriquecido.", "active", [
                {"name": "text", "label": "Mensaje", "type": "text", "default": "Prueba de botones NetShield"},
            ]),
            _test("updates", "Recibir updates", "Polling sin confirmar offsets y con detección de webhook."),
            _test("send_alert", "Enviar alerta real", "Usa el mismo formateador que el proyecto.", "active"),
        ],
    },
    "geoip": {
        "label": "GeoLite2",
        "tests": [
            _test("files", "Bases MMDB", "Existencia, lectura, carga y metadatos."),
            _test("public_lookup", "IP pública", "Lookup conocido de 8.8.8.8."),
            _test("private_lookup", "IP privada", "Clasificación controlada de 192.168.1.10."),
            _test("invalid_lookup", "IP inválida", "Comprueba que el error es claro y no produce un crash."),
            _test("batch", "Batch de 10 IPs", "Orden, duplicados y rendimiento del lookup local."),
        ],
    },
}

_locks = {name: asyncio.Lock() for name in TEST_CATALOG}


def _mode(service: str) -> str:
    return "mock" if getattr(settings, f"should_mock_{service}") else "real"


def _sanitize(value: Any, depth: int = 0) -> Any:
    if depth > 6:
        return "…"
    if isinstance(value, dict):
        return {
            str(key): "***" if any(marker in str(key).lower() for marker in ("password", "secret", "token", "api_key"))
            else _sanitize(item, depth + 1)
            for key, item in list(value.items())[:100]
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize(item, depth + 1) for item in list(value)[:100]]
    if isinstance(value, str):
        return value[:4000]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:1000]


def _definition(service: str, test_id: str) -> dict[str, Any]:
    catalog = TEST_CATALOG.get(service)
    if not catalog:
        raise HTTPException(status_code=404, detail=f"Integración desconocida: {service}")
    definition = next((item for item in catalog["tests"] if item["id"] == test_id), None)
    if not definition:
        raise HTTPException(status_code=404, detail=f"Prueba desconocida: {service}/{test_id}")
    return definition


def _valid_ip(value: Any, field: str = "ip") -> str:
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError as error:
        raise ValueError(f"{field} debe ser una dirección IP válida") from error


async def _execute(service: str, test_id: str, params: dict[str, Any]) -> tuple[Any, str | None]:
    if service == "mikrotik":
        mikrotik = get_mikrotik_service()
        if test_id == "interfaces":
            rows = await mikrotik.get_interfaces()
            return [{**row, "state": "up" if row.get("running") and not row.get("disabled") else "down"} for row in rows], None
        if test_id == "ip_addresses":
            return await mikrotik.get_ip_addresses(), None
        if test_id == "dhcp_sessions":
            leases = await mikrotik.get_dhcp_leases()
            return [row for row in leases if row.get("status") == "bound" or row.get("active_address")], None
        if test_id == "logs":
            return await mikrotik.get_logs(limit=20), None
        if test_id == "ping":
            return await advanced_integrations.mikrotik_ping(_valid_ip(params.get("address", "8.8.8.8"), "address"), int(params.get("count", 4))), None

    if service == "wazuh":
        wazuh = get_wazuh_service()
        if test_id == "manager":
            health = await wazuh.get_health()
            if not health.get("services") and not health.get("version"):
                raise ConnectionError("Wazuh manager returned no status or version")
            return health, None
        if test_id == "agents":
            return await wazuh.get_agents(), None
        if test_id == "alerts":
            level = int(params.get("min_level", 0))
            return await advanced_integrations.wazuh_indexer_alerts(10, level or None, str(params.get("agent_id", "")) or None), None
        if test_id == "rules":
            return await advanced_integrations.wazuh_top_rules(10), None
        if test_id == "indexer_stats":
            return await advanced_integrations.wazuh_indexer_stats(), None

    if service == "crowdsec":
        crowdsec = get_crowdsec_service()
        if not settings.should_mock_crowdsec and crowdsec._client is None:
            await crowdsec.connect()
        if test_id == "version":
            data = await advanced_integrations.crowdsec_version()
            return data, "La LAPI autenticó correctamente, pero esta versión no expone build." if not data.get("version") else None
        if test_id == "decisions":
            return await crowdsec.get_decisions(), None
        if test_id == "metrics":
            return await advanced_integrations.crowdsec_metrics(), None
        if test_id == "ip_blocked":
            ip = _valid_ip(params.get("ip", "8.8.8.8"))
            decisions = await crowdsec.get_decisions(ip=ip)
            return {"ip": ip, "blocked": bool(decisions), "decisions": decisions}, None
        if test_id == "alerts":
            alerts = await crowdsec.get_alerts(limit=20)
            alerts.sort(key=lambda item: item.get("stop_at", item.get("created_at", "")), reverse=True)
            return alerts[:10], None

    if service == "glpi":
        if test_id == "session":
            data = await advanced_integrations.glpi_open_session()
            if not settings.should_mock_glpi:
                await advanced_integrations.glpi_close_session()
            return data, None
        if test_id == "computers":
            return await advanced_integrations.glpi_computers(), None
        if test_id == "tickets":
            return await advanced_integrations.glpi_open_tickets(), None
        if test_id == "ticket_detail":
            return await advanced_integrations.glpi_ticket(int(params.get("ticket_id", 1))), None
        if test_id == "logout":
            return await advanced_integrations.glpi_close_session(), None

    if service == "suricata":
        if settings.should_mock_suricata:
            if test_id == "file":
                return {"path": settings.suricata_eve_log, "exists": True, "readable": True, "mock": True}, None
            if test_id == "alerts":
                return MockData.suricata.alerts(limit=10), None
            if test_id == "signature_summary":
                return MockData.suricata.top_signatures(limit=10), None
            if test_id == "source_ip":
                return MockData.suricata.alerts(limit=50, src_ip=_valid_ip(params.get("ip", "192.168.1.10"))), None
            if test_id == "recent":
                return MockData.suricata.alerts(limit=50), None
            if test_id == "stream":
                return {"websocket": "/api/integrations/events", "event_type": "suricata_alert", "mock": True}, None
        eve = get_suricata_eve_service()
        if test_id == "file":
            status = await asyncio.to_thread(eve.file_status)
            if not status.get("readable"):
                raise PermissionError(status.get("error") or "eve.json no es legible")
            return status, None
        if test_id == "alerts":
            return await asyncio.to_thread(eve.get_alerts, 10), None
        if test_id == "signature_summary":
            return await asyncio.to_thread(eve.signature_summary, 10), None
        if test_id == "source_ip":
            return await asyncio.to_thread(eve.get_alerts, 100, _valid_ip(params.get("ip", "192.168.1.10")), None), None
        if test_id == "recent":
            return await asyncio.to_thread(eve.get_alerts, 500, None, 2.0), None
        if test_id == "stream":
            status = await asyncio.to_thread(eve.file_status)
            return {"websocket": "/api/integrations/events", "event_type": "suricata_alert", "file": status}, None

    if service == "telegram":
        if test_id == "identity":
            return await advanced_integrations.telegram_identity(), None
        if test_id == "send_text":
            return await advanced_integrations.telegram_send_text(str(params.get("text", "Prueba de conectividad NetShield"))), None
        if test_id == "send_buttons":
            return await advanced_integrations.telegram_send_buttons(str(params.get("text", "Prueba de botones NetShield"))), None
        if test_id == "updates":
            return await advanced_integrations.telegram_updates(), None
        if test_id == "send_alert":
            return await advanced_integrations.telegram_send_real_alert(), None

    if service == "geoip":
        if test_id == "files":
            return advanced_integrations.geoip_file_status(), None
        if test_id == "public_lookup":
            return advanced_integrations.geoip_lookup("8.8.8.8"), None
        if test_id == "private_lookup":
            return advanced_integrations.geoip_lookup("192.168.1.10"), None
        if test_id == "invalid_lookup":
            try:
                advanced_integrations.geoip_lookup("999.abc.1.1")
            except ValueError as error:
                return {"controlled_error": str(error), "crashed": False}, None
            raise AssertionError("La IP inválida fue aceptada inesperadamente")
        if test_id == "batch":
            return advanced_integrations.geoip_batch([
                "8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222", "192.168.1.10",
                "10.0.0.1", "8.8.4.4", "1.0.0.1", "8.8.8.8", "172.16.0.10",
            ]), None

    raise HTTPException(status_code=404, detail=f"Prueba no implementada: {service}/{test_id}")


async def run_test(service: str, test_id: str, request: TestRunRequest) -> dict[str, Any]:
    definition = _definition(service, test_id)
    if definition["category"] == "active":
        if not request.confirm_side_effects:
            raise HTTPException(status_code=409, detail="La prueba activa requiere confirmación explícita")
        if not settings.allow_side_effect_tests:
            raise HTTPException(status_code=403, detail="ALLOW_SIDE_EFFECT_TESTS=false; la acción externa está deshabilitada")

    started = time.perf_counter()
    started_at = datetime.now(timezone.utc).isoformat()
    run_id = str(uuid.uuid4())
    mode = _mode(service)
    try:
        async with _locks[service]:
            data, warning = await asyncio.wait_for(
                _execute(service, test_id, request.params),
                timeout=settings.integration_test_timeout_seconds,
            )
        status = "mock" if mode == "mock" else "partial" if warning else "passed"
        result = {
            "run_id": run_id,
            "service": service,
            "test_id": test_id,
            "label": definition["label"],
            "category": definition["category"],
            "status": status,
            "mode": mode,
            "started_at": started_at,
            "duration_ms": round((time.perf_counter() - started) * 1000, 1),
            "summary": warning or "Prueba completada correctamente",
            "data": _sanitize(data),
            "diagnostic": None,
        }
    except HTTPException:
        raise
    except Exception as error:
        result = {
            "run_id": run_id,
            "service": service,
            "test_id": test_id,
            "label": definition["label"],
            "category": definition["category"],
            "status": "failed",
            "mode": mode,
            "started_at": started_at,
            "duration_ms": round((time.perf_counter() - started) * 1000, 1),
            "summary": "La prueba no pudo completarse",
            "data": None,
            "diagnostic": classify_error(error),
        }
    await integration_event_hub.broadcast({"type": "integration_test_result", "data": result})
    return result


@router.get("/{service}/tests")
async def list_tests(service: str) -> dict[str, Any]:
    service = service.lower()
    if service not in TEST_CATALOG:
        raise HTTPException(status_code=404, detail=f"Integración desconocida: {service}")
    return {
        "success": True,
        "data": {
            "service": service,
            "label": TEST_CATALOG[service]["label"],
            "mode": _mode(service),
            "side_effects_enabled": settings.allow_side_effect_tests,
            "tests": TEST_CATALOG[service]["tests"],
        },
        "error": None,
    }


@router.post("/{service}/tests/{test_id}/run")
async def run_one(service: str, test_id: str, request: TestRunRequest) -> dict[str, Any]:
    result = await run_test(service.lower(), test_id, request)
    return {"success": True, "data": result, "error": None}


@router.post("/{service}/suite")
async def run_safe_suite(service: str) -> dict[str, Any]:
    service = service.lower()
    catalog = TEST_CATALOG.get(service)
    if not catalog:
        raise HTTPException(status_code=404, detail=f"Integración desconocida: {service}")
    safe_tests = [item for item in catalog["tests"] if item["category"] != "active" and not item["parameters"]]
    results = [await run_test(service, item["id"], TestRunRequest()) for item in safe_tests]
    return {
        "success": True,
        "data": {
            "service": service,
            "results": results,
            "passed": sum(item["status"] in ("passed", "mock") for item in results),
            "failed": sum(item["status"] == "failed" for item in results),
        },
        "error": None,
    }


@router.websocket("/events")
async def integration_events(websocket: WebSocket) -> None:
    await integration_event_hub.connect(websocket)
    try:
        await websocket.send_json({"type": "integration_ready", "data": {"connected": True}})
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        await integration_event_hub.disconnect(websocket)
    except Exception:
        await integration_event_hub.disconnect(websocket)
