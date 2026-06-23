"""Adapters used by the explicit, advanced integration test runner."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import re
import time
from pathlib import Path
from typing import Any

import httpx

from config import get_settings
from services.crowdsec_service import get_crowdsec_service
from services.geoip_service import GeoIPService
from services.glpi_service import get_glpi_service
from services.mikrotik_service import get_mikrotik_service
from services.telegram_service import get_telegram_service
from services.wazuh_service import get_wazuh_service


class UnsupportedCapability(RuntimeError):
    """The remote product/version does not expose the requested capability."""


class AdvancedIntegrationService:
    def __init__(self) -> None:
        self.settings = get_settings()
        self._indexer_client: httpx.AsyncClient | None = None

    async def close(self) -> None:
        if self._indexer_client and not self._indexer_client.is_closed:
            await self._indexer_client.aclose()
        self._indexer_client = None

    # MikroTik -------------------------------------------------------------

    async def mikrotik_ping(self, address: str, count: int = 4) -> dict[str, Any]:
        target = str(ipaddress.ip_address(address))
        count = max(1, min(int(count), 5))
        if self.settings.should_mock_mikrotik:
            return {
                "target": target,
                "sent": count,
                "received": count,
                "packet_loss_percent": 0,
                "average_ms": 12.4,
                "replies": [{"seq": index, "time_ms": 10 + index} for index in range(count)],
            }

        service = get_mikrotik_service()
        await service._ensure_connected()

        def execute() -> list[dict[str, Any]]:
            resource = service._api.get_binary_resource("/")
            result = resource.call("ping", {"address": target, "count": str(count)})
            return result if isinstance(result, list) else []

        async with service._api_lock:
            replies = await asyncio.get_running_loop().run_in_executor(None, execute)
        times: list[float] = []
        normalized: list[dict[str, Any]] = []
        for index, reply in enumerate(replies):
            raw_time = str(reply.get("time", "")).replace("ms", "")
            try:
                elapsed = float(raw_time)
                times.append(elapsed)
            except ValueError:
                elapsed = None
            normalized.append({
                "seq": reply.get("seq", index),
                "host": reply.get("host", target),
                "time_ms": elapsed,
                "status": reply.get("status", "reply"),
            })
        received = len(times)
        return {
            "target": target,
            "sent": count,
            "received": received,
            "packet_loss_percent": round((count - received) * 100 / count, 1),
            "average_ms": round(sum(times) / received, 2) if received else None,
            "replies": normalized,
        }

    # Wazuh ----------------------------------------------------------------

    def _indexer_verify(self) -> bool | str:
        if self.settings.wazuh_indexer_ca_path:
            return self.settings.wazuh_indexer_ca_path
        return self.settings.wazuh_indexer_verify_ssl

    def _get_indexer_client(self) -> httpx.AsyncClient:
        if not self.settings.wazuh_indexer_url:
            raise RuntimeError("WAZUH_INDEXER_URL no está configurado")
        if not self.settings.wazuh_indexer_user or not self.settings.wazuh_indexer_password:
            raise RuntimeError("Credenciales del Wazuh Indexer incompletas")
        if self._indexer_client is None or self._indexer_client.is_closed:
            self._indexer_client = httpx.AsyncClient(
                base_url=self.settings.wazuh_indexer_url.rstrip("/"),
                auth=(self.settings.wazuh_indexer_user, self.settings.wazuh_indexer_password),
                verify=self._indexer_verify(),
                timeout=httpx.Timeout(30.0, connect=10.0),
            )
        return self._indexer_client

    async def wazuh_indexer_alerts(
        self,
        limit: int = 10,
        min_level: int | None = None,
        agent_id: str | None = None,
    ) -> list[dict[str, Any]]:
        if self.settings.should_mock_wazuh:
            return (await get_wazuh_service().get_alerts(limit=limit, level_min=min_level))[:limit]
        filters: list[dict[str, Any]] = []
        if min_level is not None:
            filters.append({"range": {"rule.level": {"gte": int(min_level)}}})
        if agent_id:
            filters.append({"term": {"agent.id": agent_id}})
        query: dict[str, Any] = {"match_all": {}} if not filters else {"bool": {"filter": filters}}
        response = await self._get_indexer_client().post(
            "/wazuh-alerts-*/_search",
            json={"size": max(1, min(limit, 100)), "sort": [{"timestamp": "desc"}], "query": query},
        )
        response.raise_for_status()
        hits = response.json().get("hits", {}).get("hits", [])
        return [
            {
                "id": hit.get("_id"),
                "timestamp": source.get("timestamp"),
                "rule": source.get("rule", {}),
                "agent": source.get("agent", {}),
                "manager": source.get("manager", {}),
                "source": source.get("location", ""),
                "src_ip": source.get("data", {}).get("srcip", source.get("src_ip", "")),
                "full_log": source.get("full_log", "")[:1000],
            }
            for hit in hits
            for source in [hit.get("_source", {})]
        ]

    async def wazuh_top_rules(self, limit: int = 10) -> dict[str, Any]:
        if self.settings.should_mock_wazuh:
            rules = [
                {"id": 5710 + index, "level": 15 - index, "description": f"Regla Wazuh simulada {index + 1}", "status": "enabled"}
                for index in range(limit)
            ]
            return {"rules": rules, "pages_read": 1, "total": len(rules)}
        service = get_wazuh_service()
        offset = 0
        page_size = 100
        pages = 0
        collected: list[dict[str, Any]] = []
        total = 0
        while pages < 10:
            payload = await service._api_request(
                "GET",
                "/rules",
                params={"limit": page_size, "offset": offset, "status": "enabled", "sort": "-level"},
            )
            data = payload.get("data", {})
            items = data.get("affected_items", [])
            total = int(data.get("total_affected_items", len(items)))
            collected.extend(item for item in items if item.get("status", "enabled") == "enabled")
            pages += 1
            offset += len(items)
            if offset >= total or not items:
                break
        collected.sort(key=lambda item: int(item.get("level", 0)), reverse=True)
        return {"rules": collected[:limit], "pages_read": pages, "total": total}

    async def wazuh_indexer_stats(self) -> dict[str, Any]:
        if self.settings.should_mock_wazuh:
            return {
                "cluster": {"status": "green", "number_of_nodes": 1, "active_shards": 12},
                "indices": [{"index": "wazuh-alerts-4.x-2026.06.23", "docs.count": "3241", "store.size": "18mb"}],
                "nodes": {"count": 1},
            }
        client = self._get_indexer_client()
        cluster_response, indices_response, nodes_response = await asyncio.gather(
            client.get("/_cluster/health"),
            client.get("/_cat/indices/wazuh-alerts-*", params={"format": "json", "bytes": "b"}),
            client.get("/_nodes/stats/indices,fs"),
        )
        for response in (cluster_response, indices_response, nodes_response):
            response.raise_for_status()
        nodes_payload = nodes_response.json()
        return {
            "cluster": cluster_response.json(),
            "indices": indices_response.json()[:50],
            "nodes": {
                "count": nodes_payload.get("_nodes", {}).get("total", 0),
                "successful": nodes_payload.get("_nodes", {}).get("successful", 0),
            },
        }

    # CrowdSec -------------------------------------------------------------

    async def _ensure_crowdsec(self) -> Any:
        service = get_crowdsec_service()
        if not self.settings.should_mock_crowdsec and service._client is None:
            await service.connect()
        return service

    async def crowdsec_metrics(self) -> dict[str, Any]:
        if self.settings.should_mock_crowdsec:
            return {
                "endpoint": self.settings.crowdsec_metrics_url,
                "metric_count": 4,
                "metrics": {
                    "cs_lapi_decisions": 5,
                    "cs_alerts": 23,
                    "cs_bouncers": 1,
                    "cs_build_info": 1,
                },
                "build": {"version": "1.6.0-mock"},
            }
        async with httpx.AsyncClient(timeout=httpx.Timeout(10.0)) as client:
            response = await client.get(self.settings.crowdsec_metrics_url)
            response.raise_for_status()
        metrics: dict[str, float] = {}
        build: dict[str, str] = {}
        for line in response.text.splitlines():
            if not line or line.startswith("#"):
                continue
            match = re.match(r"^([a-zA-Z_:][\w:]*)({[^}]*})?\s+([-+\w.]+)", line)
            if not match:
                continue
            name, labels, value = match.groups()
            try:
                metrics.setdefault(name, float(value))
            except ValueError:
                continue
            if labels and ("build_info" in name or name.endswith("_info")):
                build.update(dict(re.findall(r'(\w+)="([^"]*)"', labels)))
        return {
            "endpoint": self.settings.crowdsec_metrics_url,
            "metric_count": len(metrics),
            "metrics": dict(list(metrics.items())[:100]),
            "build": build,
        }

    async def crowdsec_version(self) -> dict[str, Any]:
        service = await self._ensure_crowdsec()
        await service.get_decisions()
        result = {"authenticated": True, "version": None, "source": "not_exposed_by_lapi"}
        try:
            metrics = await self.crowdsec_metrics()
            build = metrics.get("build", {})
            version = build.get("version") or build.get("build_version")
            if version:
                result.update({"version": version, "source": "prometheus"})
        except Exception:
            pass
        return result

    # GLPI -----------------------------------------------------------------

    async def glpi_open_session(self) -> dict[str, Any]:
        if self.settings.should_mock_glpi:
            return {"authenticated": True, "token_fingerprint": "mock-session", "token_length": 32}
        service = get_glpi_service()
        token = await service._init_session()
        service._session_token = token
        return {
            "authenticated": True,
            "token_fingerprint": hashlib.sha256(token.encode()).hexdigest()[:12],
            "token_length": len(token),
        }

    async def glpi_close_session(self) -> dict[str, Any]:
        service = get_glpi_service()
        if self.settings.should_mock_glpi:
            return {"closed": True, "mock": True}
        if service._session_token is None:
            await self.glpi_open_session()
        await service.kill_session()
        if service._session_token is not None:
            raise RuntimeError("GLPI did not confirm session closure")
        return {"closed": True}

    async def glpi_computers(self) -> list[dict[str, Any]]:
        service = get_glpi_service()
        try:
            computers = await service.get_computers(limit=10)
            return sorted(computers, key=lambda item: item.get("last_update", ""), reverse=True)[:10]
        finally:
            if not self.settings.should_mock_glpi:
                await service.kill_session()

    async def glpi_open_tickets(self) -> list[dict[str, Any]]:
        service = get_glpi_service()
        try:
            tickets = await service.get_tickets(limit=50)
            opened = [ticket for ticket in tickets if int(ticket.get("status_id", 1)) in (1, 2, 3, 4)]
            return sorted(opened, key=lambda item: item.get("created_at", ""), reverse=True)[:5]
        finally:
            if not self.settings.should_mock_glpi:
                await service.kill_session()

    async def glpi_ticket(self, ticket_id: int) -> dict[str, Any]:
        if ticket_id <= 0:
            raise ValueError("ticket_id debe ser un entero positivo")
        service = get_glpi_service()
        try:
            return await service.get_ticket(ticket_id)
        finally:
            if not self.settings.should_mock_glpi:
                await service.kill_session()

    # Telegram -------------------------------------------------------------

    async def _ensure_telegram(self) -> Any:
        service = get_telegram_service()
        if not self.settings.should_mock_telegram and service._bot is None:
            await service.connect()
        if not self.settings.should_mock_telegram and service._bot is None:
            raise RuntimeError("Telegram Bot no pudo inicializarse")
        return service

    async def telegram_identity(self) -> dict[str, Any]:
        service = await self._ensure_telegram()
        if self.settings.should_mock_telegram:
            status = await service.get_status()
            return {
                **status,
                "bot": {"id": 123456, "username": "netshield_mock_bot", "can_join_groups": True},
                "chat_permissions": {"status": "administrator", "can_post_messages": True},
            }
        me = await service._bot.get_me()
        permissions = None
        if self.settings.telegram_chat_id:
            member = await service._bot.get_chat_member(self.settings.telegram_chat_id, me.id)
            permissions = member.to_dict()
        return {
            "bot": me.to_dict(),
            "configured_chat_id": self.settings.telegram_chat_id or None,
            "chat_permissions": permissions,
        }

    async def telegram_send_text(self, text: str) -> dict[str, Any]:
        service = await self._ensure_telegram()
        result = await service.send_message(text=text[:1000], message_type="connectivity_test")
        if not result.get("ok", True):
            raise RuntimeError(result.get("error", "Telegram rechazó el mensaje"))
        return result

    async def telegram_send_buttons(self, text: str) -> dict[str, Any]:
        service = await self._ensure_telegram()
        if self.settings.should_mock_telegram:
            return {"ok": True, "message_id": 9002, "buttons": ["Ver panel", "Confirmar"], "mock": True}
        from telegram import InlineKeyboardButton, InlineKeyboardMarkup

        message = await service._bot.send_message(
            chat_id=self.settings.telegram_chat_id,
            text=text[:1000],
            parse_mode="HTML",
            reply_markup=InlineKeyboardMarkup([[
                InlineKeyboardButton("Ver panel", url="https://example.invalid/netshield"),
                InlineKeyboardButton("Confirmar", callback_data="netshield_test_confirm"),
            ]]),
        )
        return {"ok": True, "message_id": message.message_id, "buttons": ["Ver panel", "Confirmar"]}

    async def telegram_updates(self) -> dict[str, Any]:
        service = await self._ensure_telegram()
        if self.settings.should_mock_telegram:
            return {"webhook_active": False, "updates": [], "note": "No hay updates simulados pendientes"}
        webhook = await service._bot.get_webhook_info()
        if webhook.url:
            return {
                "webhook_active": True,
                "webhook_url": webhook.url,
                "updates": [],
                "warning": "getUpdates no se ejecutó porque el bot tiene un webhook activo",
            }
        updates = await service._bot.get_updates(
            timeout=max(0, min(self.settings.telegram_updates_timeout_seconds, 15)),
            allowed_updates=["message", "callback_query"],
        )
        return {
            "webhook_active": False,
            "updates": [update.to_dict() for update in updates[-20:]],
            "confirmed": False,
        }

    async def telegram_send_real_alert(self) -> dict[str, Any]:
        service = await self._ensure_telegram()
        result = await service.send_alert({
            "title": "Prueba de integración NetShield",
            "severity": "high",
            "source": "Connectivity Lab",
            "description": "Alerta de prueba de punta a punta. No representa un incidente real.",
            "ip": "203.0.113.10",
            "action_taken": "Sólo notificación de prueba",
        })
        if not result.get("ok", True):
            raise RuntimeError(result.get("error", "Telegram rechazó la alerta"))
        return result

    # GeoIP ---------------------------------------------------------------

    @staticmethod
    def geoip_lookup(value: str) -> dict[str, Any]:
        try:
            address = ipaddress.ip_address(value)
        except ValueError as error:
            raise ValueError(f"IP inválida: {value}") from error
        result = dict(GeoIPService.lookup(str(address)))
        result["scope"] = "private" if address.is_private else "public"
        return result

    @staticmethod
    def geoip_batch(values: list[str]) -> dict[str, Any]:
        if not values or len(values) > 50:
            raise ValueError("El batch debe contener entre 1 y 50 IPs")
        started = time.perf_counter()
        results = [AdvancedIntegrationService.geoip_lookup(value) for value in values]
        duration_ms = (time.perf_counter() - started) * 1000
        return {
            "count": len(results),
            "duration_ms": round(duration_ms, 3),
            "average_ms": round(duration_ms / len(results), 3),
            "results": results,
        }

    @staticmethod
    def geoip_file_status() -> dict[str, Any]:
        status = GeoIPService.get_db_status()
        for key in ("city_db", "asn_db"):
            item = status.get(key, {})
            path = Path(item.get("path", ""))
            item["readable"] = path.is_file() and path.exists() and path.stat().st_size > 0
        return status


advanced_integrations = AdvancedIntegrationService()
