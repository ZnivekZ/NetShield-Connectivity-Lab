"""Read and follow Suricata's newline-delimited ``eve.json`` safely."""

from __future__ import annotations

import asyncio
import json
import os
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

import structlog

from config import get_settings

logger = structlog.get_logger(__name__)
Publisher = Callable[[dict[str, Any]], Awaitable[None]]


def _parse_timestamp(value: str) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


class SuricataEveService:
    def __init__(self) -> None:
        self._settings = get_settings()
        self._task: asyncio.Task[None] | None = None
        self._stop = asyncio.Event()
        self._offset = 0
        self._identity: tuple[int, int] | None = None
        self._partial = b""

    @property
    def path(self) -> Path:
        return Path(self._settings.suricata_eve_log)

    def file_status(self) -> dict[str, Any]:
        path = self.path
        result: dict[str, Any] = {
            "path": str(path),
            "exists": path.is_file(),
            "readable": False,
            "size_bytes": None,
            "modified_at": None,
            "error": None,
        }
        try:
            stat = path.stat()
            result.update({
                "readable": os.access(path, os.R_OK),
                "size_bytes": stat.st_size,
                "modified_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
            })
            with path.open("rb") as handle:
                handle.read(1)
        except Exception as error:
            result["error"] = f"{type(error).__name__}: {error}"
            result["readable"] = False
        return result

    def _recent_lines(self) -> list[bytes]:
        path = self.path
        stat = path.stat()
        read_size = min(stat.st_size, self._settings.suricata_max_scan_bytes)
        if read_size <= 0:
            return []
        with path.open("rb") as handle:
            handle.seek(-read_size, os.SEEK_END)
            payload = handle.read(read_size)
        lines = payload.splitlines()
        if read_size < stat.st_size and lines:
            lines = lines[1:]
        return lines[-self._settings.suricata_max_scan_lines:]

    @staticmethod
    def normalize(event: dict[str, Any]) -> dict[str, Any]:
        alert = event.get("alert") if isinstance(event.get("alert"), dict) else {}
        return {
            "event_type": "alert",
            "timestamp": event.get("timestamp", ""),
            "flow_id": str(event.get("flow_id", "")),
            "signature_id": alert.get("signature_id"),
            "signature": alert.get("signature", ""),
            "category": alert.get("category", ""),
            "severity": alert.get("severity"),
            "action": alert.get("action", "alert"),
            "src_ip": event.get("src_ip", ""),
            "src_port": event.get("src_port"),
            "dst_ip": event.get("dest_ip", event.get("dst_ip", "")),
            "dst_port": event.get("dest_port", event.get("dst_port")),
            "proto": event.get("proto", ""),
            "app_proto": event.get("app_proto"),
            "in_iface": event.get("in_iface", ""),
        }

    def get_alerts(
        self,
        limit: int = 10,
        src_ip: str | None = None,
        since_hours: float | None = None,
    ) -> list[dict[str, Any]]:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=since_hours) if since_hours else None
        alerts: list[dict[str, Any]] = []
        malformed = 0
        for raw_line in reversed(self._recent_lines()):
            try:
                event = json.loads(raw_line)
            except (json.JSONDecodeError, UnicodeDecodeError):
                malformed += 1
                continue
            if event.get("event_type") != "alert":
                continue
            normalized = self.normalize(event)
            if src_ip and normalized["src_ip"] != src_ip:
                continue
            timestamp = _parse_timestamp(normalized["timestamp"])
            if cutoff and (timestamp is None or timestamp < cutoff):
                continue
            alerts.append(normalized)
            if len(alerts) >= limit:
                break
        alerts.reverse()
        alerts.sort(key=lambda item: item.get("timestamp", ""), reverse=True)
        if malformed:
            logger.debug("suricata_eve_malformed_lines_skipped", count=malformed)
        return alerts

    def signature_summary(self, limit: int = 10) -> list[dict[str, Any]]:
        counts: Counter[tuple[Any, str, str]] = Counter()
        last_seen: dict[tuple[Any, str, str], str] = {}
        for raw_line in self._recent_lines():
            try:
                event = json.loads(raw_line)
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if event.get("event_type") != "alert":
                continue
            normalized = self.normalize(event)
            key = (normalized["signature_id"], normalized["signature"], normalized["category"])
            counts[key] += 1
            last_seen[key] = max(last_seen.get(key, ""), normalized["timestamp"])
        return [
            {
                "signature_id": key[0],
                "signature": key[1],
                "category": key[2],
                "count": count,
                "last_seen": last_seen[key],
            }
            for key, count in counts.most_common(limit)
        ]

    async def start(self, publisher: Publisher) -> None:
        if self._task and not self._task.done():
            return
        self._stop.clear()
        self._task = asyncio.create_task(self._follow(publisher), name="suricata-eve-tailer")

    async def stop(self) -> None:
        self._stop.set()
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    def _read_appended(self) -> list[dict[str, Any]]:
        path = self.path
        stat = path.stat()
        identity = (stat.st_dev, stat.st_ino)
        if self._identity is None:
            self._identity = identity
            self._offset = stat.st_size
            return []
        if identity != self._identity or stat.st_size < self._offset:
            self._identity = identity
            self._offset = 0
            self._partial = b""
        if stat.st_size == self._offset:
            return []
        with path.open("rb") as handle:
            handle.seek(self._offset)
            payload = handle.read()
            self._offset = handle.tell()
        chunks = (self._partial + payload).split(b"\n")
        self._partial = chunks.pop() if chunks else b""
        events: list[dict[str, Any]] = []
        for line in chunks:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if event.get("event_type") == "alert":
                events.append(self.normalize(event))
        return events

    async def _follow(self, publisher: Publisher) -> None:
        while not self._stop.is_set():
            try:
                events = await asyncio.to_thread(self._read_appended)
                for event in events:
                    await publisher({"type": "suricata_alert", "data": event})
            except FileNotFoundError:
                self._identity = None
                self._offset = 0
            except PermissionError as error:
                logger.warning("suricata_eve_permission_error", error=str(error))
            except Exception as error:
                logger.warning("suricata_eve_tail_error", error=str(error))
            await asyncio.sleep(max(0.1, self._settings.suricata_tail_poll_seconds))


_eve_service = SuricataEveService()


def get_suricata_eve_service() -> SuricataEveService:
    return _eve_service
