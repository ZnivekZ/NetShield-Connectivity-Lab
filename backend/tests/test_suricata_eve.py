import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest

from services.suricata_eve_service import SuricataEveService


def eve_alert(timestamp: str, signature: str, src_ip: str = "203.0.113.10") -> dict:
    return {
        "timestamp": timestamp,
        "event_type": "alert",
        "src_ip": src_ip,
        "src_port": 45123,
        "dest_ip": "192.168.1.20",
        "dest_port": 443,
        "proto": "TCP",
        "alert": {
            "signature_id": 2100001,
            "signature": signature,
            "category": "Attempted Information Leak",
            "severity": 2,
        },
    }


def configure(service: SuricataEveService, path) -> None:
    service._settings.suricata_eve_log = str(path)
    service._settings.suricata_max_scan_bytes = 1_000_000
    service._settings.suricata_max_scan_lines = 1_000
    service._settings.suricata_tail_poll_seconds = 0.05


def test_reads_filters_and_groups_alerts(tmp_path):
    path = tmp_path / "eve.json"
    now = datetime.now(timezone.utc)
    records = [
        {"timestamp": now.isoformat(), "event_type": "flow"},
        eve_alert((now - timedelta(hours=3)).isoformat(), "Old alert"),
        eve_alert((now - timedelta(minutes=10)).isoformat(), "Repeated signature"),
        eve_alert((now - timedelta(minutes=2)).isoformat(), "Repeated signature", "198.51.100.20"),
    ]
    path.write_text("\n".join(json.dumps(record) for record in records) + "\n{partial", encoding="utf-8")

    service = SuricataEveService()
    configure(service, path)

    status = service.file_status()
    assert status["exists"] is True
    assert status["readable"] is True
    assert len(service.get_alerts(limit=10)) == 3
    assert len(service.get_alerts(limit=10, src_ip="198.51.100.20")) == 1
    assert len(service.get_alerts(limit=10, since_hours=2)) == 2
    assert service.signature_summary(1)[0]["count"] == 2


@pytest.mark.asyncio
async def test_stream_emits_only_complete_alert_lines(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text("", encoding="utf-8")
    service = SuricataEveService()
    configure(service, path)
    received: list[dict] = []

    async def publish(message: dict) -> None:
        received.append(message)

    await service.start(publish)
    await asyncio.sleep(0.1)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"event_type": "flow"}) + "\n")
        handle.write(json.dumps(eve_alert(datetime.now(timezone.utc).isoformat(), "Live alert")) + "\n")

    for _ in range(20):
        if received:
            break
        await asyncio.sleep(0.05)
    await service.stop()

    assert len(received) == 1
    assert received[0]["type"] == "suricata_alert"
    assert received[0]["data"]["signature"] == "Live alert"
