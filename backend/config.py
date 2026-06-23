"""Configuración autocontenida del NetShield Connectivity Lab."""

from __future__ import annotations

import json
from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_env: str = "development"
    log_level: str = "INFO"
    cors_origins: list[str] = ["http://localhost:5173", "http://localhost:3000"]
    connectivity_timeout_seconds: float = 12.0
    integration_test_timeout_seconds: float = 30.0
    allow_side_effect_tests: bool = False

    mikrotik_host: str = "192.168.100.118"
    mikrotik_port: int = 8728
    mikrotik_user: str = "admin"
    mikrotik_password: str = ""

    wazuh_host: str = "100.90.106.121"
    wazuh_port: int = 55000
    wazuh_user: str = ""
    wazuh_password: str = ""
    wazuh_verify_ssl: bool = False
    wazuh_ca_path: str = ""
    wazuh_indexer_url: str = ""
    wazuh_indexer_user: str = ""
    wazuh_indexer_password: str = ""
    wazuh_indexer_verify_ssl: bool = False
    wazuh_indexer_ca_path: str = ""

    glpi_url: str = "http://glpi.facultad.local"
    glpi_app_token: str = ""
    glpi_user_token: str = ""
    glpi_verify_ssl: bool = False

    crowdsec_url: str = "http://localhost:8080"
    crowdsec_api_key: str = ""
    crowdsec_metrics_url: str = "http://localhost:6060/metrics"

    geoip_city_db: str = "data/geoip/GeoLite2-City.mmdb"
    geoip_asn_db: str = "data/geoip/GeoLite2-ASN.mmdb"
    geoip_auto_download: bool = True
    maxmind_license_key: str = ""
    maxmind_download_url: str = "https://download.maxmind.com/app/geoip_download"
    geoip_download_timeout_seconds: float = 300.0
    geoip_max_download_bytes: int = 268_435_456

    suricata_socket: str = "/var/run/suricata/suricata.socket"
    suricata_eve_log: str = "/var/log/suricata/eve.json"
    suricata_host: str = "192.168.88.50"
    suricata_tail_poll_seconds: float = 0.5
    suricata_max_scan_bytes: int = 16_777_216
    suricata_max_scan_lines: int = 50_000

    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    telegram_webhook_secret: str = ""
    telegram_admin_chat_ids: str = ""
    telegram_updates_timeout_seconds: int = 5

    mock_all: bool = False
    mock_mikrotik: bool = False
    mock_wazuh: bool = False
    mock_glpi: bool = False
    mock_crowdsec: bool = False
    mock_geoip: bool = True
    mock_suricata: bool = True
    mock_telegram: bool = True

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: str | list[str]) -> list[str]:
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
                return parsed if isinstance(parsed, list) else [str(parsed)]
            except json.JSONDecodeError:
                return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value

    @property
    def wazuh_base_url(self) -> str:
        return f"https://{self.wazuh_host}:{self.wazuh_port}"

    @property
    def glpi_base_url(self) -> str:
        return f"{self.glpi_url.rstrip('/')}/apirest.php"

    @property
    def _effective_mock_all(self) -> bool:
        return self.mock_all

    @property
    def should_mock_mikrotik(self) -> bool:
        return self.mock_all or self.mock_mikrotik

    @property
    def should_mock_wazuh(self) -> bool:
        return self.mock_all or self.mock_wazuh

    @property
    def should_mock_glpi(self) -> bool:
        return self.mock_all or self.mock_glpi

    @property
    def should_mock_crowdsec(self) -> bool:
        return self.mock_all or self.mock_crowdsec

    @property
    def should_mock_geoip(self) -> bool:
        return self.mock_all or self.mock_geoip

    @property
    def should_mock_suricata(self) -> bool:
        return self.mock_all or self.mock_suricata

    @property
    def should_mock_telegram(self) -> bool:
        return self.mock_all or self.mock_telegram

    @property
    def telegram_admin_ids_list(self) -> list[str]:
        return [item.strip() for item in self.telegram_admin_chat_ids.split(",") if item.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()

