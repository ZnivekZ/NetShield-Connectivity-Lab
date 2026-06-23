"""Punto de entrada de NetShield Connectivity Lab."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

import structlog
import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from config import get_settings
from routers.connectivity import router as connectivity_router
from routers.integration_tests import router as integration_tests_router
from services.advanced_integration_service import advanced_integrations
from services.crowdsec_service import get_crowdsec_service
from services.geoip_service import GeoIPService
from services.glpi_service import get_glpi_service
from services.integration_event_hub import integration_event_hub
from services.mikrotik_service import get_mikrotik_service
from services.suricata_eve_service import get_suricata_eve_service
from services.suricata_service import get_suricata_service
from services.telegram_service import get_telegram_service
from services.wazuh_service import get_wazuh_service

settings = get_settings()

structlog.configure(
    processors=[
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.dev.ConsoleRenderer() if settings.app_env != "production" else structlog.processors.JSONRenderer(),
    ],
    wrapper_class=structlog.make_filtering_bound_logger(
        getattr(logging, settings.log_level.upper(), logging.INFO)
    ),
    cache_logger_on_first_use=True,
)
logger = structlog.get_logger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI):
    logger.info("connectivity_lab_starting", mode="mock" if settings.mock_all else "hybrid_or_real")
    GeoIPService.initialize()
    await get_suricata_eve_service().start(integration_event_hub.broadcast)
    yield
    await get_suricata_eve_service().stop()
    for close_call in (
        get_mikrotik_service().disconnect,
        get_wazuh_service().close,
        advanced_integrations.close,
        get_glpi_service().close,
        get_crowdsec_service().close,
        get_suricata_service().close,
        get_telegram_service().close,
    ):
        try:
            await close_call()
        except Exception:
            pass
    logger.info("connectivity_lab_stopped")


app = FastAPI(
    title="NetShield Connectivity Lab API",
    description="Observabilidad de integraciones para herramientas de ciberseguridad.",
    version="1.0.0",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)
app.include_router(connectivity_router)
app.include_router(integration_tests_router)


@app.get("/")
async def root() -> dict[str, str]:
    return {"name": "NetShield Connectivity Lab", "docs": "/docs", "health": "/health"}


@app.get("/health")
async def health() -> dict[str, object]:
    return {"status": "ok", "service": "connectivity-lab", "mock_all": settings.mock_all}


if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=settings.app_env == "development")

