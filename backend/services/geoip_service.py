"""
GeoIP Service — Geolocalización local de IPs con MaxMind GeoLite2.

Arquitectura:
- Singleton: los readers se cargan una vez en startup via initialize()
- TTLCache (cachetools): caché en memoria, expira a 1h, maxsize=10000
- Mock guard: si should_mock_geoip → datos desde MockData.geoip
- Silencia errores: si la DB falla → devuelve resultado vacío (no rompe endpoints)
- IPs privadas: detectadas sin DB, devuelven country_code="LOCAL"

Uso:
    await GeoIPService.initialize()   # en lifespan startup
    result = GeoIPService.lookup("1.2.3.4")
    results = GeoIPService.lookup_bulk(["1.2.3.4", "5.6.7.8"])
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import structlog
from cachetools import TTLCache

from config import get_settings

logger = structlog.get_logger(__name__)

_CACHE: TTLCache = TTLCache(maxsize=10000, ttl=3600)  # 1 hora


def _is_private_ip(ip: str) -> bool:
    """True si la IP pertenece a un rango privado (RFC 1918 / loopback)."""
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    return (
        a == 10
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
        or a == 127
    )


def _empty_result(ip: str) -> dict:
    """Resultado vacío cuando la DB no está disponible o la IP no se encuentra."""
    return {
        "ip": ip,
        "country_code": "",
        "country_name": "",
        "city": None,
        "latitude": None,
        "longitude": None,
        "asn": None,
        "as_name": None,
        "network_type": None,
        "is_datacenter": False,
        "is_tor": False,
        "raw_available": False,
    }


def _local_result(ip: str) -> dict:
    """Resultado para IPs de red local."""
    return {
        "ip": ip,
        "country_code": "LOCAL",
        "country_name": "Red Local",
        "city": None,
        "latitude": None,
        "longitude": None,
        "asn": None,
        "as_name": None,
        "network_type": "Local",
        "is_datacenter": False,
        "is_tor": False,
        "raw_available": True,
    }


class GeoIPService:
    """
    Servicio singleton para geolocalización de IPs.

    Los readers de GeoLite2 se almacenan como class vars para ser
    compartidos entre todas las requests sin re-abrir los .mmdb.
    """

    _city_reader = None   # geoip2.database.Reader (GeoLite2-City)
    _asn_reader = None    # geoip2.database.Reader (GeoLite2-ASN)
    _initialized: bool = False
    @classmethod
    def _close_readers(cls) -> None:
        for reader in (cls._city_reader, cls._asn_reader):
            if reader is not None:
                try:
                    reader.close()
                except Exception:
                    pass
        cls._city_reader = None
        cls._asn_reader = None

    @classmethod
    def initialize(cls) -> None:
        """Carga independientemente las bases disponibles y admite estado parcial."""
        settings = get_settings()
        cls._close_readers()
        if settings.should_mock_geoip:
            logger.info("geoip.mock_mode", message="GeoIP en modo mock — DB no requerida")
            cls._initialized = True
            return

        import geoip2.database

        loaded: list[str] = []
        missing: list[str] = []
        invalid: list[str] = []
        for name, path, attribute in (
            ("city", settings.geoip_city_db, "_city_reader"),
            ("asn", settings.geoip_asn_db, "_asn_reader"),
        ):
            try:
                setattr(cls, attribute, geoip2.database.Reader(path))
                loaded.append(name)
                logger.info("geoip.database_loaded", database=name, path=path)
            except FileNotFoundError:
                missing.append(path)
            except Exception as error:
                invalid.append(path)
                logger.warning(
                    "geoip.database_invalid",
                    database=name,
                    path=path,
                    error=type(error).__name__,
                )

        cls._initialized = True
        if missing:
            logger.warning(
                "geoip.db_not_found",
                missing=missing,
                auto_download=settings.geoip_auto_download,
                license_key_configured=bool(settings.maxmind_license_key),
            )
        if invalid:
            logger.warning("geoip.db_invalid", invalid=invalid)
        if loaded:
            logger.info("geoip.initialized", loaded=loaded)

    @classmethod
    async def ensure_databases(cls, callback=None) -> dict:
        """Descarga bases faltantes, las valida y recarga los readers."""
        from services.geoip_downloader import ensure_geoip_databases

        result = await ensure_geoip_databases(get_settings(), callback)
        await asyncio.to_thread(cls.initialize)
        return result
    @classmethod
    def lookup(cls, ip: str) -> dict:
        """
        Geolocalize a single IP address.

        Returns a GeoIPResult-compatible dict. Never raises:
        - IP privada → country_code="LOCAL"
        - Mock mode → MockData.geoip.lookup(ip)
        - DB error → empty result (todos los campos None/vacíos)
        - Cache hit → respuesta instantánea sin consultar la DB
        """
        # 1. Cache hit
        if ip in _CACHE:
            return _CACHE[ip]

        # 2. IP privada (sin importar el modo)
        if _is_private_ip(ip):
            result = _local_result(ip)
            _CACHE[ip] = result
            return result

        settings = get_settings()

        # 3. Mock mode
        if settings.should_mock_geoip:
            from services.mock_data import MockData
            result = MockData.geoip.lookup(ip)
            _CACHE[ip] = result
            return result

        # 4. Real DB lookup
        result = cls._lookup_real(ip)
        _CACHE[ip] = result
        return result

    @classmethod
    def _lookup_real(cls, ip: str) -> dict:
        """Perform the actual GeoLite2 DB lookup. Returns empty result on any error."""
        if cls._city_reader is None and cls._asn_reader is None:
            return _empty_result(ip)

        out = _empty_result(ip)
        out["raw_available"] = True

        # City DB
        if cls._city_reader is not None:
            try:
                city_resp = cls._city_reader.city(ip)
                out["country_code"] = city_resp.country.iso_code or ""
                out["country_name"] = city_resp.country.name or ""
                out["city"] = city_resp.city.name
                out["latitude"] = city_resp.location.latitude
                out["longitude"] = city_resp.location.longitude
            except Exception as e:
                logger.debug("geoip.city_lookup_miss", ip=ip, error=str(e))

        # ASN DB
        if cls._asn_reader is not None:
            try:
                asn_resp = cls._asn_reader.asn(ip)
                out["asn"] = asn_resp.autonomous_system_number
                out["as_name"] = (
                    f"AS{asn_resp.autonomous_system_number} {asn_resp.autonomous_system_organization}"
                    if asn_resp.autonomous_system_number
                    else asn_resp.autonomous_system_organization
                )
                # Heurística simple de tipo de red basada en el nombre del ASN
                asn_name_lower = (out["as_name"] or "").lower()
                if any(w in asn_name_lower for w in ("hosting", "cloud", "datacenter", "data center", "vps", "server")):
                    out["network_type"] = "Hosting"
                    out["is_datacenter"] = True
                elif any(w in asn_name_lower for w in ("tor", "exit")):
                    out["network_type"] = "Hosting"
                    out["is_datacenter"] = True
                    out["is_tor"] = True
                elif any(w in asn_name_lower for w in ("telecom", "telco", "isp", "internet")):
                    out["network_type"] = "ISP"
                else:
                    out["network_type"] = "Business"
            except Exception as e:
                logger.debug("geoip.asn_lookup_miss", ip=ip, error=str(e))

        return out

    @classmethod
    def lookup_bulk(cls, ips: list[str]) -> list[dict]:
        """
        Geolocalize multiple IPs. Deduplicates and uses cache.
        Returns results in the same order as the input list.
        """
        settings = get_settings()
        if settings.should_mock_geoip:
            from services.mock_data import MockData
            return MockData.geoip.lookup_bulk(ips)

        seen: set[str] = set()
        results = []
        for ip in ips:
            if ip not in seen:
                seen.add(ip)
                results.append(cls.lookup(ip))
        return results

    @classmethod
    def get_db_status(cls) -> dict:
        """Estado de readers, archivos locales y descarga automática."""
        from services.geoip_downloader import get_download_status

        settings = get_settings()
        download = get_download_status()
        if settings.should_mock_geoip:
            from services.mock_data import MockData

            data = MockData.geoip.db_status()
            data["download"] = {
                **download,
                "status": "disabled",
                "phase": "mock",
                "message": "La descarga automática está desactivada mientras GeoIP usa datos simulados.",
                "reason": None,
                "current_database": None,
                "progress_percent": None,
                "bytes_downloaded": 0,
                "total_bytes": None,
            }
            return data

        def database_info(path_value: str, reader) -> dict:
            path = Path(path_value)
            info = {
                "loaded": reader is not None,
                "exists": path.is_file(),
                "path": str(path),
                "size_bytes": None,
                "build_epoch": None,
                "description": "",
            }
            try:
                if path.is_file():
                    info["size_bytes"] = path.stat().st_size
                if reader is not None:
                    metadata = reader.metadata()
                    info.update({
                        "build_epoch": metadata.build_epoch,
                        "description": metadata.database_type,
                    })
            except OSError:
                pass
            return info

        city_info = database_info(settings.geoip_city_db, cls._city_reader)
        asn_info = database_info(settings.geoip_asn_db, cls._asn_reader)
        return {
            "city_db": city_info,
            "asn_db": asn_info,
            "mock_mode": False,
            "auto_download_enabled": settings.geoip_auto_download,
            "license_key_configured": bool(settings.maxmind_license_key),
            "cache_size": len(_CACHE),
            "cache_ttl_seconds": 3600,
            "download": download,
        }


def get_geoip_service() -> type[GeoIPService]:
    """FastAPI dependency — returns the GeoIPService class (singleton via class vars)."""
    return GeoIPService
