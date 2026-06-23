"""Descarga segura y observable de las bases MaxMind GeoLite2."""

from __future__ import annotations

import asyncio
import inspect
import os
import shutil
import tarfile
import tempfile
import time
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

import httpx
import structlog

logger = structlog.get_logger(__name__)

ProgressCallback = Callable[[dict[str, Any]], Awaitable[None] | None]


class GeoIPDownloadError(RuntimeError):
    """Error controlado, seguro para mostrar al operador."""

    def __init__(self, message: str, *, code: str = "download_failed") -> None:
        super().__init__(message)
        self.code = code


_DOWNLOAD_LOCK = asyncio.Lock()
_DOWNLOAD_STATUS: dict[str, Any] = {
    "status": "idle",
    "phase": "idle",
    "message": "Todavía no fue necesario descargar bases GeoLite2.",
    "reason": None,
    "current_database": None,
    "progress_percent": None,
    "bytes_downloaded": 0,
    "total_bytes": None,
    "completed_databases": [],
    "started_at": None,
    "finished_at": None,
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_download_status() -> dict[str, Any]:
    """Devuelve una copia para evitar mutaciones desde routers o clientes."""
    return deepcopy(_DOWNLOAD_STATUS)


async def _publish(
    callback: ProgressCallback | None,
    **changes: Any,
) -> dict[str, Any]:
    _DOWNLOAD_STATUS.update(changes)
    snapshot = get_download_status()
    if callback:
        result = callback(snapshot)
        if inspect.isawaitable(result):
            await result
    return snapshot


def _safe_http_error(response: httpx.Response, edition: str) -> GeoIPDownloadError:
    status = response.status_code
    if status in (401, 403):
        return GeoIPDownloadError(
            f"MaxMind rechazó la descarga de {edition}. Verificá que MAXMIND_LICENSE_KEY sea válida y tenga acceso a GeoLite2.",
            code="authentication",
        )
    if status == 404:
        return GeoIPDownloadError(
            f"MaxMind no encontró la edición {edition}. Revisá MAXMIND_DOWNLOAD_URL y el nombre de la edición.",
            code="not_found",
        )
    if status == 429:
        return GeoIPDownloadError(
            "MaxMind limitó temporalmente las descargas. Esperá antes de volver a intentar.",
            code="rate_limited",
        )
    return GeoIPDownloadError(
        f"MaxMind respondió HTTP {status} al descargar {edition}.",
        code="http_error",
    )


def _extract_and_validate(
    archive_path: Path,
    database_path: Path,
    edition: str,
    max_bytes: int,
) -> dict[str, Any]:
    """Extrae únicamente el .mmdb esperado y valida sus metadatos."""
    import geoip2.database

    with tarfile.open(archive_path, mode="r:gz") as archive:
        candidates = [
            member
            for member in archive.getmembers()
            if member.isfile()
            and Path(member.name).name.lower() == f"{edition}.mmdb".lower()
        ]
        if len(candidates) != 1:
            raise GeoIPDownloadError(
                f"El archivo de {edition} no contiene exactamente una base {edition}.mmdb.",
                code="invalid_archive",
            )

        if candidates[0].size > max_bytes:
            raise GeoIPDownloadError(
                f"La base extraída de {edition} supera el límite permitido de {max_bytes} bytes.",
                code="database_too_large",
            )

        source = archive.extractfile(candidates[0])
        if source is None:
            raise GeoIPDownloadError(
                f"No fue posible extraer {edition}.mmdb del archivo descargado.",
                code="invalid_archive",
            )
        with database_path.open("wb") as destination:
            shutil.copyfileobj(source, destination)

    try:
        with geoip2.database.Reader(str(database_path)) as reader:
            metadata = reader.metadata()
            database_type = metadata.database_type
            build_epoch = metadata.build_epoch
    except Exception as error:
        raise GeoIPDownloadError(
            f"La base descargada para {edition} no es un archivo MaxMind válido: {type(error).__name__}.",
            code="invalid_database",
        ) from error

    if edition.lower() not in database_type.lower():
        raise GeoIPDownloadError(
            f"Se esperaba {edition}, pero la base informa el tipo {database_type}.",
            code="wrong_database",
        )

    return {
        "database_type": database_type,
        "build_epoch": build_epoch,
        "size_bytes": database_path.stat().st_size,
    }


async def _download_one(
    client: httpx.AsyncClient,
    *,
    edition: str,
    destination: Path,
    download_url: str,
    license_key: str,
    max_bytes: int,
    callback: ProgressCallback | None,
) -> dict[str, Any]:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if not os.access(destination.parent, os.W_OK):
        raise GeoIPDownloadError(
            f"El proceso no tiene permiso de escritura en {destination.parent}.",
            code="permission",
        )

    await _publish(
        callback,
        status="running",
        phase="connecting",
        message=f"Conectando con MaxMind para descargar {edition}…",
        reason=None,
        current_database=edition,
        progress_percent=0,
        bytes_downloaded=0,
        total_bytes=None,
    )

    archive_fd, archive_name = tempfile.mkstemp(
        prefix=f".{edition}-",
        suffix=".tar.gz",
        dir=destination.parent,
    )
    os.close(archive_fd)
    database_fd, database_name = tempfile.mkstemp(
        prefix=f".{edition}-",
        suffix=".mmdb",
        dir=destination.parent,
    )
    os.close(database_fd)
    archive_path = Path(archive_name)
    database_path = Path(database_name)

    try:
        params = {
            "edition_id": edition,
            "license_key": license_key,
            "suffix": "tar.gz",
        }
        async with client.stream("GET", download_url, params=params) as response:
            if response.status_code != 200:
                raise _safe_http_error(response, edition)

            content_length = response.headers.get("content-length")
            total_bytes = int(content_length) if content_length and content_length.isdigit() else None
            if total_bytes and total_bytes > max_bytes:
                raise GeoIPDownloadError(
                    f"La descarga anunciada de {edition} supera el límite permitido de {max_bytes} bytes.",
                    code="download_too_large",
                )

            downloaded = 0
            last_publish = 0.0
            with archive_path.open("wb") as archive_file:
                async for chunk in response.aiter_bytes(chunk_size=64 * 1024):
                    downloaded += len(chunk)
                    if downloaded > max_bytes:
                        raise GeoIPDownloadError(
                            f"La descarga de {edition} superó el límite permitido de {max_bytes} bytes.",
                            code="download_too_large",
                        )
                    archive_file.write(chunk)
                    now = time.monotonic()
                    if now - last_publish >= 0.25:
                        percent = round(downloaded * 100 / total_bytes, 1) if total_bytes else None
                        await _publish(
                            callback,
                            status="running",
                            phase="downloading",
                            message=f"Descargando {edition}…",
                            current_database=edition,
                            progress_percent=percent,
                            bytes_downloaded=downloaded,
                            total_bytes=total_bytes,
                        )
                        last_publish = now

        if archive_path.stat().st_size == 0:
            raise GeoIPDownloadError(
                f"MaxMind devolvió un archivo vacío para {edition}.",
                code="empty_download",
            )

        await _publish(
            callback,
            status="running",
            phase="extracting",
            message=f"Extrayendo {edition}…",
            progress_percent=100,
            bytes_downloaded=archive_path.stat().st_size,
            total_bytes=archive_path.stat().st_size,
        )
        try:
            metadata = await asyncio.to_thread(
                _extract_and_validate,
                archive_path,
                database_path,
                edition,
                max_bytes,
            )
        except tarfile.TarError as error:
            raise GeoIPDownloadError(
                f"El archivo comprimido recibido para {edition} está corrupto o tiene un formato inesperado.",
                code="invalid_archive",
            ) from error

        await _publish(
            callback,
            status="running",
            phase="installing",
            message=f"Instalando la base validada {edition}…",
        )
        os.replace(database_path, destination)
        logger.info(
            "geoip.database_downloaded",
            edition=edition,
            destination=str(destination),
            size_bytes=metadata["size_bytes"],
            build_epoch=metadata["build_epoch"],
        )
        return {
            "edition": edition,
            "path": str(destination),
            **metadata,
        }
    finally:
        archive_path.unlink(missing_ok=True)
        database_path.unlink(missing_ok=True)


def _database_is_usable(path: Path, edition: str) -> bool:
    if not path.is_file():
        return False
    try:
        import geoip2.database

        with geoip2.database.Reader(str(path)) as reader:
            return edition.lower() in reader.metadata().database_type.lower()
    except Exception:
        logger.warning("geoip.existing_database_invalid", edition=edition, path=str(path))
        return False


async def ensure_geoip_databases(
    settings: Any,
    callback: ProgressCallback | None = None,
) -> dict[str, Any]:
    """Descarga sólo las bases faltantes y publica cada fase."""
    async with _DOWNLOAD_LOCK:
        city_path = Path(settings.geoip_city_db)
        asn_path = Path(settings.geoip_asn_db)
        required = [
            ("GeoLite2-City", city_path),
            ("GeoLite2-ASN", asn_path),
        ]
        missing = [
            (edition, path)
            for edition, path in required
            if not _database_is_usable(path, edition)
        ]
        if not missing:
            return await _publish(
                callback,
                status="completed",
                phase="completed",
                message="Las bases GeoLite2 ya estaban disponibles; no fue necesario descargarlas.",
                reason=None,
                current_database=None,
                progress_percent=100,
                finished_at=_now(),
            )

        if not settings.geoip_auto_download:
            reason = "Faltan bases GeoLite2 y GEOIP_AUTO_DOWNLOAD está desactivado."
            await _publish(
                callback,
                status="failed",
                phase="configuration",
                message="Descarga automática desactivada.",
                reason=reason,
                finished_at=_now(),
            )
            raise GeoIPDownloadError(reason, code="configuration")

        if not settings.maxmind_license_key:
            reason = "Faltan bases GeoLite2 y MAXMIND_LICENSE_KEY no está configurada."
            await _publish(
                callback,
                status="failed",
                phase="configuration",
                message="No se puede iniciar la descarga automática.",
                reason=reason,
                finished_at=_now(),
            )
            raise GeoIPDownloadError(reason, code="configuration")

        await _publish(
            callback,
            status="running",
            phase="starting",
            message=f"Se detectaron {len(missing)} bases GeoLite2 faltantes. Iniciando descarga automática…",
            reason=None,
            current_database=None,
            progress_percent=0,
            bytes_downloaded=0,
            total_bytes=None,
            completed_databases=[],
            started_at=_now(),
            finished_at=None,
        )

        completed: list[dict[str, Any]] = []
        timeout = httpx.Timeout(
            settings.geoip_download_timeout_seconds,
            connect=min(20.0, settings.geoip_download_timeout_seconds),
        )
        try:
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
                for edition, destination in missing:
                    result = await _download_one(
                        client,
                        edition=edition,
                        destination=destination,
                        download_url=settings.maxmind_download_url,
                        license_key=settings.maxmind_license_key,
                        max_bytes=settings.geoip_max_download_bytes,
                        callback=callback,
                    )
                    completed.append(result)
                    await _publish(
                        callback,
                        completed_databases=[item["edition"] for item in completed],
                    )
        except GeoIPDownloadError as error:
            await _publish(
                callback,
                status="failed",
                phase="failed",
                message="No fue posible completar la instalación de GeoLite2.",
                reason=str(error),
                finished_at=_now(),
            )
            raise
        except httpx.TimeoutException as error:
            safe_error = GeoIPDownloadError(
                "La descarga desde MaxMind agotó el tiempo de espera. Revisá Internet, proxy y GEOIP_DOWNLOAD_TIMEOUT_SECONDS.",
                code="timeout",
            )
            await _publish(
                callback,
                status="failed",
                phase="failed",
                message="La descarga de GeoLite2 agotó el tiempo de espera.",
                reason=str(safe_error),
                finished_at=_now(),
            )
            raise safe_error from error
        except httpx.RequestError as error:
            safe_error = GeoIPDownloadError(
                f"No fue posible conectar con MaxMind: {type(error).__name__}. Revisá DNS, proxy, TLS y salida HTTPS.",
                code="network",
            )
            await _publish(
                callback,
                status="failed",
                phase="failed",
                message="Falló la conexión con MaxMind.",
                reason=str(safe_error),
                finished_at=_now(),
            )
            raise safe_error from error
        except PermissionError as error:
            safe_error = GeoIPDownloadError(
                "El backend no tiene permisos para guardar las bases GeoLite2 en la ruta configurada.",
                code="permission",
            )
            await _publish(
                callback,
                status="failed",
                phase="failed",
                message="No se pudieron guardar las bases GeoLite2.",
                reason=str(safe_error),
                finished_at=_now(),
            )
            raise safe_error from error
        except OSError as error:
            safe_error = GeoIPDownloadError(
                f"El sistema de archivos impidió instalar GeoLite2: {error}.",
                code="filesystem",
            )
            await _publish(
                callback,
                status="failed",
                phase="failed",
                message="Falló el guardado local de GeoLite2.",
                reason=str(safe_error),
                finished_at=_now(),
            )
            raise safe_error from error
        except Exception as error:
            safe_error = GeoIPDownloadError(
                f"Falló la instalación de GeoLite2 durante {type(error).__name__}.",
                code="download_failed",
            )
            await _publish(
                callback,
                status="failed",
                phase="failed",
                message="No fue posible completar la instalación de GeoLite2.",
                reason=str(safe_error),
                finished_at=_now(),
            )
            raise safe_error from error

        return await _publish(
            callback,
            status="completed",
            phase="completed",
            message="Las bases GeoLite2 se descargaron, validaron e instalaron correctamente.",
            reason=None,
            current_database=None,
            progress_percent=100,
            completed_databases=[item["edition"] for item in completed],
            finished_at=_now(),
        )
