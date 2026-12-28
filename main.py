"""
Zonguarn V1.0 - API HTTP
========================

Expone el motor de escaneo y la traduccion de sus hallazgos como servicios HTTP
independientes.

Esta capa es deliberadamente delgada: valida la entrada, delega en
`orchestrator.scan_domain_async` o `ai_translator`, y serializa el resultado.
Ninguna regla de seguridad vive aqui. El motor puede usarse sin la API (CLI,
cron, worker) y la API no puede divergir del motor porque no reimplementa nada
suyo.

Division de responsabilidades
-----------------------------
La API define con pydantic **sus propios** contratos (`ScanRequest`,
`ErrorResponse`) y deja que el reporte lo defina el motor, via
`DomainScanReport.to_dict()`. Duplicar el esquema del reporte como modelo
pydantic obligaria a mantener dos definiciones en sincronia, que es exactamente
el problema que `core_types.py` existe para evitar.

Semantica importante para el consumidor
--------------------------------------
Un **HTTP 200 no significa que todo se pudo medir**. El motor nunca aborta: si un
modulo falla, el reporte llega con ese modulo marcado como no concluyente y el
bloque `coverage` lo declara. Antes de interpretar el `security_score` hay que
mirar `coverage.status` y `score_available`; un score `null` significa "no
evaluable" o "analisis incompleto" (cobertura <= 50%), no "seguro".

Levantar el servidor
--------------------
    uvicorn main:app --reload

Documentacion interactiva en http://127.0.0.1:8000/docs
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import os
import re
import tempfile
import time
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator

import firebase_admin
import stripe
from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import AliasChoices, BaseModel, Field, field_validator
from starlette.exceptions import HTTPException as StarletteHTTPException

from account_settings import (
    BRAND_LOGO_MAX_LENGTH,
    BRAND_NAME_MAX_LENGTH,
    find_api_key_owner,
    is_well_formed_api_key,
    issue_api_key,
    normalize_brand_name,
    revoke_api_key,
    save_branding,
    validate_brand_logo_url,
)
from ai_translator import (
    TranslationSource,
    is_actionable_finding,
    translate_findings_to_business_async,
)
from api import ai_remediation, crm_clients, stripe_webhooks
from core_types import Finding, Severity, normalize_domain
from domain_registry import (
    RESCAN_PLANS,
    ClientNotFound,
    DomainQuotaExceeded,
    DomainStatus,
    ScanAlreadyRecorded,
    adopt_scan,
    get_domain_status,
    get_latest_scan,
    over_quota_message,
    record_scan,
    register_domain,
)
from orchestrator import DomainScanReport, scan_domain_async
from pdf_generator import generate_executive_pdf
from stripe_billing import (
    FirebaseUnavailable,
    create_billing_portal_session,
    create_checkout_session,
    get_user_profile,
    init_firebase_admin,
    plan_grants_access,
    public_user_payload,
    verify_firebase_id_token,
)

logger = logging.getLogger("zonguarn.api")

API_VERSION = "1.0.0"
API_PREFIX = "/api/v1"


# ---------------------------------------------------------------------------
# Configuracion
# ---------------------------------------------------------------------------


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.getenv(name, str(default))))
    except ValueError:
        logger.warning("%s no es un entero valido; se usa %s", name, default)
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return max(1.0, float(os.getenv(name, str(default))))
    except ValueError:
        logger.warning("%s no es un numero valido; se usa %s", name, default)
        return default


TRANSLATION_CACHE_MAX_SIZE = _env_int("ZONGUARN_TRANSLATION_CACHE_SIZE", 512)
"""Número máximo de traducciones en memoria por proceso."""

TRANSLATION_CACHE: OrderedDict[str, dict[str, Any]] = OrderedDict()
"""LRU indexado por SHA-256 de `(finding_code, canonical_evidence)`."""


MAX_CONCURRENT_SCANS = _env_int("ZONGUARN_MAX_CONCURRENT_SCANS", 4)
"""Escaneos simultaneos permitidos.

No es una cifra arbitraria: un escaneo lanza los cuatro modulos en paralelo y el
de puertos abre por si solo hasta 16 sockets, asi que una peticion cuesta del
orden de 20 hilos. Sin este limite, unas pocas decenas de peticiones agotarian
los hilos y los descriptores del proceso. Las peticiones que exceden el limite
esperan turno; no se rechazan.
"""

SCAN_RATE_LIMIT_REQUESTS = _env_int("ZONGUARN_SCAN_RATE_LIMIT_REQUESTS", 10)
SCAN_RATE_LIMIT_WINDOW_SECONDS = _env_float(
    "ZONGUARN_SCAN_RATE_LIMIT_WINDOW_SECONDS", 60.0
)
SCAN_RATE_LIMIT_MAX_CLIENTS = _env_int(
    "ZONGUARN_SCAN_RATE_LIMIT_MAX_CLIENTS", 10_000
)
"""Límite de escaneos por IP y máximo de IPs recordadas por proceso."""

CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "ZONGUARN_CORS_ORIGINS",
        "http://localhost:8000,http://127.0.0.1:8000,"
        "http://localhost:5500,http://127.0.0.1:5500",
    ).split(",")
    if origin.strip()
]
"""Origenes del navegador autorizados a llamar a la API.

Por defecto solo los del servidor de desarrollo. La landing se sirve desde este
mismo proceso en `/`, asi que el camino normal es de mismo origen y no pasa por
CORS en absoluto.

Abrir `index.html` con doble clic manda `Origin: null` y sera rechazado a
proposito: `null` tambien lo envia cualquier iframe en sandbox, asi que no es un
origen que convenga permitir por omision. Para ese caso concreto de desarrollo,
`ZONGUARN_CORS_ORIGINS=null` lo habilita de forma explicita.
"""

SCAN_TIMEOUT_SECONDS = _env_float("ZONGUARN_SCAN_TIMEOUT", 90.0)
"""Red de seguridad, no el mecanismo principal de control de tiempo.

Cada modulo ya acota su propio presupuesto y todos corren en paralelo, asi que un
escaneo normal termina bastante antes. Esto solo evita que un fallo en un modulo
deje una peticion colgada para siempre.
"""


# ---------------------------------------------------------------------------
# Modelos de la API
# ---------------------------------------------------------------------------


def _reject_non_public_target(hostname: str) -> None:
    """Rechaza objetivos que no son activos publicos de internet.

    Este endpoint escanea puertos por encargo, asi que sin este control
    cualquiera podria usar el servicio como escaner contra su red interna o
    contra el endpoint de metadatos de la nube (169.254.169.254). Se bloquean los
    literales IP no globales (privados, loopback, link-local, reservados) y los
    nombres de una sola etiqueta como `localhost`.

    Limitacion conocida: no cubre la reescritura por DNS. Un nombre publico que
    resuelve a 127.0.0.1 pasa este filtro, porque la resolucion ocurre despues,
    dentro de cada modulo. Cerrar ese hueco requiere validar la IP ya resuelta en
    los modulos y queda fuera de la Fase 1.
    """
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        # No es un literal IP: es un nombre de dominio.
        if "." not in hostname:
            raise ValueError(
                "Se requiere un dominio completo; los nombres de una sola "
                "etiqueta (como 'localhost') no son objetivos validos."
            ) from None
        return

    if not ip.is_global:
        raise ValueError(
            f"{hostname} no es una direccion publica de internet. Solo se "
            "escanean activos alcanzables desde internet."
        )


class ScanRequest(BaseModel):
    """Entrada del escaneo.

    El validador reutiliza `core_types.normalize_domain`, el mismo que usan los
    cuatro modulos, para que la API no tenga su propia idea de que es un dominio
    valido. Como efecto secundario el dominio llega al motor ya normalizado
    (minusculas, sin esquema ni ruta, en punycode si hacia falta).
    """

    domain: str = Field(
        ...,
        description=(
            "Dominio a evaluar. Se aceptan URLs completas: "
            "`https://Ejemplo.com/ruta` se normaliza a `ejemplo.com`."
        ),
        examples=["ejemplo.com"],
    )

    tenant_id: str | None = Field(
        default=None,
        description="Identificador del cliente o agencia. Se propaga al reporte.",
    )
    domain_id: str | None = Field(
        default=None, description="Identificador del dominio en la base de datos."
    )
    scan_id: str | None = Field(
        default=None, description="Identificador de este escaneo, para trazabilidad."
    )

    include_details: bool = Field(
        default=False,
        description=(
            "Incluir el resultado crudo de cada modulo. Util para depurar; "
            "el dashboard y el PDF no lo necesitan."
        ),
    )

    @field_validator("domain")
    @classmethod
    def _normalizar_dominio(cls, raw: str) -> str:
        try:
            hostname, _ = normalize_domain(raw)
        except ValueError as exc:
            raise ValueError(str(exc)) from exc

        _reject_non_public_target(hostname)
        return hostname


class DomainCreateRequest(BaseModel):
    """Alta de un dominio en monitoreo. Misma normalizacion que el escaneo."""

    domain: str = Field(
        ...,
        description="Dominio a monitorear. Se normaliza igual que en /scan.",
        examples=["ejemplo.com"],
    )

    @field_validator("domain")
    @classmethod
    def _normalizar_dominio(cls, raw: str) -> str:
        try:
            hostname, _ = normalize_domain(raw)
        except ValueError as exc:
            raise ValueError(str(exc)) from exc
        _reject_non_public_target(hostname)
        return hostname

    client_id: str | None = Field(
        default=None,
        validation_alias=AliasChoices("client_id", "clientId"),
        description="Cliente del CRM (solo plan Agencia) al que se asocia el dominio.",
    )

    @field_validator("client_id")
    @classmethod
    def _validar_client_id(cls, raw: str | None) -> str | None:
        if raw is None:
            return None
        if not crm_clients.is_valid_client_id(raw):
            raise ValueError("client_id inválido.")
        return raw


class DomainCreateResponse(BaseModel):
    """Estado de la cuota tras el alta, para que la UI no tenga que recontar."""

    domain: str
    created: bool = Field(description="False si el dominio ya estaba registrado.")
    count: int = Field(description="Dominios registrados tras la operacion.")
    limit: int = Field(description="Maximo que admite el plan del usuario.")
    plan: str
    client_id: str | None = Field(
        default=None, description="Cliente del CRM asociado; se omite si no hay."
    )


class FindingTranslationRequest(BaseModel):
    """Proyeccion ligera de un hallazgo ya confirmado por el motor."""

    finding_code: str = Field(
        min_length=1,
        max_length=120,
        validation_alias=AliasChoices("finding_code", "code"),
        description=(
            "Codigo estable emitido por el motor. Se acepta tambien `code`, "
            "que es el nombre usado por DomainScanReport.to_dict()."
        ),
        examples=["SSL_CERT_EXPIRED"],
    )
    module: str = Field(min_length=1, max_length=80, examples=["ssl_tls"])
    severity: Severity
    title: str = Field(min_length=1, max_length=500)
    evidence: dict[str, Any] = Field(default_factory=dict)
    owasp_reference: str = Field(default="", max_length=500)

    @field_validator("finding_code", "module", "title", "owasp_reference")
    @classmethod
    def _strip_text(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned and value != "":
            raise ValueError("no puede contener solo espacios")
        return cleaned


class TranslateRequest(BaseModel):
    """Pide la traduccion del ultimo escaneo registrado del dominio.

    Los hallazgos del cuerpo se ignoran: /translate y /report/pdf leen el
    ultimo documento de `scans/` escrito por la API. El cliente solo identifica
    el dominio (y, opcionalmente, un `scan_id` que hoy no se usa como fuente).
    """

    domain: str = Field(min_length=1, examples=["ejemplo.com"])
    security_score: int | None = Field(default=None, ge=0, le=100)
    findings: list[FindingTranslationRequest] = Field(default_factory=list, max_length=100)
    tenant_id: str | None = None
    domain_id: str | None = None
    scan_id: str | None = None

    @field_validator("domain")
    @classmethod
    def _normalizar_dominio(cls, raw: str) -> str:
        hostname, _ = normalize_domain(raw)
        return hostname


class PdfReportRequest(TranslateRequest):
    """Identifica el dominio cuyo ultimo escaneo se renderizara como PDF."""


class BusinessTranslationResponse(BaseModel):
    finding_code: str
    titulo_amigable: str
    impacto_negocio: str
    plan_de_accion: list[str]
    severity: str | None = None
    titulo_tecnico: str | None = None
    modules: list[str] = Field(default_factory=list)
    owasp_reference: str | None = None


class ErrorResponse(BaseModel):
    """Forma unica de todos los errores de la API."""

    error: str = Field(description="Codigo estable del error, apto para programar contra el.")
    detail: str = Field(description="Explicacion legible.")


class HealthResponse(BaseModel):
    status: str
    version: str
    max_concurrent_scans: int


class CheckoutSessionRequest(BaseModel):
    product_id: str = Field(default="", validation_alias=AliasChoices("product_id", "productId"))
    price_id: str = Field(default="", validation_alias=AliasChoices("price_id", "priceId"))
    customer_email: str = Field(
        default="",
        validation_alias=AliasChoices("customer_email", "customerEmail"),
    )
    success_url: str = Field(
        min_length=1,
        validation_alias=AliasChoices("success_url", "successUrl"),
    )
    cancel_url: str = Field(
        min_length=1,
        validation_alias=AliasChoices("cancel_url", "cancelUrl"),
    )


class CheckoutSessionResponse(BaseModel):
    sessionId: str
    url: str = ""


class BillingPortalRequest(BaseModel):
    """Adónde vuelve el usuario al salir del Customer Portal de Stripe."""

    return_url: str = Field(
        min_length=1,
        validation_alias=AliasChoices("return_url", "returnUrl"),
        examples=["https://app.zonguarn.com/dashboard.html"],
    )

    @field_validator("return_url")
    @classmethod
    def _solo_http(cls, raw: str) -> str:
        value = raw.strip()
        if not value.lower().startswith(("https://", "http://")):
            raise ValueError("return_url debe ser una URL http(s) absoluta")
        return value


class BillingPortalResponse(BaseModel):
    url: str = Field(description="URL de un solo uso del portal de Stripe.")


class ApiKeyResponse(BaseModel):
    api_key: str = Field(
        description="Token completo. Se muestra una única vez; Zonguarn solo guarda su hash.",
    )
    prefix: str = Field(description="Primeros 12 caracteres, para identificarla en la UI.")
    created_at: str


class ApiKeyRevokeResponse(BaseModel):
    revoked: bool = Field(description="False si la cuenta no tenía ninguna key activa.")


class BrandingRequest(BaseModel):
    """Marca blanca del plan Agencia. Cadenas vacías restauran la marca Zonguarn."""

    brand_name: str = Field(
        default="",
        max_length=BRAND_NAME_MAX_LENGTH,
        validation_alias=AliasChoices("brand_name", "brandName"),
        examples=["Acme Seguridad MSP"],
    )
    brand_logo_url: str = Field(
        default="",
        max_length=BRAND_LOGO_MAX_LENGTH,
        validation_alias=AliasChoices("brand_logo_url", "brandLogoUrl"),
        examples=["https://cdn.acme-msp.com/logo.png"],
    )

    @field_validator("brand_name")
    @classmethod
    def _nombre(cls, raw: str) -> str:
        return normalize_brand_name(raw)

    @field_validator("brand_logo_url")
    @classmethod
    def _logo(cls, raw: str) -> str:
        return validate_brand_logo_url(raw, resolve=False)


class BrandingResponse(BaseModel):
    brand_name: str
    brand_logo_url: str


# ---------------------------------------------------------------------------
# Aplicacion
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Prepara los recursos ligados al event loop.

    El semaforo se crea aqui y no a nivel de modulo a proposito: `asyncio.Semaphore`
    se ata al primer event loop que lo usa y falla si despues se usa desde otro.
    Crearlo en el arranque hace que cada ciclo de vida de la app tenga el suyo,
    que es lo que permite instanciar la app varias veces en las pruebas.
    """
    app.state.scan_semaphore = asyncio.Semaphore(MAX_CONCURRENT_SCANS)
    app.state.scan_rate_limit_lock = asyncio.Lock()
    app.state.scan_rate_clients = OrderedDict()
    # El lock evita el cache stampede: dos peticiones simultaneas con el mismo
    # miss no deben pagar dos llamadas al LLM. Se liga al event loop del lifespan.
    app.state.translation_cache_lock = asyncio.Lock()
    stripe.api_key = os.getenv("STRIPE_SECRET_KEY", "").strip() or None
    logger.info(
        "Variables de entorno: STRIPE_SECRET_KEY=%s STRIPE_WEBHOOK_SECRET=%s "
        "FIREBASE_SERVICE_ACCOUNT_JSON=%s GOOGLE_APPLICATION_CREDENTIALS=%s",
        "presente" if os.getenv("STRIPE_SECRET_KEY", "").strip() else "ausente",
        "presente" if os.getenv("STRIPE_WEBHOOK_SECRET", "").strip() else "ausente",
        "presente" if os.getenv("FIREBASE_SERVICE_ACCOUNT_JSON", "").strip() else "ausente",
        "presente" if os.getenv("GOOGLE_APPLICATION_CREDENTIALS", "").strip() else "ausente",
    )
    try:
        if not firebase_admin._apps:
            init_firebase_admin()
    except Exception as exc:
        logger.error("Firebase Admin no inicializado al arrancar: %s", exc, exc_info=True)
    logger.info(
        "Zonguarn API %s lista (escaneos simultaneos: %s, timeout: %.0fs)",
        API_VERSION,
        MAX_CONCURRENT_SCANS,
        SCAN_TIMEOUT_SECONDS,
    )
    yield


app = FastAPI(
    title="Zonguarn API",
    version=API_VERSION,
    lifespan=lifespan,
    summary="Monitor continuo de seguridad perimetral externa para PyMEs y canales MSP.",
    description=(
        "Escaneo externo sin agentes: certificados SSL/TLS, headers de seguridad, "
        "puertos expuestos y enumeracion pasiva de subdominios, con un Security "
        "Score consolidado.\n\n"
        "**Un HTTP 200 no significa que todo se pudo medir.** El motor nunca "
        "aborta: si un modulo falla, el reporte lo marca como no concluyente. "
        "Revise `coverage.status` y `score_available` antes de interpretar "
        "`security_score`; un score `null` significa *no evaluable* o *analisis "
        "incompleto* (cobertura <= 50%), no *seguro*."
    ),
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin-allow-popups"
    return response

# Sin credenciales: la API no usa cookies ni sesiones, asi que no hay nada que
# un origen autorizado pueda robar mas alla de lo que ya puede pedir el mismo.
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=[
        "Content-Type",
        "Accept",
        "Authorization",
        "Stripe-Signature",
        "X-API-Key",
    ],
    max_age=600,
)

app.include_router(ai_remediation.router)
app.include_router(crm_clients.router)
app.include_router(stripe_webhooks.router)

USERS_ME_PATH = f"{API_PREFIX}/users/me"


@app.middleware("http")
async def require_firebase_bearer(request: Request, call_next):
    """Exige un ID token de Firebase en /api/v1/users/me."""
    if request.method == "OPTIONS" or request.url.path.rstrip("/") != USERS_ME_PATH:
        return await call_next(request)

    header = request.headers.get("authorization") or request.headers.get("Authorization") or ""
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={
                "error": "unauthenticated",
                "detail": "Inicie sesión para ver su plan.",
            },
        )

    try:
        decoded = await asyncio.to_thread(verify_firebase_id_token, token.strip())
    except Exception as exc:
        logger.error(
            "middleware auth: token rechazado en %s: %s",
            request.url.path,
            exc,
            exc_info=True,
        )
        if isinstance(exc, FirebaseUnavailable):
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={
                    "error": "service_unavailable",
                    "detail": "No se pudo verificar la sesión en el servidor.",
                },
            )
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"error": "unauthenticated", "detail": "Sesión inválida."},
        )

    uid = str((decoded or {}).get("uid") or "")
    if not uid:
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"error": "unauthenticated", "detail": "Sesión inválida."},
        )

    request.state.firebase_user = decoded
    return await call_next(request)

PROJECT_ROOT = Path(__file__).resolve().parent
INDEX_PATH = PROJECT_ROOT / "index.html"
PRECIOS_PATH = PROJECT_ROOT / "precios.html"
ACERCA_PATH = PROJECT_ROOT / "acerca-de.html"
PRIVACIDAD_PATH = PROJECT_ROOT / "privacidad.html"
TERMINOS_PATH = PROJECT_ROOT / "terminos.html"
LOGIN_PATH = PROJECT_ROOT / "login.html"
REGISTRO_PATH = PROJECT_ROOT / "registro.html"
DASHBOARD_PATH = PROJECT_ROOT / "dashboard.html"
PAQUETES_PATH = PROJECT_ROOT / "paquetes.html"
LOGO_PATH = PROJECT_ROOT / "logo-zonguarn.svg"
FIREBASE_CONFIG_PATH = PROJECT_ROOT / "firebase-config.js"
AUTH_CLIENT_PATH = PROJECT_ROOT / "auth-client.js"
PERMISSIONS_PATH = PROJECT_ROOT / "permissions.js"
STRIPE_PRICES_PATH = PROJECT_ROOT / "stripe-prices.js"
STATIC_PATH = PROJECT_ROOT / "static"

# Assets de la landing (los logos de los estandares, por ejemplo). Se monta solo
# si el directorio existe: es opcional y su ausencia no debe romper el arranque
# de la API, que es lo unico imprescindible.
if STATIC_PATH.is_dir():
    app.mount("/static", StaticFiles(directory=STATIC_PATH), name="static")
else:
    logger.info("No hay directorio 'static'; no se monta /static.")


def _html_page(path: Path, missing: str) -> Response:
    if not path.is_file():
        return _error(
            status.HTTP_404_NOT_FOUND,
            "not_found",
            missing,
        )
    return FileResponse(
        path,
        media_type="text/html; charset=utf-8",
        headers={"Cache-Control": "no-cache"},
    )


@app.get("/index.html", include_in_schema=False)
@app.get("/", include_in_schema=False)
async def landing() -> Response:
    """Sirve la landing desde el mismo origen que la API.

    Es lo que evita el problema de CORS de raiz: el `fetch` del navegador sale
    hacia una ruta relativa del mismo host y puerto.
    """
    return _html_page(
        INDEX_PATH,
        "index.html no esta presente en la imagen; la API sigue disponible en /api/v1.",
    )


@app.get("/precios.html", include_in_schema=False)
@app.get("/precios", include_in_schema=False)
async def precios() -> Response:
    """Sirve la pagina de precios, enlazada desde la barra de la landing."""
    return _html_page(
        PRECIOS_PATH,
        "precios.html no esta presente en la imagen.",
    )


@app.get("/acerca-de.html", include_in_schema=False)
@app.get("/acerca-de", include_in_schema=False)
async def acerca_de() -> Response:
    """Sirve la pagina institucional, enlazada desde la barra y el pie."""
    return _html_page(
        ACERCA_PATH,
        "acerca-de.html no esta presente en la imagen.",
    )


@app.get("/privacidad.html", include_in_schema=False)
@app.get("/privacidad", include_in_schema=False)
async def privacidad() -> Response:
    """Sirve la politica de privacidad, enlazada desde el pie."""
    return _html_page(
        PRIVACIDAD_PATH,
        "privacidad.html no esta presente en la imagen.",
    )


@app.get("/terminos.html", include_in_schema=False)
@app.get("/terminos", include_in_schema=False)
async def terminos() -> Response:
    """Sirve los terminos de servicio, enlazados desde el pie."""
    return _html_page(
        TERMINOS_PATH,
        "terminos.html no esta presente en la imagen.",
    )


@app.get("/login.html", include_in_schema=False)
@app.get("/login", include_in_schema=False)
async def login() -> Response:
    """Sirve la pantalla de inicio de sesion."""
    return _html_page(
        LOGIN_PATH,
        "login.html no esta presente en la imagen.",
    )


@app.get("/registro.html", include_in_schema=False)
@app.get("/registro", include_in_schema=False)
async def registro() -> Response:
    """Sirve la pantalla de alta de cuenta."""
    return _html_page(
        REGISTRO_PATH,
        "registro.html no esta presente en la imagen.",
    )


@app.get("/dashboard.html", include_in_schema=False)
@app.get("/dashboard", include_in_schema=False)
async def dashboard() -> Response:
    """Sirve el panel al que redirige Firebase Auth tras un acceso exitoso."""
    return _html_page(
        DASHBOARD_PATH,
        "dashboard.html no esta presente en la imagen.",
    )


@app.get("/paquetes.html", include_in_schema=False)
@app.get("/paquetes", include_in_schema=False)
async def paquetes() -> Response:
    """Sirve la pagina de checkout con Stripe."""
    return _html_page(
        PAQUETES_PATH,
        "paquetes.html no esta presente en la imagen.",
    )


def _js_file(path: Path, missing: str) -> Response:
    if not path.is_file():
        return _error(
            status.HTTP_404_NOT_FOUND,
            "not_found",
            missing,
        )
    return FileResponse(
        path,
        media_type="text/javascript; charset=utf-8",
        headers={"Cache-Control": "no-cache"},
    )


@app.get("/firebase-config.js", include_in_schema=False)
async def firebase_config() -> Response:
    return _js_file(
        FIREBASE_CONFIG_PATH,
        "firebase-config.js no esta presente en la imagen.",
    )


@app.get("/auth-client.js", include_in_schema=False)
async def auth_client() -> Response:
    return _js_file(
        AUTH_CLIENT_PATH,
        "auth-client.js no esta presente en la imagen.",
    )


@app.get("/permissions.js", include_in_schema=False)
async def permissions() -> Response:
    return _js_file(
        PERMISSIONS_PATH,
        "permissions.js no esta presente en la imagen.",
    )


@app.get("/stripe-prices.js", include_in_schema=False)
async def stripe_prices() -> Response:
    return _js_file(
        STRIPE_PRICES_PATH,
        "stripe-prices.js no esta presente en la imagen.",
    )


def _brand_logo() -> Response:
    """Sirve `logo-zonguarn.svg` desde la raiz del proyecto."""
    if not LOGO_PATH.is_file():
        return _error(
            status.HTTP_404_NOT_FOUND,
            "not_found",
            "logo-zonguarn.svg no esta presente en la imagen.",
        )
    return FileResponse(
        LOGO_PATH,
        media_type="image/svg+xml",
        headers={"Cache-Control": "no-cache"},
    )


@app.get("/logo-zonguarn.svg", include_in_schema=False)
async def logo() -> Response:
    return _brand_logo()


@app.get("/Logo Zonguarn/logo-zonguarn.svg", include_in_schema=False)
async def logo_in_folder() -> Response:
    return _brand_logo()


# ---------------------------------------------------------------------------
# Manejo de errores
# ---------------------------------------------------------------------------


def _error(status_code: int, code: str, detail: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=ErrorResponse(error=code, detail=detail).model_dump(),
    )


@app.exception_handler(RequestValidationError)
async def _validation_error_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Convierte los errores de validacion en 400.

    FastAPI devuelve 422 por defecto. Se usa 400 porque para un consumidor de
    esta API un dominio vacio o mal formado es simplemente una peticion
    incorrecta, y distinguir 400 de 422 no le aporta nada accionable.
    """
    partes = []
    for error in exc.errors():
        campo = ".".join(str(p) for p in error.get("loc", ()) if p != "body") or "body"
        # pydantic prefija con "Value error, " lo que lanza un validador propio.
        mensaje = str(error.get("msg", "valor invalido")).removeprefix("Value error, ")
        partes.append(f"{campo}: {mensaje}")

    detalle = "; ".join(partes)
    logger.info("Peticion rechazada por validacion: %s", detalle)
    return _error(
        status.HTTP_400_BAD_REQUEST,
        "invalid_request",
        detalle or "La peticion no es valida.",
    )


@app.exception_handler(StarletteHTTPException)
async def _http_exception_handler(
    request: Request, exc: StarletteHTTPException
) -> JSONResponse:
    """Unifica todos los errores HTTP con el envoltorio propio de la API.

    Se registra sobre la excepcion de Starlette y no sobre la de FastAPI porque
    las rutas no encontradas y los metodos no permitidos los lanza el router de
    Starlette: enganchar solo la de FastAPI dejaria esos casos con el formato por
    defecto y la API tendria dos formas de error.
    """
    codigos = {
        status.HTTP_400_BAD_REQUEST: "invalid_request",
        status.HTTP_401_UNAUTHORIZED: "unauthenticated",
        status.HTTP_403_FORBIDDEN: "forbidden",
        status.HTTP_404_NOT_FOUND: "not_found",
        status.HTTP_405_METHOD_NOT_ALLOWED: "method_not_allowed",
        status.HTTP_429_TOO_MANY_REQUESTS: "rate_limited",
        status.HTTP_500_INTERNAL_SERVER_ERROR: "internal_error",
        status.HTTP_503_SERVICE_UNAVAILABLE: "service_unavailable",
        status.HTTP_504_GATEWAY_TIMEOUT: "scan_timeout",
    }
    return _error(
        exc.status_code,
        codigos.get(exc.status_code, "error"),
        str(exc.detail),
    )


@app.exception_handler(Exception)
async def _unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """Ultima red: cualquier excepcion no prevista sale como 500.

    El detalle se registra en el servidor y **no** viaja al cliente. Una traza de
    pila revela rutas, versiones y estructura interna: es informacion util para
    un atacante y de ninguna utilidad para el consumidor legitimo.
    """
    logger.exception("Error no controlado en %s %s", request.method, request.url.path)
    return _error(
        status.HTTP_500_INTERNAL_SERVER_ERROR,
        "internal_error",
        "Error interno al procesar la peticion.",
    )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


_SCAN_EXAMPLE: dict[str, Any] = {
    "domain": "ejemplo.com",
    "scanned_at": "2026-08-25T21:12:00.123456+00:00",
    "duration_ms": 8730,
    "tenant_id": "agencia-01",
    "security_score": 55,
    "score_available": True,
    "max_severity": "critical",
    "coverage": {
        "modules_total": 4,
        "modules_conclusive": 4,
        "is_complete": True,
        "status": "complete",
    },
    "modules": {
        "ssl_tls": {
            "status": "completed",
            "is_conclusive": True,
            "findings_count": 1,
            "max_severity": "critical",
            "duration_ms": 234,
        },
        "security_headers": {
            "status": "completed",
            "is_conclusive": True,
            "findings_count": 1,
            "max_severity": "high",
            "duration_ms": 1186,
        },
        "exposed_ports": {
            "status": "completed",
            "is_conclusive": True,
            "findings_count": 0,
            "max_severity": None,
            "duration_ms": 4102,
        },
        "subdomains": {
            "status": "completed",
            "is_conclusive": True,
            "findings_count": 1,
            "max_severity": "info",
            "duration_ms": 8471,
        },
    },
    "findings_summary": {
        "critical": 1,
        "high": 1,
        "medium": 0,
        "low": 0,
        "info": 1,
        "total": 3,
    },
    "findings": [
        {
            "module": "ssl_tls",
            "code": "SSL_CERT_EXPIRED",
            "severity": "critical",
            "severity_penalty": 30,
            "title": "El certificado esta expirado",
            "evidence": {"not_after": "2026-07-01T00:00:00+00:00"},
            "owasp_reference": "OWASP ASVS 9.1.1",
        }
    ],
}


def _scan_client_ip(request: Request) -> str:
    """IP del visitante. Detrás de un proxy solo es la real si uvicorn arranca
    con `--proxy-headers --forwarded-allow-ips` (ver Dockerfile): es él quien
    traslada `X-Forwarded-For` a `request.client`."""
    client = request.client
    return client.host if client and client.host else "unknown"


def _rate_limit_now() -> float:
    return time.monotonic()


async def _enforce_scan_rate_limit(request: Request) -> None:
    """Ventana deslizante por IP, evaluada antes del semáforo de escaneo."""
    now = _rate_limit_now()
    cutoff = now - SCAN_RATE_LIMIT_WINDOW_SECONDS
    client_ip = _scan_client_ip(request)
    lock: asyncio.Lock = request.app.state.scan_rate_limit_lock
    clients: OrderedDict[str, deque[float]] = request.app.state.scan_rate_clients

    async with lock:
        timestamps = clients.pop(client_ip, deque())
        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()

        if len(timestamps) >= SCAN_RATE_LIMIT_REQUESTS:
            clients[client_ip] = timestamps
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    "Demasiados escaneos desde esta dirección. "
                    "Espere antes de intentarlo de nuevo."
                ),
            )

        timestamps.append(now)
        clients[client_ip] = timestamps
        while len(clients) > SCAN_RATE_LIMIT_MAX_CLIENTS:
            clients.popitem(last=False)


async def _run_engine(
    request: Request,
    domain: str,
    *,
    tenant_id: str | None = None,
    domain_id: str | None = None,
    scan_id: str | None = None,
) -> DomainScanReport:
    """Ejecuta el motor dentro del cupo de concurrencia y del tiempo maximo.

    Raises:
        HTTPException: 504 si excede el tiempo, 500 si el motor falla.
    """
    semaphore: asyncio.Semaphore = request.app.state.scan_semaphore

    async with semaphore:
        try:
            report = await asyncio.wait_for(
                scan_domain_async(
                    domain,
                    tenant_id=tenant_id,
                    domain_id=domain_id,
                    scan_id=scan_id,
                ),
                timeout=SCAN_TIMEOUT_SECONDS,
            )
        except asyncio.TimeoutError:
            # `wait_for` deja de esperar, pero no cancela el hilo del escaneo:
            # ese termina por su cuenta cuando sus propios presupuestos expiran.
            logger.warning("El escaneo de %s excedio %.0fs", domain, SCAN_TIMEOUT_SECONDS)
            raise HTTPException(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                detail=(
                    f"El escaneo de {domain} excedio el tiempo maximo de "
                    f"{SCAN_TIMEOUT_SECONDS:.0f} s."
                ),
            ) from None
        except HTTPException:
            raise
        except Exception as exc:
            # El orquestador ya absorbe los fallos de cada modulo, asi que llegar
            # aqui significa un defecto del motor, no un dominio problematico.
            logger.exception("Fallo interno escaneando %s", domain)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Error interno al ejecutar el escaneo.",
            ) from exc

    logger.info(
        "Escaneo de %s: score=%s completo=%s en %s ms",
        report.domain,
        report.security_score,
        report.is_complete,
        report.duration_ms,
    )
    return report


@app.post(
    f"{API_PREFIX}/scan",
    summary="Escanea un dominio y devuelve su Security Score",
    response_description="Reporte consolidado del dominio.",
    responses={
        200: {"content": {"application/json": {"example": _SCAN_EXAMPLE}}},
        400: {"model": ErrorResponse, "description": "Dominio vacio o mal formado."},
        401: {"model": ErrorResponse, "description": "Bearer presente pero inválido."},
        403: {
            "model": ErrorResponse,
            "description": "Dominio no registrado o re-escaneo no incluido en el plan.",
        },
        429: {"model": ErrorResponse, "description": "Límite por IP excedido."},
        500: {"model": ErrorResponse, "description": "Error interno del motor."},
        503: {"model": ErrorResponse, "description": "Firestore no disponible."},
        504: {"model": ErrorResponse, "description": "El escaneo excedio el tiempo maximo."},
    },
)
async def scan(request: Request, payload: ScanRequest) -> dict[str, Any]:
    """Ejecuta los cuatro modulos de escaneo sobre un dominio.

    Dos modos:

    - Sin `Authorization`: pre-auditoria anonima de la landing. Solo la frena
      el limite por IP y no deja rastro en ninguna cuenta.
    - Con Bearer de Firebase: escaneo del panel. El dominio debe estar dado de
      alta en `users/{uid}/domains`, la cuenta no puede exceder su cuota y, si
      el dominio ya tiene un escaneo, el plan debe permitir re-escaneos
      (business/agencia con suscripcion vigente). El resultado se registra en
      el historial del dominio desde el servidor y se devuelve en `history`.

    El escaneo es sincrono: la respuesta llega cuando termina, tipicamente en
    unos segundos y como maximo unas decenas. Para volumen alto o para escaneos
    programados, lo correcto es una cola de trabajos con `202 Accepted` y
    consulta posterior por `scan_id`; esta version resuelve en linea, que es
    suficiente para la Fase 1.
    """
    await _enforce_scan_rate_limit(request)

    scan_owner: tuple[str, DomainStatus] | None = None
    key_caller = await _api_key_caller(request)
    if key_caller is not None:
        key_uid, key_profile = key_caller
        scan_owner = await _authorize_user_scan(key_uid, payload.domain, profile=key_profile)
    else:
        decoded = await _optional_firebase_user(request)
        if decoded is not None:
            scan_owner = await _authorize_user_scan(str(decoded["uid"]), payload.domain)

    report = await _run_engine(
        request,
        payload.domain,
        tenant_id=payload.tenant_id,
        domain_id=payload.domain_id,
        scan_id=payload.scan_id,
    )
    result = report.to_dict(include_details=payload.include_details)
    if scan_owner is not None:
        uid, status_before = scan_owner
        result["history"] = await _record_user_scan(uid, status_before, report.to_dict())
    return result


async def _optional_firebase_user(request: Request) -> dict[str, Any] | None:
    """Sesion de Firebase si la peticion trae `Authorization`; None si no.

    Un Bearer presente pero invalido es 401, no un escaneo anonimo: el panel
    debe enterarse de que su sesion caduco en vez de obtener un resultado que
    no quedara registrado.
    """
    header = request.headers.get("authorization") or request.headers.get("Authorization") or ""
    if not header.strip():
        return None
    return await _authenticated_firebase_user(request, "Sesión inválida.")


API_KEY_HEADER = "X-API-Key"


def _agency_active(profile: dict[str, Any] | None) -> bool:
    return _plan_of(profile) == "agencia" and _plan_grants_access(profile)


async def _api_key_caller(request: Request) -> tuple[str, dict[str, Any]] | None:
    """Titular de la cabecera `X-API-Key`, o None si la petición no la trae.

    Una cabecera presente nunca degrada a anónimo: si es inválida la respuesta
    es 401, y si el titular ya no tiene Agencia vigente, 403. La key en claro
    jamás se registra; los logs solo llevan su prefijo público.
    """
    raw = request.headers.get(API_KEY_HEADER)
    if raw is None:
        return None
    token = raw.strip()
    if not is_well_formed_api_key(token):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="API key inválida.")
    try:
        owner = await asyncio.to_thread(find_api_key_owner, token)
    except Exception as exc:
        logger.error("No se pudo verificar una API key: %s", exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo verificar la API key.",
        ) from exc
    if owner is None:
        logger.info("API key desconocida prefijo=%s", token[:12])
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="API key inválida.")

    uid, profile = owner
    if not _agency_active(profile):
        logger.info("API key de uid=%s sin plan Agencia vigente", uid)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="La API key requiere un plan Agencia activo.",
        )
    return uid, profile


async def _profile_or_503(uid: str, *, context: str) -> dict[str, Any] | None:
    try:
        return await asyncio.to_thread(get_user_profile, uid)
    except Exception as exc:
        logger.error("%s: no se pudo leer el plan uid=%s: %s", context, uid, exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo verificar el plan.",
        ) from exc


async def _domain_status_or_503(uid: str, domain: str, plan: str, *, context: str) -> DomainStatus:
    try:
        return await asyncio.to_thread(get_domain_status, uid, domain, plan)
    except Exception as exc:
        logger.error(
            "%s: no se pudo leer users/%s/domains/%s: %s", context, uid, domain, exc, exc_info=True
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo verificar el dominio.",
        ) from exc


def _plan_of(profile: dict[str, Any] | None) -> str:
    return str((profile or {}).get("plan") or "").strip().lower()


def _rescan_allowed(profile: dict[str, Any] | None) -> bool:
    """Solo business/agencia con suscripcion vigente pueden re-escanear."""
    return _plan_of(profile) in RESCAN_PLANS and _plan_grants_access(profile)


def _check_domain_belongs(domain_status: DomainStatus, *, action: str) -> None:
    """403 si el dominio no esta dado de alta o la cuenta excede su cuota."""
    if not domain_status.registered:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"El dominio {domain_status.domain} no está registrado en tu cuenta. "
                f"Añádelo en Mis dominios antes de {action}."
            ),
        )
    if domain_status.over_quota:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=over_quota_message(
                domain_status.plan, domain_status.count, domain_status.limit
            ),
        )


async def _require_registered_domain(
    uid: str,
    domain: str,
    profile: dict[str, Any] | None,
    *,
    action: str,
) -> DomainStatus:
    """Barrera comun de /translate y /report/pdf.

    Cierra el atajo de pedir traducciones o PDFs de dominios ajenos: solo se
    aceptan dominios registrados en la cuenta y solo si esta no excede la
    cuota de su plan.
    """
    domain_status = await _domain_status_or_503(uid, domain, _plan_of(profile), context=action)
    try:
        _check_domain_belongs(domain_status, action=action)
    except HTTPException:
        logger.info(
            "Dominio rechazado para %s: uid=%s dominio=%s registrado=%s cuota=%d/%d",
            action,
            uid,
            domain,
            domain_status.registered,
            domain_status.count,
            domain_status.limit,
        )
        raise
    return domain_status


async def _authorize_user_scan(
    uid: str, domain: str, *, profile: dict[str, Any] | None = None
) -> tuple[str, DomainStatus]:
    """Autoriza un escaneo autenticado antes de gastar recursos del motor.

    `profile` llega ya leído cuando el llamador se identificó con API key.
    """
    if profile is None:
        profile = await _profile_or_503(uid, context="scan")
    domain_status = await _domain_status_or_503(uid, domain, _plan_of(profile), context="scan")
    _check_domain_belongs(domain_status, action="escanearlo")

    if domain_status.scan_count >= 1 and not _rescan_allowed(profile):
        logger.info(
            "Re-escaneo denegado uid=%s dominio=%s plan=%s escaneos=%d",
            uid,
            domain,
            domain_status.plan,
            domain_status.scan_count,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"El escaneo inicial de {domain} ya se realizó. "
                "El re-escaneo requiere un plan Business o Agencia activo."
            ),
        )
    return uid, domain_status


async def _record_user_scan(
    uid: str, status_before: DomainStatus, report: dict[str, Any]
) -> dict[str, Any]:
    """Registra el escaneo en el historial. Si Firestore falla, el usuario
    conserva el resultado y la respuesta lo declara con `recorded: false`."""
    try:
        record = await asyncio.to_thread(record_scan, uid, status_before.domain, report)
    except Exception as exc:
        logger.error(
            "scan: no se pudo registrar el escaneo de %s para uid=%s: %s",
            status_before.domain,
            uid,
            exc,
            exc_info=True,
        )
        return {"recorded": False, "scan_id": None, "scan_count": status_before.scan_count}
    return record.to_dict()


def _translation_json(item: Any) -> dict[str, Any]:
    """Proyecta una traduccion al contrato cacheable del endpoint.

    Conserva los campos del motor (`severity`, `owasp_reference`, `modules`,
    `titulo_tecnico`) para que el PDF pinte el borde por severidad y la
    referencia OWASP. El LLM no los redacta: vienen de `TranslatedFinding`.
    """
    severity = item.severity
    return {
        "finding_code": item.finding_code,
        "titulo_amigable": item.titulo_amigable,
        "impacto_negocio": item.impacto_negocio,
        "plan_de_accion": list(item.plan_de_accion),
        "severity": getattr(severity, "value", severity),
        "titulo_tecnico": item.titulo_tecnico,
        "modules": list(item.modules or []),
        "owasp_reference": item.owasp_reference,
    }


def _canonical_evidence(evidence_items: list[dict[str, Any]]) -> str:
    """JSON estable e independiente del orden de claves y ocurrencias."""
    serialized = [
        json.dumps(
            evidence,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        for evidence in evidence_items
    ]
    return f"[{','.join(sorted(serialized))}]"


def _translation_cache_key(
    finding_code: str, evidence_items: list[dict[str, Any]]
) -> str:
    canonical = _canonical_evidence(evidence_items)
    material = f"{finding_code}\0{canonical}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def _translation_cache_keys(
    payload: TranslateRequest | PdfReportRequest,
) -> tuple[list[str], dict[str, str]]:
    ordered_codes: list[str] = []
    evidence_by_code: dict[str, list[dict[str, Any]]] = {}
    for item in payload.findings:
        if item.finding_code not in evidence_by_code:
            ordered_codes.append(item.finding_code)
            evidence_by_code[item.finding_code] = []
        evidence_by_code[item.finding_code].append(item.evidence)
    return ordered_codes, {
        code: _translation_cache_key(code, evidence_by_code[code])
        for code in ordered_codes
    }


def _translation_cache_get(key: str) -> dict[str, Any] | None:
    value = TRANSLATION_CACHE.pop(key, None)
    if value is not None:
        TRANSLATION_CACHE[key] = value
    return value


def _translation_cache_set(key: str, value: dict[str, Any]) -> None:
    TRANSLATION_CACHE.pop(key, None)
    TRANSLATION_CACHE[key] = value
    while len(TRANSLATION_CACHE) > TRANSLATION_CACHE_MAX_SIZE:
        TRANSLATION_CACHE.popitem(last=False)


def _parse_scanned_at(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    iso = getattr(value, "isoformat", None)
    if callable(iso):
        try:
            value = iso()
        except TypeError:
            pass
    text = str(value or "").strip()
    if text:
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _finding_from_stored(raw: dict[str, Any]) -> tuple[str, Finding] | None:
    """Reconstruye un hallazgo del historial. Descarta filas sin codigo."""
    code = str(raw.get("finding_code") or raw.get("code") or "").strip()
    if not code:
        return None
    module = str(raw.get("module") or "unknown").strip() or "unknown"
    title = str(raw.get("title") or code).strip() or code
    evidence = raw.get("evidence") if isinstance(raw.get("evidence"), dict) else {}
    try:
        severity = Severity(str(raw.get("severity") or "info").strip().lower())
    except ValueError:
        severity = Severity.INFO
    return module, Finding(
        code=code,
        severity=severity,
        title=title,
        evidence=evidence,
        owasp_reference=str(raw.get("owasp_reference") or ""),
    )


def _stored_scan_to_payload(domain: str, stored: dict[str, Any]) -> TranslateRequest:
    """Convierte el documento de Firestore en el contrato interno de traduccion.

    Ignora cualquier lista de hallazgos que el cliente hubiera enviado: la
    unica fuente es `scans/{id}` escrito por la API (`recordedBy: api`).
    """
    findings: list[FindingTranslationRequest] = []
    raw_findings = stored.get("findings") if isinstance(stored.get("findings"), list) else []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        parsed = _finding_from_stored(item)
        if parsed is None:
            continue
        module, finding = parsed
        findings.append(
            FindingTranslationRequest(
                finding_code=finding.code,
                module=module,
                severity=finding.severity,
                title=finding.title,
                evidence=finding.evidence,
                owasp_reference=finding.owasp_reference,
            )
        )
    score = stored.get("security_score")
    if stored.get("score_available") is False:
        score = None
    return TranslateRequest(
        domain=domain,
        security_score=score if isinstance(score, int) else None,
        findings=findings,
        tenant_id=stored.get("tenant_id"),
        domain_id=stored.get("domain_id"),
        scan_id=stored.get("scan_id"),
    )


def _agency_brand(profile: dict[str, Any] | None) -> dict[str, str]:
    """Marca blanca solo para Agencia. Cualquier otro plan recibe Zonguarn."""
    data = profile or {}
    if str(data.get("plan") or "").strip().lower() != "agencia":
        return {"brand_name": "Zonguarn", "brand_logo_url": ""}
    name = str(data.get("brand_name") or "").strip()
    logo = str(data.get("brand_logo_url") or "").strip()
    if logo and not logo.lower().startswith(("https://", "http://", "data:image/")):
        logo = ""
    return {
        "brand_name": name or "Zonguarn",
        "brand_logo_url": logo,
    }


async def _latest_scan_or_404(uid: str, domain: str) -> dict[str, Any]:
    try:
        stored = await asyncio.to_thread(get_latest_scan, uid, domain)
    except Exception as exc:
        logger.error(
            "No se pudo leer el ultimo escaneo de %s para uid=%s: %s",
            domain,
            uid,
            exc,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo leer el historial del dominio.",
        ) from exc
    if not stored:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No hay un escaneo registrado para {domain}.",
        )
    return stored


def _translation_report(
    payload: TranslateRequest, missing_codes: set[str]
) -> DomainScanReport:
    """Reconstruye solo los hallazgos que necesitan una llamada al LLM."""
    findings = [
        (
            item.module,
            Finding(
                code=item.finding_code,
                severity=item.severity,
                title=item.title,
                evidence=item.evidence,
                owasp_reference=item.owasp_reference,
            ),
        )
        for item in payload.findings
        if item.finding_code in missing_codes
    ]
    return DomainScanReport(
        domain=payload.domain,
        scanned_at=datetime.now(timezone.utc),
        duration_ms=0,
        security_score=payload.security_score,
        findings=findings,
        tenant_id=payload.tenant_id,
        domain_id=payload.domain_id,
        scan_id=payload.scan_id,
    )


async def _translate_payload(
    request: Request, payload: TranslateRequest | PdfReportRequest
) -> list[dict[str, Any]]:
    """Traduce con la misma lista blanca para API y PDF.

    INFO y codigos no concluyentes se descartan antes de mirar la cache, para
    que una traduccion previa tampoco los devuelva como riesgos.
    """
    payload = payload.model_copy(
        update={
            "findings": [
                item
                for item in payload.findings
                if is_actionable_finding(item.finding_code, item.severity)
            ]
        }
    )
    ordered_codes, cache_keys = _translation_cache_keys(payload)
    if not ordered_codes:
        return []
    lock: asyncio.Lock = request.app.state.translation_cache_lock

    async with lock:
        cached = {
            code: value
            for code in ordered_codes
            if (value := _translation_cache_get(cache_keys[code])) is not None
        }
        missing_codes = set(ordered_codes) - set(cached)
        transient: dict[str, dict[str, Any]] = {}

        if missing_codes:
            report = _translation_report(payload, missing_codes)
            result = await translate_findings_to_business_async(report)

            for item in result.findings:
                translation = _translation_json(item)
                transient[item.finding_code] = translation
                # Un fallback suele indicar una falla temporal del proveedor.
                # Se devuelve en esta respuesta, pero no se cachea para que la
                # siguiente peticion pueda reintentar la traduccion real.
                if item.source == TranslationSource.LLM:
                    _translation_cache_set(
                        cache_keys[item.finding_code],
                        translation,
                    )
                    cached[item.finding_code] = translation

        combined = []
        for code in ordered_codes:
            translation = cached.get(code) or transient.get(code)
            if translation is not None:
                combined.append(translation)

    return combined


@app.post(
    f"{API_PREFIX}/translate",
    summary="Traduce hallazgos confirmados a lenguaje de negocio",
    response_model=list[BusinessTranslationResponse],
    response_description="Una traduccion por cada finding_code distinto.",
    responses={
        400: {"model": ErrorResponse, "description": "Payload invalido."},
        401: {"model": ErrorResponse, "description": "Sin sesión de Firebase."},
        403: {
            "model": ErrorResponse,
            "description": "Plan no activo, dominio no registrado o cuota excedida.",
        },
        404: {"model": ErrorResponse, "description": "El dominio no tiene escaneos registrados."},
        503: {"model": ErrorResponse, "description": "Firestore no disponible."},
        500: {"model": ErrorResponse, "description": "Error interno de traduccion."},
    },
)
async def translate(
    request: Request, payload: TranslateRequest
) -> list[dict[str, Any]]:
    """Combina traducciones cacheadas con una unica llamada para los misses.

    Los hallazgos del cuerpo se descartan. Solo se traduce el ultimo escaneo
    de `users/{uid}/domains/{domain}/scans` escrito por la API.
    """
    uid, profile = await _require_active_plan(request)
    await _require_registered_domain(uid, payload.domain, profile, action="traducir hallazgos")
    stored = await _latest_scan_or_404(uid, payload.domain)
    return await _translate_payload(request, _stored_scan_to_payload(payload.domain, stored))


def _bearer_token(request: Request, detail: str = "Inicie sesión.") -> str:
    header = request.headers.get("authorization") or request.headers.get("Authorization") or ""
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=detail,
        )
    return token.strip()


async def _authenticated_firebase_user(
    request: Request,
    detail: str = "Inicie sesión para continuar.",
) -> dict[str, Any]:
    try:
        decoded = await asyncio.to_thread(
            verify_firebase_id_token,
            _bearer_token(request, detail),
        )
    except HTTPException:
        raise
    except FirebaseUnavailable as exc:
        logger.error("Firebase Admin no disponible en %s: %s", request.url.path, exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo verificar la sesión en el servidor.",
        ) from exc
    except Exception as exc:
        logger.info("Token de Firebase rechazado en %s: %s", request.url.path, exc)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sesión inválida.",
        ) from exc
    if not decoded.get("uid"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sesión inválida.",
        )
    return decoded


_plan_grants_access = plan_grants_access
"""Criterio central de acceso, definido en `stripe_billing` para que el worker
de monitoreo lo comparta sin importar la app HTTP."""


async def _require_active_plan(
    request: Request,
    *,
    action: str = "traducir hallazgos",
) -> tuple[str, dict[str, Any]]:
    """Exige sesión de Firebase (o API key de Agencia) y un plan vigente.

    Misma barrera para /translate y /report/pdf: 401 sin credencial, 503 si no
    se pudo leer el perfil y 403 cuando el plan no otorga acceso. Devuelve
    `(uid, perfil)` para que el llamador siga comprobando el dominio.
    """
    key_caller = await _api_key_caller(request)
    if key_caller is not None:
        return key_caller

    decoded = await _authenticated_firebase_user(
        request,
        f"Inicie sesión para {action}.",
    )
    uid = str(decoded["uid"])
    try:
        profile = await asyncio.to_thread(get_user_profile, uid)
    except Exception as exc:
        logger.error(
            "No se pudo verificar el plan para uid=%s: %s",
            uid,
            exc,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo verificar el plan activo.",
        ) from exc

    if not _plan_grants_access(profile):
        logger.info(
            "Acceso denegado a %s para uid=%s (plan=%s, subscriptionStatus=%s)",
            action,
            uid,
            (profile or {}).get("plan"),
            (profile or {}).get("subscriptionStatus"),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Se requiere un plan activo (Starter, Business o Agencia) para {action}.",
        )
    return uid, (profile or {})


@app.post(
    f"{API_PREFIX}/report/pdf",
    summary="Genera un reporte ejecutivo PDF",
    response_class=Response,
    responses={
        200: {"content": {"application/pdf": {}}},
        400: {"model": ErrorResponse, "description": "Reporte inválido."},
        401: {"model": ErrorResponse, "description": "Sin sesión de Firebase."},
        403: {
            "model": ErrorResponse,
            "description": "Plan no activo, dominio no registrado o cuota excedida.",
        },
        404: {"model": ErrorResponse, "description": "El dominio no tiene escaneos registrados."},
        503: {"model": ErrorResponse, "description": "Motor PDF o Firestore no disponibles."},
    },
)
async def report_pdf(request: Request, payload: PdfReportRequest) -> Response:
    """Traduce el ultimo escaneo registrado y genera el PDF.

    Misma barrera que /translate: el PDF incluye la traducción IA, el dominio
    debe ser de la cuenta y los hallazgos se leen de Firestore, no del cuerpo.
    Agencia inyecta `brand_name` y `brand_logo_url` del perfil.
    """
    uid, profile = await _require_active_plan(request, action="generar el reporte PDF")
    await _require_registered_domain(
        uid, payload.domain, profile, action="generar el reporte PDF"
    )
    stored = await _latest_scan_or_404(uid, payload.domain)
    source = _stored_scan_to_payload(payload.domain, stored)
    translations = await _translate_payload(request, source)
    brand = _agency_brand(profile)
    report_data = {
        "domain": payload.domain,
        "security_score": source.security_score,
        "tenant_id": source.tenant_id,
        "domain_id": source.domain_id,
        "scan_id": source.scan_id or stored.get("scan_id"),
        "scanned_at": stored.get("scanned_at"),
        "coverage": stored.get("coverage") or {},
        "module_status": stored.get("module_status") or stored.get("modules") or {},
        "findings_summary": stored.get("findings_summary") or {},
        "findings": [item.model_dump(by_alias=False) for item in source.findings],
        "brand_name": brand["brand_name"],
        "brand_logo_url": brand["brand_logo_url"],
    }

    try:
        with tempfile.TemporaryDirectory(prefix="zonguarn-pdf-") as directory:
            output = Path(directory) / "reporte.pdf"
            await asyncio.to_thread(
                generate_executive_pdf,
                report_data,
                translations,
                str(output),
            )
            pdf_bytes = await asyncio.to_thread(output.read_bytes)
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except RuntimeError as exc:
        logger.error("Motor PDF no disponible: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="El generador PDF no está disponible en el servidor.",
        ) from exc
    except Exception as exc:
        logger.exception("No se pudo generar el reporte PDF")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="No se pudo generar el reporte PDF.",
        ) from exc

    safe_domain = re.sub(r"[^a-zA-Z0-9.-]+", "-", payload.domain).strip(".-")
    filename = f"zonguarn-{safe_domain or 'reporte'}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get(
    f"{API_PREFIX}/users/me",
    summary="Perfil y plan del usuario autenticado",
    responses={
        401: {"model": ErrorResponse, "description": "Sin sesión de Firebase."},
        404: {"model": ErrorResponse, "description": "No hay documento de usuario."},
        503: {"model": ErrorResponse, "description": "Firestore no disponible."},
    },
)
async def users_me(request: Request) -> dict[str, Any]:
    """Lee el plan en Firestore. El Bearer token ya lo validó el middleware."""
    decoded = getattr(request.state, "firebase_user", None)
    if not isinstance(decoded, dict):
        decoded = await _authenticated_firebase_user(request, "Inicie sesión para ver su plan.")

    uid = str(decoded.get("uid") or "")
    if not uid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sesión inválida.",
        )

    try:
        data = await asyncio.to_thread(get_user_profile, uid)
    except Exception as exc:
        logger.error("users/me: error al leer el plan uid=%s: %s", uid, exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo verificar la suscripción.",
        ) from exc

    if data is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No hay un perfil de suscripción para esta cuenta.",
        )

    return public_user_payload(uid, data, decoded.get("email"))


@app.post(
    f"{API_PREFIX}/domains",
    summary="Da de alta un dominio en monitoreo respetando la cuota del plan",
    response_model=DomainCreateResponse,
    response_model_exclude_none=True,
    responses={
        200: {"description": "El dominio ya estaba registrado; no consume cuota."},
        201: {"description": "Dominio registrado."},
        400: {"model": ErrorResponse, "description": "Dominio inválido o no público."},
        401: {"model": ErrorResponse, "description": "Sin sesión de Firebase."},
        403: {
            "model": ErrorResponse,
            "description": "Cuota agotada, o `client_id` sin plan Agencia activo.",
        },
        404: {"model": ErrorResponse, "description": "El `client_id` no existe en el CRM."},
        503: {"model": ErrorResponse, "description": "Firestore no disponible."},
    },
)
async def create_domain(
    request: Request, payload: DomainCreateRequest, response: Response
) -> dict[str, Any]:
    """Unica via de creacion de `users/{uid}/domains/{domain}`.

    Las reglas de Firestore niegan `create` al cliente, asi que la cuota
    (1 dominio para free/starter/business, 25 para agencia) solo puede
    sortearse pasando por aqui, donde se cuenta con el Admin SDK dentro de
    una transaccion. No exige plan de pago: un usuario free tiene derecho a
    su unico dominio.
    """
    decoded = await _authenticated_firebase_user(
        request, "Inicie sesión para añadir dominios."
    )
    uid = str(decoded["uid"])

    try:
        profile = await asyncio.to_thread(get_user_profile, uid)
    except Exception as exc:
        logger.error("domains: no se pudo leer el plan uid=%s: %s", uid, exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo verificar el plan.",
        ) from exc

    plan = str((profile or {}).get("plan") or "")
    client_id = payload.client_id
    if client_id is not None and not _agency_active(profile):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Asociar dominios a clientes requiere un plan Agencia activo.",
        )

    try:
        if client_id is None:
            result = await asyncio.to_thread(register_domain, uid, payload.domain, plan)
        else:
            result = await asyncio.to_thread(
                register_domain, uid, payload.domain, plan, client_id=client_id
            )
    except ClientNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except DomainQuotaExceeded as exc:
        logger.info(
            "domains: cuota agotada uid=%s plan=%s (%d/%d) dominio=%s",
            uid,
            exc.plan,
            exc.count,
            exc.limit,
            payload.domain,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc
    except Exception as exc:
        logger.error(
            "domains: Firestore falló al registrar %s para uid=%s: %s",
            payload.domain,
            uid,
            exc,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo registrar el dominio. Intente de nuevo.",
        ) from exc

    response.status_code = (
        status.HTTP_201_CREATED if result.created else status.HTTP_200_OK
    )
    return result.to_dict()


@app.post(
    f"{API_PREFIX}/domains/{{domain}}/adopt-scan",
    summary="Adopta el escaneo de la landing como historial inicial del dominio",
    responses={
        200: {"description": "Dominio escaneado por el motor y registrado por la API."},
        400: {"model": ErrorResponse, "description": "Dominio inválido."},
        401: {"model": ErrorResponse, "description": "Sin sesión de Firebase."},
        403: {
            "model": ErrorResponse,
            "description": "Dominio no registrado, cuota excedida o ya tiene un escaneo.",
        },
        429: {"model": ErrorResponse, "description": "Límite por IP excedido."},
        500: {"model": ErrorResponse, "description": "Error interno del motor."},
        503: {"model": ErrorResponse, "description": "Firestore no disponible."},
        504: {"model": ErrorResponse, "description": "El escaneo excedio el tiempo maximo."},
    },
)
async def adopt_domain_scan(request: Request, domain: str) -> dict[str, Any]:
    """Convierte el escaneo de la landing en el escaneo inicial del dominio.

    El reporte que guarda el navegador es manipulable, y del historial salen el
    PDF y el plan de IA. Por eso el cuerpo de la peticion se ignora: el motor
    vuelve a medir el dominio y solo se registra ese resultado.

    El dominio debe existir (POST /domains) y `scanCount` debe ser 0. Si ya
    hay un escaneo, 403: starter no puede colar un segundo resultado desde
    la landing. Responde como /scan: el reporte con su `history`.
    """
    await _enforce_scan_rate_limit(request)
    decoded = await _authenticated_firebase_user(
        request, "Inicie sesión para guardar el escaneo."
    )
    uid = str(decoded["uid"])
    try:
        hostname, _ = normalize_domain(domain)
        _reject_non_public_target(hostname)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    profile = await _profile_or_503(uid, context="adopt-scan")
    domain_status = await _domain_status_or_503(
        uid, hostname, _plan_of(profile), context="adopt-scan"
    )
    _check_domain_belongs(domain_status, action="guardar el escaneo")
    if domain_status.scan_count != 0:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"El escaneo inicial de {hostname} ya se registró. "
                "No se puede adoptar otro reporte de la landing."
            ),
        )

    report = (await _run_engine(request, hostname)).to_dict()
    try:
        record = await asyncio.to_thread(adopt_scan, uid, hostname, report)
    except ScanAlreadyRecorded as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception as exc:
        logger.error(
            "adopt-scan: Firestore falló para %s uid=%s: %s",
            hostname,
            uid,
            exc,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo guardar el escaneo. Intente de nuevo.",
        ) from exc

    return {**report, "history": record.to_dict()}


@app.post(
    f"{API_PREFIX}/checkout/session",
    summary="Crea una sesión de Stripe Checkout",
    response_model=CheckoutSessionResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Producto o URLs inválidos."},
        401: {"model": ErrorResponse, "description": "Sin sesión de Firebase."},
        503: {"model": ErrorResponse, "description": "Stripe o Firebase no disponibles."},
    },
)
async def checkout_session(
    request: Request, payload: CheckoutSessionRequest
) -> dict[str, str]:
    """Sustituye la Cloud Function: el pago se crea en este mismo proceso."""
    decoded = await _authenticated_firebase_user(request, "Inicie sesión.")
    uid = str(decoded["uid"])
    email = (payload.customer_email or decoded.get("email") or "").strip()
    try:
        return await asyncio.to_thread(
            create_checkout_session,
            uid=uid,
            customer_email=email,
            product_id=payload.product_id.strip(),
            price_id=payload.price_id.strip(),
            success_url=payload.success_url.strip(),
            cancel_url=payload.cancel_url.strip(),
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except RuntimeError as exc:
        logger.error("Checkout no configurado: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Stripe no está configurado en el servidor.",
        ) from exc
    except stripe.StripeError as exc:
        # El mensaje de Stripe puede incluir ids o parte de la clave: solo al log.
        logger.error("Stripe falló al crear el checkout uid=%s: %s", uid, exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo iniciar el pago con Stripe. Intente de nuevo.",
        ) from exc


@app.post(
    f"{API_PREFIX}/billing/portal",
    summary="Abre el portal de facturación de Stripe del usuario",
    response_model=BillingPortalResponse,
    responses={
        400: {"model": ErrorResponse, "description": "return_url inválida."},
        401: {"model": ErrorResponse, "description": "Sin sesión de Firebase."},
        404: {"model": ErrorResponse, "description": "La cuenta no tiene cliente de Stripe."},
        503: {"model": ErrorResponse, "description": "Stripe o Firestore no disponibles."},
    },
)
async def billing_portal(request: Request, payload: BillingPortalRequest) -> dict[str, str]:
    """Devuelve una URL de un solo uso al Customer Portal.

    El cliente de Stripe se resuelve en el servidor desde `customers/{uid}`;
    el navegador solo aporta la sesión de Firebase y la URL de retorno.
    """
    decoded = await _authenticated_firebase_user(
        request, "Inicie sesión para gestionar su suscripción."
    )
    uid = str(decoded["uid"])
    try:
        return await asyncio.to_thread(
            create_billing_portal_session, uid=uid, return_url=payload.return_url
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except RuntimeError as exc:
        logger.error("Portal de facturación no disponible: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Stripe no está configurado en el servidor.",
        ) from exc
    except Exception as exc:
        logger.error("Portal de facturación falló para uid=%s: %s", uid, exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo abrir el portal de facturación. Intente de nuevo.",
        ) from exc


async def _require_agency_session(request: Request, *, action: str) -> str:
    """Sesión de Firebase con plan Agencia vigente; devuelve el uid.

    Solo acepta Bearer, nunca `X-API-Key`: una key filtrada no debe poder
    rotarse a sí misma ni cambiar la marca con la que se firman los reportes.
    """
    decoded = await _authenticated_firebase_user(request, f"Inicie sesión para {action}.")
    uid = str(decoded["uid"])
    profile = await _profile_or_503(uid, context=action)
    if not _agency_active(profile):
        logger.info(
            "%s denegado uid=%s plan=%s subscriptionStatus=%s",
            action,
            uid,
            (profile or {}).get("plan"),
            (profile or {}).get("subscriptionStatus"),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Se requiere un plan Agencia activo para {action}.",
        )
    return uid


_AGENCY_RESPONSES: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Sin sesión de Firebase."},
    403: {"model": ErrorResponse, "description": "Plan Agencia no activo."},
    503: {"model": ErrorResponse, "description": "Firestore no disponible."},
}


@app.post(
    f"{API_PREFIX}/api-keys",
    summary="Genera o rota la API key de la cuenta (plan Agencia)",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiKeyResponse,
    responses=_AGENCY_RESPONSES,
)
async def create_api_key(request: Request, response: Response) -> dict[str, str]:
    """Emite una key nueva e invalida la anterior en el mismo acto.

    El token completo viaja solo en esta respuesta (`Cache-Control: no-store`);
    Firestore guarda su SHA-256, el prefijo y la fecha.
    """
    uid = await _require_agency_session(request, action="gestionar API keys")
    try:
        issued = await asyncio.to_thread(issue_api_key, uid)
    except Exception as exc:
        logger.error("No se pudo emitir la API key de uid=%s: %s", uid, exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo generar la API key. Intente de nuevo.",
        ) from exc
    response.headers["Cache-Control"] = "no-store"
    logger.info("API key emitida uid=%s prefijo=%s", uid, issued.prefix)
    return issued.to_dict()


@app.delete(
    f"{API_PREFIX}/api-keys",
    summary="Revoca la API key de la cuenta (plan Agencia)",
    response_model=ApiKeyRevokeResponse,
    responses=_AGENCY_RESPONSES,
)
async def delete_api_key(request: Request) -> dict[str, bool]:
    uid = await _require_agency_session(request, action="gestionar API keys")
    try:
        revoked = await asyncio.to_thread(revoke_api_key, uid)
    except Exception as exc:
        logger.error("No se pudo revocar la API key de uid=%s: %s", uid, exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo revocar la API key. Intente de nuevo.",
        ) from exc
    logger.info("API key revocada uid=%s existia=%s", uid, revoked)
    return {"revoked": revoked}


@app.put(
    f"{API_PREFIX}/users/me/branding",
    summary="Configura la marca blanca de los reportes (plan Agencia)",
    response_model=BrandingResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Nombre o logo inválidos."},
        **_AGENCY_RESPONSES,
    },
)
async def update_branding(request: Request, payload: BrandingRequest) -> dict[str, str]:
    """Guarda nombre comercial y logo tras validarlos en el servidor.

    El modelo ya validó la sintaxis; aquí se exige además que un logo HTTPS
    resuelva solo a IPs públicas, para no persistir un destino que el render
    PDF rechazaría de todos modos.
    """
    uid = await _require_agency_session(request, action="configurar la marca blanca")
    try:
        logo = await asyncio.to_thread(
            validate_brand_logo_url, payload.brand_logo_url, resolve=True
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    try:
        return await asyncio.to_thread(save_branding, uid, payload.brand_name, logo)
    except Exception as exc:
        logger.error("No se pudo guardar la marca de uid=%s: %s", uid, exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo guardar la marca blanca. Intente de nuevo.",
        ) from exc


@app.get(
    "/health",
    summary="Sonda de salud",
    response_model=HealthResponse,
    response_description="Estado del servicio.",
)
async def health() -> HealthResponse:
    """Comprobacion barata para balanceadores y orquestadores de contenedores.

    No toca la red ni el motor a proposito: una sonda que dependiera de crt.sh
    marcaria el servicio como caido cada vez que un tercero tiene problemas.
    """
    return HealthResponse(
        status="ok",
        version=API_VERSION,
        max_concurrent_scans=MAX_CONCURRENT_SCANS,
    )


if __name__ == "__main__":
    import uvicorn

    logging.basicConfig(
        level=logging.INFO, format="%(levelname)-8s %(name)s: %(message)s"
    )
    uvicorn.run(app, host="127.0.0.1", port=8000)
