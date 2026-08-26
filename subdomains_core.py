"""
Zonguarn V1.0 - subdomains_core
===============================

Modulo de pre-auditoria: enumeracion pasiva de subdominios.

Cuarto y ultimo modulo del alcance de la Fase 1 (enumeracion de subdominios).

Enumeracion pasiva via Certificate Transparency
-----------------------------------------------
No se hace fuerza bruta de DNS ni se envia un solo paquete a la infraestructura
del cliente. Se consulta `crt.sh`, que indexa los logs publicos de Certificate
Transparency: desde 2018 toda autoridad certificadora reconocida por los
navegadores debe publicar en esos logs cada certificado que emite, asi que
cualquier subdominio con HTTPS deja un registro publico permanente.

Esto encaja exactamente con la promesa de **cero friccion**: la informacion ya es
publica, el cliente no nota nada, y ningun IDS registra actividad. Es tambien el
motivo por el que este modulo mapea *superficie* y no evalua defectos.

Lo que Certificate Transparency si y no prueba
----------------------------------------------
CT es un archivo historico, no un inventario en vivo. Un nombre puede aparecer
porque existio en 2019 y estar apagado hoy. Por eso el modulo separa el total
historico de los nombres que **hoy** tienen un certificado vigente: reportar 200
subdominios cuando 150 llevan anios muertos es exactamente el ruido que
"certeza sobre volumen" evita.

En sentido inverso, CT tampoco es exhaustivo: un subdominio que solo sirve HTTP,
o que usa un certificado autofirmado o interno, no aparece. La ausencia no prueba
nada y el reporte lo declara.

Principios de diseno
--------------------
1. `MAPEO, NO JUICIO`: todos los hallazgos son INFO (penalizacion 0). Tener
   subdominios no es un defecto, y este modulo nunca mueve el Security Score.
2. `LA FUENTE ES UN TERCERO`: a diferencia de `headers_core`, aqui la respuesta
   HTTP no es el sujeto del analisis sino el transporte de datos ajenos. Un 500
   de crt.sh no dice nada sobre la seguridad del cliente: es un escaneo no
   concluyente, no un hallazgo.
3. `DATOS EXTERNOS = DATOS SUCIOS`: todo nombre pasa por validacion sintactica y
   por una comprobacion de alcance antes de entrar al inventario.
4. `TIMEOUTS ESTRICTOS`: crt.sh es notoriamente lento e inestable, asi que hay
   limites por fase, presupuesto de pared, tope de bytes y un reintento acotado.
5. `NUNCA ABORTAR`: la funcion publica no propaga excepciones.

Uso rapido
----------
    from subdomains_core import scan_subdomains

    result = scan_subdomains("ejemplo.com")
    print(result.status, result.subdomains)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import logging
import re
import socket
import ssl
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, Sequence

import httpx

from core_types import (
    Finding,
    ScanStatus,
    Severity,
    TimeBudget,
    code_value,
    normalize_domain,
)

__all__ = [
    "FindingCode",
    "SubdomainRecord",
    "SubdomainsScanResult",
    "SubdomainsScanConfig",
    "clean_subdomain_name",
    "extract_subdomains",
    "scan_subdomains",
    "scan_subdomains_batch",
]

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())

MODULE_NAME = "subdomains"

CT_ENDPOINT = "https://crt.sh/"
"""Interfaz de consulta de los logs de Certificate Transparency."""


# ---------------------------------------------------------------------------
# Taxonomia del modulo
# ---------------------------------------------------------------------------


class FindingCode(str, Enum):
    """Codigos estables de hallazgo.

    Todos se emiten con severidad INFO: el modulo mapea la superficie de ataque,
    no juzga configuraciones.
    """

    INVENTORY = "SUB_INVENTORY"
    NONE_FOUND = "SUB_NONE_FOUND"
    SENSITIVE_ENVIRONMENT = "SUB_SENSITIVE_ENVIRONMENT"
    WILDCARD_CERTIFICATE = "SUB_WILDCARD_CERTIFICATE"
    RESULTS_TRUNCATED = "SUB_RESULTS_TRUNCATED"
    SCAN_INCONCLUSIVE = "SUB_SCAN_INCONCLUSIVE"


# ---------------------------------------------------------------------------
# Etiquetas de interes para el auditor
# ---------------------------------------------------------------------------


_SENSITIVE_LABELS: dict[str, str] = {
    # Entornos que no deberian ser publicos.
    "dev": "entorno de no produccion",
    "development": "entorno de no produccion",
    "test": "entorno de no produccion",
    "testing": "entorno de no produccion",
    "qa": "entorno de no produccion",
    "uat": "entorno de no produccion",
    "stage": "entorno de no produccion",
    "staging": "entorno de no produccion",
    "preprod": "entorno de no produccion",
    "sandbox": "entorno de no produccion",
    "demo": "entorno de no produccion",
    "local": "entorno de no produccion",
    # Paneles de administracion.
    "admin": "panel de administracion",
    "administrator": "panel de administracion",
    "panel": "panel de administracion",
    "cpanel": "panel de administracion",
    "whm": "panel de administracion",
    "plesk": "panel de administracion",
    "phpmyadmin": "panel de administracion",
    "pma": "panel de administracion",
    "adminer": "panel de administracion",
    # Herramientas internas de desarrollo.
    "jenkins": "herramienta interna de desarrollo",
    "gitlab": "herramienta interna de desarrollo",
    "git": "herramienta interna de desarrollo",
    "jira": "herramienta interna de desarrollo",
    "confluence": "herramienta interna de desarrollo",
    "sonarqube": "herramienta interna de desarrollo",
    "nexus": "herramienta interna de desarrollo",
    "artifactory": "herramienta interna de desarrollo",
    "grafana": "herramienta interna de desarrollo",
    "kibana": "herramienta interna de desarrollo",
    "prometheus": "herramienta interna de desarrollo",
    "portainer": "herramienta interna de desarrollo",
    "rancher": "herramienta interna de desarrollo",
    # Acceso remoto.
    "vpn": "acceso remoto",
    "rdp": "acceso remoto",
    "citrix": "acceso remoto",
    "remote": "acceso remoto",
    # Bases de datos.
    "db": "base de datos",
    "database": "base de datos",
    "mysql": "base de datos",
    "postgres": "base de datos",
    "mongo": "base de datos",
    "redis": "base de datos",
    "elastic": "base de datos",
    "elasticsearch": "base de datos",
    # Activos heredados.
    "old": "activo heredado",
    "legacy": "activo heredado",
    "deprecated": "activo heredado",
    "backup": "activo heredado",
    "backups": "activo heredado",
    "archive": "activo heredado",
}
"""Etiquetas cuya presencia merece la atencion del auditor.

La coincidencia es **exacta sobre la etiqueta mas a la izquierda**, no por
subcadena: buscar "dev" dentro del nombre marcaria `devops`, `developers` o
`device` y llenaria el reporte de falsos positivos. Se excluyen a proposito
nombres tan comunes como `www`, `mail`, `api`, `ftp` o `status`: son legitimos en
casi cualquier dominio y marcarlos solo generaria ruido.
"""


# ---------------------------------------------------------------------------
# Configuracion
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SubdomainsScanConfig:
    """Parametros del escaneo de subdominios."""

    # --- Timeouts por fase ---
    connect_timeout: float = 5.0
    read_timeout: float = 20.0
    """Generoso a proposito. crt.sh consulta una base de datos enorme y tarda
    decenas de segundos con frecuencia; recortarlo convertiria la mayoria de los
    escaneos en no concluyentes."""
    write_timeout: float = 5.0
    pool_timeout: float = 5.0

    total_timeout: float = 30.0
    """Presupuesto de pared para el modulo completo, reintentos incluidos."""

    # --- Robustez frente a un servicio inestable ---
    max_attempts: int = 2
    """crt.sh devuelve 502/503/504 con regularidad. Un reintento sube mucho la
    tasa de exito; mas alla de eso solo se gasta presupuesto."""
    retry_backoff: float = 0.5

    max_response_bytes: int = 10 * 1024 * 1024
    """Tope de lectura. La respuesta viene de un tercero y para un dominio grande
    puede ser de cientos de megabytes: sin tope, un solo escaneo agotaria la
    memoria del worker."""

    max_subdomains: int = 500
    """Tope del inventario que se incluye en la evidencia, para no inflar el
    reporte ni la fila en base de datos. El conteo real siempre se reporta."""

    endpoint: str = CT_ENDPOINT
    user_agent: str = "Zonguarn-Scanner/1.0 (+https://zonguarn.com)"

    flag_sensitive_environments: bool = True
    """Emitir un INFO adicional con los subdominios de interes para el auditor."""


DEFAULT_CONFIG = SubdomainsScanConfig()

_MIN_USEFUL_PHASE = 0.25
"""Por debajo de esto un timeout de fase no alcanza para nada util."""


# ---------------------------------------------------------------------------
# Modelo de datos
# ---------------------------------------------------------------------------


@dataclass
class SubdomainRecord:
    """Un subdominio observado en Certificate Transparency. Hechos, no juicios."""

    name: str
    certificate_count: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    valid_until: datetime | None = None
    """El `not_after` mas lejano visto. Sirve para saber si sigue vivo."""
    from_wildcard: bool = False
    """El nombre se derivo de un certificado wildcard (`*.ejemplo.com`)."""

    @property
    def has_valid_certificate(self) -> bool:
        """True si algun certificado suyo sigue vigente hoy.

        Es el mejor indicio disponible, sin tocar la red, de que el subdominio
        sigue en uso. CT es un archivo historico: sin este filtro, el inventario
        mezcla activos vivos con nombres apagados hace anios.
        """
        if self.valid_until is None:
            return False
        return self.valid_until > datetime.now(timezone.utc)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "certificate_count": self.certificate_count,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "valid_until": self.valid_until.isoformat() if self.valid_until else None,
            "has_valid_certificate": self.has_valid_certificate,
            "from_wildcard": self.from_wildcard,
        }


@dataclass
class SubdomainsScanResult:
    """Resultado cerrado y serializable de la enumeracion de un dominio."""

    domain: str
    status: ScanStatus

    findings: list[Finding] = field(default_factory=list)
    records: list[SubdomainRecord] = field(default_factory=list)

    wildcards: list[str] = field(default_factory=list)
    """Nombres wildcard tal como aparecen en CT, sin limpiar."""

    ct_entries: int = 0
    """Certificados devueltos por crt.sh, antes de extraer nombres."""

    query: str | None = None
    attempts: int = 0
    error_detail: str | None = None
    duration_ms: int = 0
    scanned_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    # --- Contexto multi-tenant (lo inyecta el orquestador) ---
    tenant_id: str | None = None
    domain_id: str | None = None
    scan_id: str | None = None

    @property
    def subdomains(self) -> list[str]:
        return [r.name for r in self.records]

    @property
    def active_subdomains(self) -> list[str]:
        """Subdominios con certificado vigente hoy: los que probablemente siguen vivos."""
        return [r.name for r in self.records if r.has_valid_certificate]

    @property
    def is_conclusive(self) -> bool:
        """True si se pudo consultar CT y el inventario refleja una respuesta real.

        Un inventario vacio con `COMPLETED` es concluyente: CT respondio y no
        tiene registros. Es distinto de no haber podido preguntar.
        """
        return self.status == ScanStatus.COMPLETED

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: f.severity.penalty).severity

    def to_dict(self) -> dict[str, Any]:
        """Proyeccion plana lista para JSON / insercion en base de datos."""
        return {
            "module": MODULE_NAME,
            "tenant_id": self.tenant_id,
            "domain_id": self.domain_id,
            "scan_id": self.scan_id,
            "domain": self.domain,
            "status": self.status.value,
            "is_conclusive": self.is_conclusive,
            "max_severity": self.max_severity.value if self.max_severity else None,
            "source": "crt.sh (Certificate Transparency)",
            "query": self.query,
            "attempts": self.attempts,
            "ct_entries": self.ct_entries,
            "subdomain_count": len(self.records),
            "active_subdomain_count": len(self.active_subdomains),
            "subdomains": self.subdomains,
            "active_subdomains": self.active_subdomains,
            "wildcards": self.wildcards,
            "records": [r.to_dict() for r in self.records],
            "error_detail": self.error_detail,
            "duration_ms": self.duration_ms,
            "scanned_at": self.scanned_at.isoformat(),
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, **kwargs: Any) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, **kwargs)


# ---------------------------------------------------------------------------
# Limpieza y validacion de nombres
# ---------------------------------------------------------------------------


_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def clean_subdomain_name(raw: str) -> str | None:
    """Normaliza un nombre crudo de CT, o devuelve None si no es utilizable.

    Los datos vienen de un tercero y llegan sucios: certificados S/MIME dejan
    direcciones de correo, hay wildcards, puntos finales, mayusculas, literales
    IP y nombres sintacticamente invalidos. Filtrar aqui evita que basura entre
    al inventario y se reporte al cliente como un activo.

    El `*.` de los wildcards se quita, como pide el alcance del modulo. Notese
    que `*.ejemplo.com` limpio da el apex, no un subdominio nuevo; el filtro de
    alcance en `extract_subdomains` se encarga de eso.
    """
    if not raw:
        return None

    name = raw.strip().lower().rstrip(".")
    if not name:
        return None

    # Certificados S/MIME publican direcciones de correo en el SAN.
    if "@" in name:
        return None

    # Quitar los wildcards del principio (existe `*.*.ejemplo.com`).
    while name.startswith("*."):
        name = name[2:]

    # Un comodin en cualquier otra posicion no es un nombre resoluble.
    if "*" in name or not name:
        return None

    if len(name) > 253:
        return None

    # Un literal IP no es un subdominio.
    if _IPV4_RE.match(name) or ":" in name:
        return None

    labels = name.split(".")
    if len(labels) < 2:
        return None
    if not all(_LABEL_RE.match(label) for label in labels):
        return None

    return name


def _in_scope(name: str, apex: str) -> bool:
    """True si `name` es el apex o esta realmente por debajo de el.

    crt.sh hace coincidencia laxa y puede devolver nombres ajenos. Sin esta
    comprobacion, un atacante que emite un certificado para
    `ejemplo.com.dominio-atacante.net` lo veria aparecer en el inventario del
    cliente, que es justo el tipo de falso positivo que erosiona la confianza.
    """
    return name == apex or name.endswith("." + apex)


def _parse_ct_timestamp(raw: Any) -> datetime | None:
    """Interpreta una fecha de crt.sh, tolerando formatos inesperados.

    Los valores llegan como ISO 8601 sin zona (`2026-11-20T23:59:59`) y se
    asumen UTC, que es como los publica el log.
    """
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        parsed = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


# ---------------------------------------------------------------------------
# Extraccion (funcion pura sobre la respuesta de crt.sh)
# ---------------------------------------------------------------------------


def extract_subdomains(
    entries: Sequence[Any], apex: str
) -> tuple[list[SubdomainRecord], list[str]]:
    """Convierte la respuesta de crt.sh en un inventario limpio y deduplicado.

    Funcion pura: no toca la red. Toda la logica de extraccion se prueba con
    datos sinteticos.

    El detalle que mas importa: `name_value` **no** contiene un solo nombre, sino
    todos los SAN del certificado separados por saltos de linea. Tratarlo como un
    valor unico perderia la mayoria de los subdominios, que es el error clasico
    al consumir esta API.

    El apex se excluye del inventario: es el dominio que se esta auditando, no un
    activo descubierto, y contarlo inflaria el total.

    Args:
        entries: la lista JSON devuelta por crt.sh.
        apex: dominio consultado, ya normalizado.

    Returns:
        Los registros ordenados por nombre, y los wildcards vistos tal cual.
    """
    records: dict[str, SubdomainRecord] = {}
    wildcards: set[str] = set()

    for entry in entries:
        if not isinstance(entry, dict):
            continue

        raw_names = entry.get("name_value")
        if not isinstance(raw_names, str):
            continue

        not_before = _parse_ct_timestamp(entry.get("not_before"))
        not_after = _parse_ct_timestamp(entry.get("not_after"))

        for raw_name in raw_names.splitlines():
            raw_name = raw_name.strip()
            if not raw_name:
                continue

            is_wildcard = raw_name.startswith("*.")
            name = clean_subdomain_name(raw_name)
            if name is None or not _in_scope(name, apex):
                continue

            if is_wildcard:
                wildcards.add(raw_name.lower())

            # El apex no es un activo descubierto.
            if name == apex:
                continue

            record = records.get(name)
            if record is None:
                record = SubdomainRecord(name=name)
                records[name] = record

            record.certificate_count += 1
            record.from_wildcard = record.from_wildcard or is_wildcard

            if not_before is not None:
                if record.first_seen is None or not_before < record.first_seen:
                    record.first_seen = not_before
                if record.last_seen is None or not_before > record.last_seen:
                    record.last_seen = not_before
            if not_after is not None:
                if record.valid_until is None or not_after > record.valid_until:
                    record.valid_until = not_after

    return sorted(records.values(), key=lambda r: r.name), sorted(wildcards)


def _sensitive_matches(records: Sequence[SubdomainRecord]) -> dict[str, str]:
    """Subdominios cuya etiqueta mas a la izquierda merece atencion, con su motivo."""
    matches: dict[str, str] = {}
    for record in records:
        label = record.name.split(".", 1)[0]
        reason = _SENSITIVE_LABELS.get(label)
        if reason:
            matches[record.name] = reason
    return matches


# ---------------------------------------------------------------------------
# Motor de reglas (deterministas, sin inferencia)
# ---------------------------------------------------------------------------


def _build_findings(
    apex: str,
    records: list[SubdomainRecord],
    wildcards: list[str],
    *,
    ct_entries: int,
    config: SubdomainsScanConfig,
) -> list[Finding]:
    """Construye los hallazgos del inventario.

    Todos son INFO con penalizacion 0: tener subdominios no es un defecto, y este
    modulo describe la superficie de ataque sin puntuarla.
    """
    findings: list[Finding] = []

    if not records:
        findings.append(
            Finding(
                code=FindingCode.NONE_FOUND,
                severity=Severity.INFO,
                title="No se encontraron subdominios en los registros de Certificate Transparency",
                evidence={
                    "domain": apex,
                    "source": "crt.sh (Certificate Transparency)",
                    "ct_entries": ct_entries,
                    "note": (
                        "La ausencia en CT no prueba que no existan subdominios: "
                        "un nombre que solo sirve HTTP, o que usa un certificado "
                        "autofirmado o de una CA interna, no aparece en los logs."
                    ),
                },
                owasp_reference="OWASP ASVS 1.1.2 - Inventario de activos y superficie",
            )
        )
        return findings

    active = [r.name for r in records if r.has_valid_certificate]
    shown = records[: config.max_subdomains]

    findings.append(
        Finding(
            code=FindingCode.INVENTORY,
            severity=Severity.INFO,
            title=f"{len(records)} subdominio(s) descubierto(s) para {apex}",
            evidence={
                "domain": apex,
                "source": "crt.sh (Certificate Transparency)",
                "ct_entries": ct_entries,
                "subdomain_count": len(records),
                "active_subdomain_count": len(active),
                "subdomains": [r.name for r in shown],
                "active_subdomains": active[: config.max_subdomains],
                "note": (
                    "Enumeracion pasiva: no se envio trafico a la infraestructura "
                    "del cliente. CT es un archivo historico, por lo que un nombre "
                    "puede estar apagado hoy; 'active_subdomains' son los que aun "
                    "tienen un certificado vigente."
                ),
            },
            owasp_reference="OWASP ASVS 1.1.2 - Inventario de activos y superficie",
        )
    )

    if len(records) > config.max_subdomains:
        findings.append(
            Finding(
                code=FindingCode.RESULTS_TRUNCATED,
                severity=Severity.INFO,
                title=(
                    f"El inventario se truncó a {config.max_subdomains} de "
                    f"{len(records)} subdominios"
                ),
                evidence={
                    "subdomain_count": len(records),
                    "reported": config.max_subdomains,
                    "note": "El conteo total es exacto; la lista detallada esta recortada.",
                },
            )
        )

    if wildcards:
        findings.append(
            Finding(
                code=FindingCode.WILDCARD_CERTIFICATE,
                severity=Severity.INFO,
                title=f"{len(wildcards)} certificado(s) wildcard en uso",
                evidence={
                    "wildcards": wildcards,
                    "note": (
                        "Un wildcard cubre todos los subdominios de su nivel, por "
                        "lo que su clave privada filtrada compromete a todos a la "
                        "vez. Ademas oculta nombres en CT: los subdominios que "
                        "cubre no dejan registro individual."
                    ),
                },
                owasp_reference="OWASP ASVS 1.9.1 - Gestion de claves y certificados",
            )
        )

    if config.flag_sensitive_environments:
        matches = _sensitive_matches(records)
        if matches:
            findings.append(
                Finding(
                    code=FindingCode.SENSITIVE_ENVIRONMENT,
                    severity=Severity.INFO,
                    title=(
                        f"{len(matches)} subdominio(s) sugieren entornos o paneles "
                        "que no suelen ser publicos"
                    ),
                    evidence={
                        "matches": matches,
                        "note": (
                            "Coincidencia exacta de la etiqueta mas a la izquierda "
                            "contra un catalogo curado. Es una pista para el "
                            "auditor, no un defecto confirmado: no se verifico que "
                            "el nombre resuelva ni que este accesible."
                        ),
                    },
                    owasp_reference="OWASP ASVS 14.1.1 - Superficie de ataque y endurecimiento",
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Transporte HTTP
# ---------------------------------------------------------------------------


def _exception_chain(exc: BaseException, max_depth: int = 12) -> list[BaseException]:
    chain: list[BaseException] = []
    seen: set[int] = set()
    current: BaseException | None = exc

    while current is not None and len(chain) < max_depth:
        if id(current) in seen:
            break
        seen.add(id(current))
        chain.append(current)
        current = current.__cause__ or current.__context__

    return chain


def _classify_transport_error(exc: Exception) -> ScanStatus:
    """Traduce una excepcion de httpx al estado operativo correspondiente."""
    if isinstance(exc, httpx.TooManyRedirects):
        return ScanStatus.TOO_MANY_REDIRECTS
    if isinstance(exc, httpx.TimeoutException):
        return ScanStatus.TIMEOUT
    if isinstance(exc, httpx.ProtocolError):
        return ScanStatus.PROTOCOL_ERROR
    if isinstance(exc, (httpx.InvalidURL, httpx.UnsupportedProtocol)):
        return ScanStatus.UNEXPECTED_ERROR

    if isinstance(exc, httpx.NetworkError):
        if any(isinstance(link, socket.gaierror) for link in _exception_chain(exc)):
            return ScanStatus.DNS_ERROR
        if any(isinstance(link, ssl.SSLError) for link in _exception_chain(exc)):
            return ScanStatus.TLS_ERROR
        return ScanStatus.CONNECTION_REFUSED

    return ScanStatus.UNEXPECTED_ERROR


def _phase_timeouts(
    config: SubdomainsScanConfig, budget: TimeBudget
) -> httpx.Timeout | None:
    """Timeouts de una peticion, escalados al presupuesto restante.

    `connect` y `read` son fases secuenciales: su suma es el peor caso de una
    peticion, asi que se escalan proporcionalmente para que nunca excedan lo que
    queda de presupuesto. Acotar cada fase por separado no serviria: dos fases de
    5 s acotadas a "5 s restantes" darian 10 s en total.

    Returns:
        None si no queda presupuesto para una peticion con sentido.
    """
    remaining = max(0.0, budget.remaining)
    critical_path = config.connect_timeout + config.read_timeout
    scale = 1.0 if critical_path <= 0 else min(1.0, remaining / critical_path)

    connect = config.connect_timeout * scale
    read = config.read_timeout * scale
    if min(connect, read) < _MIN_USEFUL_PHASE:
        return None

    return httpx.Timeout(
        connect=connect,
        read=read,
        write=min(config.write_timeout, remaining),
        pool=min(config.pool_timeout, remaining),
    )


class _ResponseTooLarge(Exception):
    """La respuesta de crt.sh excedio el tope de lectura."""


class _BudgetExhausted(Exception):
    """No queda presupuesto para una peticion con sentido."""


@dataclass
class _CtResponse:
    entries: list[Any]
    attempts: int
    http_status: int


def _query_crt_sh(
    apex: str,
    *,
    config: SubdomainsScanConfig,
    budget: TimeBudget,
    transport: httpx.BaseTransport | None = None,
) -> _CtResponse:
    """Consulta crt.sh y devuelve la lista JSON de certificados.

    El patron `%.{apex}` es la sintaxis LIKE que espera crt.sh para "cualquier
    cosa por debajo de este dominio". Se pasa como parametro para que httpx lo
    codifique (`%` debe viajar como `%25`); construir la URL a mano es la fuente
    habitual de consultas silenciosamente vacias.

    El cuerpo se lee en streaming con un tope de bytes en lugar de `response.json()`
    porque el tamano lo decide un tercero: para un dominio grande la respuesta
    llega a cientos de megabytes.

    Raises:
        _BudgetExhausted, _ResponseTooLarge, httpx.HTTPError, ValueError.
    """
    url = config.endpoint
    params = {"q": f"%.{apex}", "output": "json"}
    max_attempts = max(1, config.max_attempts)
    attempts = 0
    last_error: Exception | None = None

    with httpx.Client(
        follow_redirects=True,
        transport=transport,
        headers={"User-Agent": config.user_agent, "Accept": "application/json"},
    ) as client:
        while attempts < max_attempts:
            timeout = _phase_timeouts(config, budget)
            if timeout is None:
                if last_error is not None:
                    raise last_error
                raise _BudgetExhausted(
                    f"Presupuesto de {config.total_timeout:.0f} s agotado antes de "
                    "obtener respuesta de crt.sh."
                )

            attempts += 1
            try:
                payload = _read_capped(
                    client, url, params=params, timeout=timeout, config=config
                )
                entries = json.loads(payload)
            except (httpx.TimeoutException, httpx.NetworkError) as exc:
                # Errores transitorios de red: vale la pena reintentar.
                last_error = exc
            except httpx.HTTPStatusError as exc:
                # crt.sh devuelve 502/503/504 con regularidad bajo carga. Un 4xx,
                # en cambio, no va a mejorar reintentando.
                last_error = exc
                if exc.response.status_code < 500:
                    raise
            except json.JSONDecodeError as exc:
                # crt.sh puede responder 200 con una pagina HTML de error.
                raise ValueError(
                    "crt.sh respondio algo que no es JSON valido; "
                    "probablemente una pagina de error."
                ) from exc
            else:
                if not isinstance(entries, list):
                    raise ValueError(
                        f"crt.sh devolvio {type(entries).__name__} en lugar de una "
                        "lista de certificados."
                    )
                return _CtResponse(entries=entries, attempts=attempts, http_status=200)

            if attempts < max_attempts:
                pause = min(config.retry_backoff, max(0.0, budget.remaining))
                if pause > 0:
                    time.sleep(pause)

    if last_error is not None:
        raise last_error
    raise _BudgetExhausted("No se realizo ninguna consulta a crt.sh.")


def _read_capped(
    client: httpx.Client,
    url: str,
    *,
    params: dict[str, str],
    timeout: httpx.Timeout,
    config: SubdomainsScanConfig,
) -> bytes:
    """Descarga el cuerpo con un tope de bytes, abortando en cuanto se excede."""
    with client.stream("GET", url, params=params, timeout=timeout) as response:
        response.raise_for_status()

        buffer = bytearray()
        for chunk in response.iter_bytes():
            buffer.extend(chunk)
            if len(buffer) > config.max_response_bytes:
                raise _ResponseTooLarge(
                    f"La respuesta de crt.sh supero {config.max_response_bytes} bytes."
                )
        return bytes(buffer)


# ---------------------------------------------------------------------------
# API publica
# ---------------------------------------------------------------------------


def scan_subdomains(
    domain: str,
    config: SubdomainsScanConfig = DEFAULT_CONFIG,
    *,
    tenant_id: str | None = None,
    domain_id: str | None = None,
    scan_id: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> SubdomainsScanResult:
    """Enumera pasivamente los subdominios de un dominio via Certificate Transparency.

    No se envia trafico a la infraestructura del cliente: solo se consulta el
    indice publico de crt.sh.

    Args:
        domain: dominio o URL. Se normaliza (esquema, ruta, puerto, IDNA).
        config: timeouts, topes y comportamiento de reintento.
        tenant_id, domain_id, scan_id: contexto multi-tenant, se propaga tal cual.
        transport: transporte HTTP alternativo, para pruebas o para inyectar un
            proxy. Con `None` se usa el de httpx.

    Returns:
        Un `SubdomainsScanResult` siempre. Nunca lanza excepciones: los fallos se
        codifican en `status` y `error_detail` para que el orquestador continue
        con los modulos restantes.
    """
    budget = TimeBudget(config.total_timeout)
    scanned_at = datetime.now(timezone.utc)

    def build(status: ScanStatus, target: str, **kwargs: Any) -> SubdomainsScanResult:
        return SubdomainsScanResult(
            domain=target,
            status=status,
            duration_ms=budget.elapsed_ms(),
            scanned_at=scanned_at,
            tenant_id=tenant_id,
            domain_id=domain_id,
            scan_id=scan_id,
            **kwargs,
        )

    def inconclusive(
        status: ScanStatus, target: str, detail: str, **evidence: Any
    ) -> SubdomainsScanResult:
        """Escaneo no concluyente.

        El hallazgo es INFO porque describe una limitacion **nuestra**, no un
        defecto del cliente: que crt.sh no responda no dice nada sobre su
        seguridad. Lo que si cambia es `is_conclusive`, con lo que el orquestador
        reporta cobertura parcial en lugar de dar la superficie por mapeada.
        """
        return build(
            status,
            target,
            error_detail=detail,
            query=f"%.{target}",
            findings=[
                Finding(
                    code=FindingCode.SCAN_INCONCLUSIVE,
                    severity=Severity.INFO,
                    title="No se pudo consultar Certificate Transparency",
                    evidence={
                        "domain": target,
                        "source": "crt.sh (Certificate Transparency)",
                        "reason": detail,
                        **evidence,
                    },
                )
            ],
        )

    # --- Normalizacion ---
    try:
        apex, _ = normalize_domain(domain)
    except ValueError as exc:
        logger.warning("Dominio invalido %r: %s", domain, exc)
        return build(
            ScanStatus.UNEXPECTED_ERROR,
            domain,
            error_detail=str(exc),
            findings=[
                Finding(
                    code=FindingCode.SCAN_INCONCLUSIVE,
                    severity=Severity.INFO,
                    title="No se pudo interpretar el dominio proporcionado",
                    evidence={"input": domain, "reason": str(exc)},
                )
            ],
        )

    # --- Consulta a crt.sh ---
    try:
        response = _query_crt_sh(
            apex, config=config, budget=budget, transport=transport
        )
    except _BudgetExhausted as exc:
        logger.info("Presupuesto agotado consultando CT de %s", apex)
        return inconclusive(ScanStatus.TIMEOUT, apex, str(exc))
    except _ResponseTooLarge as exc:
        logger.warning("Respuesta de crt.sh demasiado grande para %s", apex)
        return inconclusive(
            ScanStatus.PROTOCOL_ERROR,
            apex,
            str(exc),
            max_response_bytes=config.max_response_bytes,
        )
    except httpx.HTTPStatusError as exc:
        # La respuesta HTTP es el transporte de datos de un tercero, no el sujeto
        # del analisis: un 500 de crt.sh no es un hallazgo sobre el cliente.
        logger.info("crt.sh devolvio HTTP %s para %s", exc.response.status_code, apex)
        return inconclusive(
            ScanStatus.PROTOCOL_ERROR,
            apex,
            f"crt.sh respondio HTTP {exc.response.status_code}.",
            http_status=exc.response.status_code,
        )
    except ValueError as exc:
        logger.info("Respuesta no parseable de crt.sh para %s: %s", apex, exc)
        return inconclusive(ScanStatus.PROTOCOL_ERROR, apex, str(exc))
    except httpx.HTTPError as exc:
        status = _classify_transport_error(exc)
        logger.info("Fallo de transporte con crt.sh para %s: %s", apex, exc)
        return inconclusive(status, apex, f"{type(exc).__name__}: {exc}")
    except Exception as exc:  # red de seguridad
        logger.exception("Error inesperado enumerando %s", apex)
        return inconclusive(
            ScanStatus.UNEXPECTED_ERROR, apex, f"{type(exc).__name__}: {exc}"
        )

    # --- Extraccion y reglas ---
    records, wildcards = extract_subdomains(response.entries, apex)
    findings = _build_findings(
        apex,
        records,
        wildcards,
        ct_entries=len(response.entries),
        config=config,
    )

    return build(
        ScanStatus.COMPLETED,
        apex,
        findings=findings,
        records=records,
        wildcards=wildcards,
        ct_entries=len(response.entries),
        query=f"%.{apex}",
        attempts=response.attempts,
    )


def scan_subdomains_batch(
    domains: Iterable[str],
    config: SubdomainsScanConfig = DEFAULT_CONFIG,
    *,
    max_workers: int = 4,
    tenant_id: str | None = None,
    scan_id: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> list[SubdomainsScanResult]:
    """Enumera varios dominios preservando el orden de entrada.

    La concurrencia se mantiene baja a proposito: crt.sh es un servicio publico y
    gratuito, y saturarlo con peticiones paralelas termina en respuestas 503 para
    todos. Aqui el limite es cortesia, no rendimiento.
    """
    targets: Sequence[str] = list(domains)
    if not targets:
        return []

    workers = max(1, min(max_workers, len(targets)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(
                scan_subdomains,
                target,
                config=config,
                tenant_id=tenant_id,
                scan_id=scan_id,
                transport=transport,
            )
            for target in targets
        ]
        return [f.result() for f in futures]


# ---------------------------------------------------------------------------
# CLI de verificacion manual
# ---------------------------------------------------------------------------


def _format_human(result: SubdomainsScanResult) -> str:
    lines = [f"\n{'=' * 68}", f"  {result.domain}", "=" * 68]

    icon = "OK" if result.is_conclusive else "??"
    lines.append(f"  [{icon}] estado         : {result.status.value}")
    lines.append(f"       concluyente    : {'si' if result.is_conclusive else 'no'}")
    lines.append("       fuente         : crt.sh (Certificate Transparency)")
    lines.append(f"       certificados   : {result.ct_entries}")
    lines.append(f"       subdominios    : {len(result.records)}")
    lines.append(f"       con cert vig.  : {len(result.active_subdomains)}")
    lines.append(f"       duracion       : {result.duration_ms} ms")

    if result.records:
        lines.append("")
        lines.append("  Subdominios:")
        for record in result.records:
            marca = "*" if record.has_valid_certificate else " "
            lines.append(f"    {marca} {record.name}")
        lines.append("")
        lines.append("    (* = tiene un certificado vigente hoy)")

    if result.wildcards:
        lines.append("")
        lines.append(f"  Wildcards: {', '.join(result.wildcards)}")

    if result.error_detail:
        lines.append(f"\n       detalle        : {result.error_detail}")

    lines.append("")
    if result.findings:
        lines.append(f"  Hallazgos ({len(result.findings)}):")
        for finding in result.findings:
            lines.append(f"    - [{finding.severity.value.upper():8}] {finding.title}")
            lines.append(f"      {code_value(finding.code)}")
    else:
        lines.append("  Hallazgos: ninguno.")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="subdomains_core",
        description=(
            "Zonguarn - enumeracion pasiva de subdominios via Certificate "
            "Transparency (crt.sh). No envia trafico al dominio objetivo."
        ),
    )
    parser.add_argument("domains", nargs="+", help="Dominios o URLs a enumerar.")
    parser.add_argument(
        "--total-timeout",
        type=float,
        default=DEFAULT_CONFIG.total_timeout,
        help="Presupuesto de tiempo por dominio en segundos.",
    )
    parser.add_argument(
        "--read-timeout",
        type=float,
        default=DEFAULT_CONFIG.read_timeout,
        help="Timeout de lectura. crt.sh suele tardar decenas de segundos.",
    )
    parser.add_argument(
        "--max-subdomains",
        type=int,
        default=DEFAULT_CONFIG.max_subdomains,
        help="Tope de subdominios incluidos en la evidencia.",
    )
    parser.add_argument("--json", action="store_true", help="Emitir JSON en lugar de texto.")
    parser.add_argument("--verbose", action="store_true", help="Log de diagnostico en stderr.")
    args = parser.parse_args(argv)

    if args.verbose:
        logging.basicConfig(
            level=logging.INFO,
            format="%(levelname)-8s %(name)s: %(message)s",
            stream=sys.stderr,
        )

    config = SubdomainsScanConfig(
        total_timeout=args.total_timeout,
        read_timeout=args.read_timeout,
        max_subdomains=args.max_subdomains,
    )
    results = scan_subdomains_batch(args.domains, config=config)

    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False))
    else:
        for result in results:
            print(_format_human(result))

    # Todos los hallazgos son INFO, asi que lo unico que puede fallar es no haber
    # podido mapear la superficie.
    return 1 if any(not r.is_conclusive for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
