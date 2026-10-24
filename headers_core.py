"""
Zonguarn V1.0 - headers_core
============================

Modulo de pre-auditoria: headers de seguridad HTTP.

Segundo modulo del motor de escaneo. Implementa el punto 2 del alcance de la
Fase 1 (headers de seguridad: HSTS, CSP, X-Frame-Options).

Comparte con `scanner_core` la taxonomia de `core_types` (`Severity`,
`ScanStatus`, `Finding`) pero no depende de el: son modulos hermanos, y el
orquestador del Security Score los consume de forma uniforme.

Principios de diseno
--------------------
1. `CODIGO PURO, CERO INFERENCIA`: los hallazgos salen de
   `evaluate_header_rules()`, una funcion pura y determinista sobre los headers
   observados. Ningun LLM diagnostica.
2. `RESPUESTA DEL SERVIDOR == ESCANEO EXITOSO`: un HTTP 404 o 500 es una
   respuesta valida. El servidor contesto, sus headers son evaluables y el
   estado operativo es `COMPLETED`. Solo los fallos de transporte (DNS, TCP,
   TLS, timeout) marcan el escaneo como no concluyente.
3. `TIMEOUTS ESTRICTOS Y ACOTADOS`: limites independientes de conexion, lectura,
   escritura y pool, mas un presupuesto de pared que cubre todas las peticiones
   (incluidos redirecciones y sondeos secundarios).
4. `CERTEZA SOBRE VOLUMEN`: las reglas modelan la semantica real de los
   navegadores, no la simple presencia de un texto. Ver "Precision de las
   reglas" mas abajo.

Precision de las reglas
-----------------------
Tres casos donde un escaner ingenuo produce falsos positivos y este no:

- `unsafe-inline` en CSP es *ignorado* por los navegadores cuando la misma
  directiva incluye un nonce o un hash. Solo se reporta si no hay ninguno.
- `strict-dynamic` invalida las listas de hosts permitidos, por lo que un
  comodin `*` deja de ser explotable. No se reporta si esta presente.
- La ausencia de `X-Frame-Options` no es un hallazgo si CSP define
  `frame-ancestors`, que es el control moderno y lo supersede.

Ademas, HSTS solo se evalua sobre HTTPS: los navegadores ignoran el header
cuando llega por HTTP en claro (RFC 6797), asi que reportarlo ahi seria
enganoso; en ese escenario el hallazgo real es la ausencia de HTTPS.

Uso rapido
----------
    from headers_core import scan_security_headers

    result = scan_security_headers("ejemplo.com")
    print(result.status, result.http_status)
    for finding in result.findings:
        print(finding.severity, finding.code, finding.title)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import json
import logging
import socket
import ssl
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, Sequence

from core_types import (
    Finding,
    ScanStatus,
    Severity,
    TimeBudget,
    code_value,
    normalize_domain,
)

try:
    import httpx
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "headers_core requiere el paquete 'httpx'. Instalalo con: "
        "pip install -r requirements.txt"
    ) from exc


__all__ = [
    "FindingCode",
    "HstsPolicy",
    "CspPolicy",
    "FrameOptionsPolicy",
    "SecurityHeaders",
    "HeadersScanResult",
    "HeadersScanConfig",
    "evaluate_header_rules",
    "parse_security_headers",
    "scan_security_headers",
    "scan_security_headers_batch",
]

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())

MODULE_NAME = "security_headers"


# ---------------------------------------------------------------------------
# Codigos de hallazgo propios del modulo
# ---------------------------------------------------------------------------


class FindingCode(str, Enum):
    """Codigos estables de hallazgo. Son la clave de union con la capa de IA.

    Nunca renombrar un codigo ya publicado: la capa de traduccion contextual y el
    historico en base de datos dependen de su estabilidad.
    """

    # --- Transporte ---
    HTTPS_UNAVAILABLE = "HDR_HTTPS_UNAVAILABLE"
    NO_HTTPS_REDIRECT = "HDR_NO_HTTPS_REDIRECT"
    HTTPS_DOWNGRADE = "HDR_HTTPS_DOWNGRADE"

    # --- HSTS (RFC 6797) ---
    HSTS_MISSING = "HDR_HSTS_MISSING"
    HSTS_INVALID = "HDR_HSTS_INVALID"
    HSTS_DISABLED = "HDR_HSTS_DISABLED"
    HSTS_SHORT_MAX_AGE = "HDR_HSTS_SHORT_MAX_AGE"
    HSTS_NO_SUBDOMAINS = "HDR_HSTS_NO_SUBDOMAINS"

    # --- Content-Security-Policy ---
    CSP_MISSING = "HDR_CSP_MISSING"
    CSP_REPORT_ONLY = "HDR_CSP_REPORT_ONLY"
    CSP_NO_SCRIPT_POLICY = "HDR_CSP_NO_SCRIPT_POLICY"
    CSP_UNSAFE_INLINE = "HDR_CSP_UNSAFE_INLINE"
    CSP_UNSAFE_EVAL = "HDR_CSP_UNSAFE_EVAL"
    CSP_WILDCARD_SOURCE = "HDR_CSP_WILDCARD_SOURCE"

    # --- X-Frame-Options ---
    XFO_MISSING = "HDR_XFO_MISSING"
    XFO_INVALID = "HDR_XFO_INVALID"

    # --- Contexto del escaneo ---
    ERROR_RESPONSE = "HDR_ERROR_RESPONSE"
    TLS_VERIFICATION_FAILED = "HDR_TLS_VERIFICATION_FAILED"
    SCAN_INCONCLUSIVE = "HDR_SCAN_INCONCLUSIVE"


# ---------------------------------------------------------------------------
# Configuracion
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HeadersScanConfig:
    """Parametros del escaneo de headers.

    Los defaults dejan el peor caso en ~15 s para que los cuatro modulos de la
    Fase 1 quepan en el presupuesto de ~1 minuto por dominio.
    """

    https_port: int = 443
    http_port: int = 80

    # --- Timeouts (segundos) ---
    connect_timeout: float = 5.0
    read_timeout: float = 5.0
    write_timeout: float = 5.0
    pool_timeout: float = 5.0
    total_timeout: float = 15.0
    """Presupuesto de pared para todas las peticiones del modulo."""

    # --- Comportamiento HTTP ---
    max_redirects: int = 5
    user_agent: str = "Zonguarn-Scanner/1.0 (+https://zonguarn.com)"

    retry_without_tls_verification: bool = True
    """Si el certificado no valida, reintentar sin verificar para poder evaluar
    los headers igualmente. El defecto del certificado lo reporta `scanner_core`;
    silenciar los headers por eso seria perder informacion sin ganar nada."""

    allow_http_fallback: bool = True
    """Si no hay servicio HTTPS, evaluar los headers sobre HTTP en claro."""

    check_http_redirect: bool = True
    """Sondear `http://` para verificar que redirige a HTTPS. Cuesta una peticion
    extra pero es lo que determina si HSTS protege la primera visita."""

    # --- Umbrales de las reglas duras ---
    hsts_min_max_age: int = 86400
    """Por debajo de un dia, HSTS practicamente no protege."""

    hsts_medium_max_age: int = 15768000  # 6 meses
    hsts_recommended_max_age: int = 31536000  # 1 anio (requisito de preload)


DEFAULT_CONFIG = HeadersScanConfig()

_CSP_HEADER = "content-security-policy"
_CSP_REPORT_ONLY_HEADER = "content-security-policy-report-only"
_HSTS_HEADER = "strict-transport-security"
_XFO_HEADER = "x-frame-options"

_VALID_XFO_VALUES = frozenset({"deny", "sameorigin"})

_CSP_HASH_PREFIXES = ("sha256-", "sha384-", "sha512-")


# ---------------------------------------------------------------------------
# Modelo de datos: observaciones (hechos, no juicios)
# ---------------------------------------------------------------------------


@dataclass
class HstsPolicy:
    """Estado observado de `Strict-Transport-Security` (RFC 6797)."""

    present: bool = False
    raw_values: list[str] = field(default_factory=list)
    max_age: int | None = None
    include_subdomains: bool = False
    preload: bool = False

    syntax_valid: bool = False
    """False si falta `max-age`, si su valor no es un entero, o si el servidor
    envio el header mas de una vez. En los tres casos el navegador ignora la
    politica por completo, asi que un header presente pero invalido no protege."""

    invalid_reason: str | None = None

    @property
    def effective(self) -> bool:
        """True si el navegador aplicaria la politica."""
        return self.present and self.syntax_valid and (self.max_age or 0) > 0


@dataclass
class CspPolicy:
    """Estado observado de `Content-Security-Policy`."""

    present: bool = False
    report_only_present: bool = False
    raw_values: list[str] = field(default_factory=list)
    report_only_raw_values: list[str] = field(default_factory=list)

    directives: dict[str, list[str]] = field(default_factory=dict)
    """Directivas de la primera politica aplicada. Solo para evidencia: las
    decisiones usan `policies`, que considera todas."""

    policies: list[dict[str, list[str]]] = field(default_factory=list)
    """Una entrada por header `Content-Security-Policy` recibido. Los navegadores
    aplican cada politica de forma independiente y la mas restrictiva gana, asi
    que una debilidad solo es real si esta presente en *todas*."""

    has_frame_ancestors: bool = False
    frame_ancestors_restrictive: bool = False
    """True solo si `frame-ancestors` limita de verdad el embebido. Una politica
    con `frame-ancestors *` tiene la directiva pero no protege."""

    restricts_scripts: bool = False
    allows_unsafe_inline: bool = False
    allows_unsafe_eval: bool = False
    has_wildcard_script_source: bool = False


@dataclass
class FrameOptionsPolicy:
    """Estado observado de `X-Frame-Options`."""

    present: bool = False
    raw_values: list[str] = field(default_factory=list)
    value: str | None = None
    syntax_valid: bool = False
    invalid_reason: str | None = None


@dataclass
class SecurityHeaders:
    """Conjunto de observaciones sobre la respuesta HTTP.

    Contiene hechos. Los juicios viven en `HeadersScanResult.findings`.
    """

    hsts: HstsPolicy = field(default_factory=HstsPolicy)
    csp: CspPolicy = field(default_factory=CspPolicy)
    frame_options: FrameOptionsPolicy = field(default_factory=FrameOptionsPolicy)
    server: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class HeadersScanResult:
    """Resultado cerrado y serializable del escaneo de headers de un dominio."""

    domain: str
    status: ScanStatus

    findings: list[Finding] = field(default_factory=list)
    headers: SecurityHeaders | None = None

    # --- Contexto de la respuesta evaluada ---
    http_status: int | None = None
    final_url: str | None = None
    final_scheme: str | None = None
    redirect_chain: list[str] = field(default_factory=list)

    tls_verified: bool | None = None
    """None si la respuesta llego por HTTP en claro."""

    http_redirects_to_https: bool | None = None
    """Resultado del sondeo de `http://`. None si no se sondeo o no hubo
    servicio HTTP en claro."""

    error_detail: str | None = None
    duration_ms: int = 0
    scanned_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    # --- Contexto multi-tenant (lo inyecta el orquestador) ---
    tenant_id: str | None = None
    domain_id: str | None = None
    scan_id: str | None = None

    @property
    def is_conclusive(self) -> bool:
        """True si el servidor respondio y los headers pudieron evaluarse.

        Un 404 o un 500 son concluyentes: el servidor contesto.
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
            "http_status": self.http_status,
            "final_url": self.final_url,
            "final_scheme": self.final_scheme,
            "redirect_chain": self.redirect_chain,
            "tls_verified": self.tls_verified,
            "http_redirects_to_https": self.http_redirects_to_https,
            "error_detail": self.error_detail,
            "duration_ms": self.duration_ms,
            "scanned_at": self.scanned_at.isoformat(),
            "headers": self.headers.to_dict() if self.headers else None,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, **kwargs: Any) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, **kwargs)


# ---------------------------------------------------------------------------
# Parseo de headers
# ---------------------------------------------------------------------------


def _header_values(headers: Any, name: str) -> list[str]:
    """Todos los valores recibidos para un header, sin unir por comas.

    Distinguir un header enviado dos veces de uno con un valor compuesto importa:
    HSTS y X-Frame-Options duplicados son ignorados por el navegador.
    """
    try:
        return [v.strip() for v in headers.get_list(name)]
    except AttributeError:
        # Permite pasar un dict plano, util en pruebas y para reprocesar datos
        # historicos guardados en base de datos.
        value = headers.get(name)
        return [value.strip()] if isinstance(value, str) else []


def _parse_hsts(values: list[str]) -> HstsPolicy:
    """Parsea `Strict-Transport-Security` segun RFC 6797 seccion 6.1."""
    policy = HstsPolicy(present=bool(values), raw_values=list(values))
    if not values:
        return policy

    if len(values) > 1:
        # RFC 6797 s8.1: ante mas de un header, el UA ignora la politica.
        policy.invalid_reason = f"el servidor envio {len(values)} headers HSTS"
        return policy

    seen: set[str] = set()
    for token in values[0].split(";"):
        token = token.strip()
        if not token:
            continue
        name, _, raw_value = token.partition("=")
        name = name.strip().lower()
        raw_value = raw_value.strip().strip('"')

        if name in seen:
            # RFC 6797: directiva repetida invalida el header completo.
            policy.invalid_reason = f"directiva duplicada: {name}"
            return policy
        seen.add(name)

        if name == "max-age":
            if not raw_value.isdigit():
                policy.invalid_reason = f"max-age no numerico: {raw_value!r}"
                return policy
            policy.max_age = int(raw_value)
        elif name == "includesubdomains":
            policy.include_subdomains = True
        elif name == "preload":
            policy.preload = True

    if policy.max_age is None:
        policy.invalid_reason = "falta la directiva obligatoria max-age"
        return policy

    policy.syntax_valid = True
    return policy


def _parse_csp_policy(raw: str) -> dict[str, list[str]]:
    """Convierte una politica CSP en `{directiva: [fuentes]}`.

    Ante una directiva repetida dentro de la misma politica, gana la primera y
    el navegador ignora las siguientes (CSP nivel 3, seccion 3).
    """
    directives: dict[str, list[str]] = {}
    for segment in raw.split(";"):
        tokens = segment.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name in directives:
            continue
        directives[name] = tokens[1:]
    return directives


def _normalize_source(token: str) -> str:
    """Quita las comillas simples de una fuente CSP y la pasa a minusculas."""
    return token.strip().strip("'").lower()


def _script_sources(directives: dict[str, list[str]]) -> list[str] | None:
    """Fuentes que gobiernan los scripts, aplicando el fallback a `default-src`.

    Devuelve None si la politica no restringe scripts en absoluto.
    """
    for directive in ("script-src", "default-src"):
        if directive in directives:
            return directives[directive]
    return None


def _policy_allows_unsafe_inline(directives: dict[str, list[str]]) -> bool:
    """True si esta politica permite scripts en linea.

    Una politica sin `script-src` ni `default-src` no restringe nada, por lo que
    permite scripts en linea: devuelve True. Esto es lo correcto para la
    interseccion entre varias politicas, y no genera ruido porque la ausencia de
    restriccion se reporta aparte como `CSP_NO_SCRIPT_POLICY`.

    Un nonce o un hash en la misma directiva hace que los navegadores ignoren
    `unsafe-inline` (CSP nivel 3). Reportarlo entonces seria un falso positivo.
    """
    sources = _script_sources(directives)
    if sources is None:
        return True

    normalized = [_normalize_source(s) for s in sources]
    if "unsafe-inline" not in normalized:
        return False

    has_nonce_or_hash = any(
        source.startswith("nonce-") or source.startswith(_CSP_HASH_PREFIXES)
        for source in normalized
    )
    return not has_nonce_or_hash


def _policy_allows_unsafe_eval(directives: dict[str, list[str]]) -> bool:
    """True si esta politica permite evaluacion dinamica de codigo."""
    sources = _script_sources(directives)
    if sources is None:
        return True
    return "unsafe-eval" in [_normalize_source(s) for s in sources]


def _policy_has_wildcard_script_source(directives: dict[str, list[str]]) -> bool:
    """True si la politica permite scripts desde cualquier origen.

    `strict-dynamic` invalida las listas de hosts permitidos, por lo que un
    comodin deja de ser explotable y no debe reportarse.
    """
    sources = _script_sources(directives)
    if sources is None:
        return True

    normalized = [_normalize_source(s) for s in sources]
    if "strict-dynamic" in normalized:
        return False
    return any(source in ("*", "http:", "https:", "data:") for source in normalized)


def _policy_frame_ancestors_restrictive(directives: dict[str, list[str]]) -> bool:
    """True si `frame-ancestors` realmente limita quien puede embeber la pagina.

    `frame-ancestors *` esta presente pero no protege, asi que la simple
    presencia de la directiva no basta para descartar el riesgo de clickjacking.
    A diferencia de las demas, esta directiva no hereda de `default-src`.
    """
    sources = directives.get("frame-ancestors")
    if not sources:
        return False

    normalized = [_normalize_source(s) for s in sources]
    return not any(source in ("*", "http:", "https:") for source in normalized)


def _parse_csp(values: list[str], report_only_values: list[str]) -> CspPolicy:
    policy = CspPolicy(
        present=bool(values),
        report_only_present=bool(report_only_values),
        raw_values=list(values),
        report_only_raw_values=list(report_only_values),
    )
    if not values:
        return policy

    policy.policies = [_parse_csp_policy(raw) for raw in values]
    policy.directives = policy.policies[0]

    # Los navegadores aplican cada politica de forma independiente: basta que una
    # bloquee algo para que quede bloqueado. Por eso una debilidad solo se
    # considera efectiva si esta presente en todas.
    policy.allows_unsafe_inline = all(
        _policy_allows_unsafe_inline(p) for p in policy.policies
    )
    policy.allows_unsafe_eval = all(
        _policy_allows_unsafe_eval(p) for p in policy.policies
    )
    policy.has_wildcard_script_source = all(
        _policy_has_wildcard_script_source(p) for p in policy.policies
    )
    # Simetricamente, basta que una politica restrinja algo para que quede
    # restringido.
    policy.restricts_scripts = any(
        _script_sources(p) is not None for p in policy.policies
    )
    policy.has_frame_ancestors = any("frame-ancestors" in p for p in policy.policies)
    policy.frame_ancestors_restrictive = any(
        _policy_frame_ancestors_restrictive(p) for p in policy.policies
    )

    return policy


def _parse_frame_options(values: list[str]) -> FrameOptionsPolicy:
    policy = FrameOptionsPolicy(present=bool(values), raw_values=list(values))
    if not values:
        return policy

    if len(values) > 1:
        policy.invalid_reason = f"el servidor envio {len(values)} headers X-Frame-Options"
        return policy

    raw = values[0].strip()
    policy.value = raw
    normalized = raw.lower()

    if normalized.startswith("allow-from"):
        # Retirado de la especificacion; ningun navegador actual lo implementa,
        # por lo que la pagina queda sin proteccion contra clickjacking.
        policy.invalid_reason = "ALLOW-FROM fue retirado y ningun navegador lo aplica"
        return policy

    if normalized not in _VALID_XFO_VALUES:
        policy.invalid_reason = f"valor no reconocido: {raw!r}"
        return policy

    policy.syntax_valid = True
    return policy


def parse_security_headers(headers: Any) -> SecurityHeaders:
    """Extrae las observaciones de los headers de una respuesta HTTP.

    Acepta un `httpx.Headers` o un dict plano (util para reprocesar respuestas
    guardadas en base de datos sin repetir la peticion de red).
    """
    return SecurityHeaders(
        hsts=_parse_hsts(_header_values(headers, _HSTS_HEADER)),
        csp=_parse_csp(
            _header_values(headers, _CSP_HEADER),
            _header_values(headers, _CSP_REPORT_ONLY_HEADER),
        ),
        frame_options=_parse_frame_options(_header_values(headers, _XFO_HEADER)),
        server=(_header_values(headers, "server") or [None])[0],
    )


# ---------------------------------------------------------------------------
# Motor de reglas (deterministas, sin inferencia)
# ---------------------------------------------------------------------------


def evaluate_header_rules(
    headers: SecurityHeaders,
    *,
    scheme: str,
    http_status: int | None = None,
    config: HeadersScanConfig = DEFAULT_CONFIG,
) -> list[Finding]:
    """Aplica las reglas duras a los headers observados.

    Funcion pura: las mismas entradas producen siempre los mismos hallazgos, lo
    que permite versionar reglas y comparar escaneos historicos sin ruido.

    Args:
        headers: observaciones de `parse_security_headers`.
        scheme: `https` o `http`. Determina si HSTS es evaluable.
        http_status: codigo de estado de la respuesta evaluada.
        config: umbrales.
    """
    findings: list[Finding] = []
    is_https = scheme == "https"

    # --- Contexto: los headers de una pagina de error pueden no representar al
    # resto del sitio. Se declara para que el reporte no concluya de mas. ---
    if http_status is not None and http_status >= 400:
        findings.append(
            Finding(
                code=FindingCode.ERROR_RESPONSE,
                severity=Severity.INFO,
                title=f"Los headers se evaluaron sobre una respuesta HTTP {http_status}",
                evidence={"http_status": http_status},
            )
        )

    findings.extend(_evaluate_hsts(headers.hsts, is_https=is_https, config=config))
    findings.extend(_evaluate_csp(headers.csp))
    findings.extend(_evaluate_frame_options(headers.frame_options, headers.csp))
    return findings


def _evaluate_hsts(
    hsts: HstsPolicy, *, is_https: bool, config: HeadersScanConfig
) -> list[Finding]:
    """Reglas de `Strict-Transport-Security`.

    Solo aplican sobre HTTPS: los navegadores ignoran HSTS recibido por HTTP en
    claro (RFC 6797 s8.1), asi que reportarlo ahi seria enganoso. En ese caso el
    hallazgo relevante es la ausencia de HTTPS, que emite el escaneo de transporte.
    """
    if not is_https:
        return []

    reference = "OWASP ASVS 9.1.2 / RFC 6797 - HTTP Strict Transport Security"

    if not hsts.present:
        return [
            Finding(
                code=FindingCode.HSTS_MISSING,
                severity=Severity.HIGH,
                title="El sitio no envia el header Strict-Transport-Security",
                evidence={"header": "Strict-Transport-Security", "present": False},
                owasp_reference=reference,
            )
        ]

    if not hsts.syntax_valid:
        return [
            Finding(
                code=FindingCode.HSTS_INVALID,
                severity=Severity.HIGH,
                title="El header Strict-Transport-Security es invalido y el navegador lo ignora",
                evidence={
                    "raw_values": hsts.raw_values,
                    "reason": hsts.invalid_reason,
                },
                owasp_reference=reference,
            )
        ]

    max_age = hsts.max_age or 0

    if max_age == 0:
        # max-age=0 no es un descuido: instruye al navegador a olvidar la politica.
        return [
            Finding(
                code=FindingCode.HSTS_DISABLED,
                severity=Severity.HIGH,
                title="Strict-Transport-Security esta desactivado con max-age=0",
                evidence={"max_age": 0, "raw_values": hsts.raw_values},
                owasp_reference=reference,
            )
        ]

    findings: list[Finding] = []

    if max_age < config.hsts_recommended_max_age:
        if max_age < config.hsts_min_max_age:
            severity = Severity.HIGH
        elif max_age < config.hsts_medium_max_age:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW

        findings.append(
            Finding(
                code=FindingCode.HSTS_SHORT_MAX_AGE,
                severity=severity,
                title=(
                    f"La vigencia de HSTS es corta ({max_age} s, "
                    f"recomendado {config.hsts_recommended_max_age} s)"
                ),
                evidence={
                    "max_age": max_age,
                    "recommended_max_age": config.hsts_recommended_max_age,
                },
                owasp_reference=reference,
            )
        )

    if not hsts.include_subdomains:
        findings.append(
            Finding(
                code=FindingCode.HSTS_NO_SUBDOMAINS,
                severity=Severity.LOW,
                title="HSTS no cubre los subdominios (falta includeSubDomains)",
                evidence={"max_age": max_age, "include_subdomains": False},
                owasp_reference=reference,
            )
        )

    return findings


def _evaluate_csp(csp: CspPolicy) -> list[Finding]:
    """Reglas de `Content-Security-Policy`."""
    reference = "OWASP ASVS 14.4.3 - Content Security Policy"

    if not csp.present:
        if csp.report_only_present:
            # Report-Only observa y reporta, pero no bloquea nada.
            return [
                Finding(
                    code=FindingCode.CSP_REPORT_ONLY,
                    severity=Severity.MEDIUM,
                    title="La CSP esta solo en modo Report-Only y no bloquea nada",
                    evidence={"report_only_values": csp.report_only_raw_values},
                    owasp_reference=reference,
                )
            ]
        return [
            Finding(
                code=FindingCode.CSP_MISSING,
                severity=Severity.MEDIUM,
                title="El sitio no define una Content-Security-Policy",
                evidence={"header": "Content-Security-Policy", "present": False},
                owasp_reference=reference,
            )
        ]

    findings: list[Finding] = []

    if not csp.restricts_scripts:
        findings.append(
            Finding(
                code=FindingCode.CSP_NO_SCRIPT_POLICY,
                severity=Severity.MEDIUM,
                title="La CSP no restringe el origen de los scripts",
                evidence={
                    "raw_values": csp.raw_values,
                    "missing_directives": ["script-src", "default-src"],
                },
                owasp_reference=reference,
            )
        )
    else:
        if csp.allows_unsafe_inline:
            findings.append(
                Finding(
                    code=FindingCode.CSP_UNSAFE_INLINE,
                    severity=Severity.MEDIUM,
                    title="La CSP permite scripts en linea ('unsafe-inline')",
                    evidence={
                        "raw_values": csp.raw_values,
                        "effective_script_sources": _script_sources(csp.directives),
                    },
                    owasp_reference=reference,
                )
            )

        if csp.has_wildcard_script_source:
            findings.append(
                Finding(
                    code=FindingCode.CSP_WILDCARD_SOURCE,
                    severity=Severity.MEDIUM,
                    title="La CSP permite cargar scripts desde cualquier origen",
                    evidence={
                        "raw_values": csp.raw_values,
                        "effective_script_sources": _script_sources(csp.directives),
                    },
                    owasp_reference=reference,
                )
            )

        if csp.allows_unsafe_eval:
            findings.append(
                Finding(
                    code=FindingCode.CSP_UNSAFE_EVAL,
                    severity=Severity.LOW,
                    title="La CSP permite evaluacion dinamica de codigo ('unsafe-eval')",
                    evidence={
                        "raw_values": csp.raw_values,
                        "effective_script_sources": _script_sources(csp.directives),
                    },
                    owasp_reference=reference,
                )
            )

    return findings


def _evaluate_frame_options(
    xfo: FrameOptionsPolicy, csp: CspPolicy
) -> list[Finding]:
    """Reglas de proteccion contra clickjacking.

    `frame-ancestors` de CSP es el control moderno y supersede a
    `X-Frame-Options`. Si esta presente, la ausencia de XFO no es un hallazgo:
    reportarla seria ruido para el dueno del negocio, que es justo lo que
    Zonguarn evita.
    """
    reference = "OWASP ASVS 14.4.7 - Proteccion contra clickjacking"
    protected_by_csp = csp.frame_ancestors_restrictive

    if xfo.present and not xfo.syntax_valid:
        # Un header malformado sigue siendo un defecto de configuracion, pero si
        # CSP ya cubre el embebido no hay exposicion real: baja a LOW.
        return [
            Finding(
                code=FindingCode.XFO_INVALID,
                severity=Severity.LOW if protected_by_csp else Severity.MEDIUM,
                title=(
                    "El header X-Frame-Options es invalido, aunque CSP cubre el embebido"
                    if protected_by_csp
                    else "El header X-Frame-Options no protege contra clickjacking"
                ),
                evidence={
                    "raw_values": xfo.raw_values,
                    "reason": xfo.invalid_reason,
                    "csp_frame_ancestors_restrictive": protected_by_csp,
                },
                owasp_reference=reference,
            )
        ]

    if not xfo.present and not protected_by_csp:
        return [
            Finding(
                code=FindingCode.XFO_MISSING,
                severity=Severity.MEDIUM,
                title="El sitio puede ser embebido en un iframe por terceros",
                evidence={
                    "x_frame_options": None,
                    "csp_frame_ancestors": csp.has_frame_ancestors,
                    "csp_frame_ancestors_restrictive": False,
                },
                owasp_reference=reference,
            )
        ]

    return []


# ---------------------------------------------------------------------------
# Transporte HTTP
# ---------------------------------------------------------------------------


@dataclass
class _HttpProbe:
    """Salida cruda de una peticion HTTP."""

    headers: Any
    http_status: int
    final_url: str
    final_scheme: str
    redirect_chain: list[str]
    tls_verified: bool | None


def _exception_chain(exc: BaseException, max_depth: int = 12) -> list[BaseException]:
    """Aplana la cadena de causas de una excepcion.

    httpx envuelve los fallos de socket y de TLS en `httpx.ConnectError`, asi que
    la causa raiz solo se ve recorriendo `__cause__` / `__context__`.
    """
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


def _chain_contains(exc: BaseException, types: tuple[type, ...]) -> bool:
    return any(isinstance(link, types) for link in _exception_chain(exc))


def _classify_transport_error(exc: Exception) -> ScanStatus:
    """Traduce una excepcion de httpx al estado operativo correspondiente."""
    if isinstance(exc, socket.gaierror):
        return ScanStatus.DNS_ERROR
    if isinstance(exc, httpx.TooManyRedirects):
        return ScanStatus.TOO_MANY_REDIRECTS
    if isinstance(exc, httpx.TimeoutException):
        return ScanStatus.TIMEOUT
    if isinstance(exc, httpx.ProtocolError):
        return ScanStatus.PROTOCOL_ERROR
    if isinstance(exc, (httpx.InvalidURL, httpx.UnsupportedProtocol)):
        return ScanStatus.UNEXPECTED_ERROR

    if isinstance(exc, httpx.NetworkError):
        if _chain_contains(exc, (socket.gaierror,)):
            return ScanStatus.DNS_ERROR
        if _chain_contains(exc, (ssl.SSLError,)):
            return ScanStatus.TLS_ERROR
        # Rechazo, red inalcanzable o host caido: en los tres casos no se pudo
        # establecer el TCP. El detalle exacto va en `error_detail`.
        return ScanStatus.CONNECTION_REFUSED

    return ScanStatus.UNEXPECTED_ERROR


def _is_tls_verification_failure(exc: Exception) -> bool:
    """True si el fallo fue por un certificado que no valida, no por falta de red."""
    return _chain_contains(exc, (ssl.SSLCertVerificationError,))


_MIN_USEFUL_PHASE = 0.25
"""Por debajo de esto un timeout de fase no alcanza para nada util."""


def _validate_public_url_target(url: str) -> None:
    """Rechaza destinos HTTP(S) que resuelvan a redes no públicas."""
    target = httpx.URL(url)
    hostname = target.host
    if not hostname:
        raise httpx.InvalidURL("La URL no contiene un hostname")

    port = target.port or (443 if target.scheme == "https" else 80)
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    resolved_ips = {info[4][0] for info in infos}
    if not resolved_ips:
        raise socket.gaierror(f"El dominio {hostname} no devolvió direcciones")

    non_public = [
        resolved_ip
        for resolved_ip in resolved_ips
        if not ipaddress.ip_address(resolved_ip).is_global
    ]
    if non_public:
        raise ValueError(
            "El destino resolvió a una dirección no pública: "
            + ", ".join(sorted(non_public))
        )


class _PublicOnlyNetworkBackend:
    """Backend de httpcore que valida DNS y conecta a la IP validada."""

    def __init__(self) -> None:
        import httpcore

        self._backend = httpcore.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[tuple[int, int, int | bytes]] | None = None,
    ) -> Any:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        resolved_ips = {info[4][0] for info in infos}
        if not resolved_ips:
            raise socket.gaierror(f"El dominio {host} no devolvió direcciones")
        if any(
            not ipaddress.ip_address(resolved_ip).is_global
            for resolved_ip in resolved_ips
        ):
            raise ValueError(
                f"El dominio {host} resolvió a una dirección no pública"
            )

        # Solo la apertura TCP usa la IP fijada. El hostname original sigue
        # viajando en dos sitios que httpcore resuelve aparte de este backend:
        #   - el header `Host`, que httpx construye a partir de la URL;
        #   - el SNI, que httpcore toma de `request.extensions["sni_hostname"]`
        #     (lo fija `_fetch`) o, en su defecto, del host del origen.
        # Sin ambos, Cloudflare y la mayoría de CDNs responden 403/421 o
        # devuelven el certificado por defecto, y el diagnóstico sería falso.
        return self._backend.connect_tcp(
            host=next(iter(resolved_ips)),
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


class _PublicOnlyHTTPTransport(httpx.HTTPTransport):
    """HTTPTransport con resolución pública obligatoria y conexión fijada."""

    def __init__(self, verify: bool) -> None:
        import httpcore

        super().__init__(verify=verify)
        ssl_context = self._pool._ssl_context
        self._pool.close()
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl_context,
            network_backend=_PublicOnlyNetworkBackend(),
        )


def _phase_timeouts(
    config: HeadersScanConfig, budget: TimeBudget
) -> httpx.Timeout | None:
    """Timeouts de una peticion, escalados al presupuesto restante.

    `connect` y `read` son fases secuenciales: su suma es el peor caso de una
    peticion. Se escalan proporcionalmente para que esa suma nunca exceda lo que
    queda de presupuesto, conservando la relacion entre ambas. Acotar cada fase
    por separado no serviria: dos fases de 5 s acotadas a "5 s restantes" darian
    10 s en total.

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


def _fetch(
    url: str,
    *,
    verify: bool,
    config: HeadersScanConfig,
    budget: TimeBudget,
    follow_redirects: bool = True,
    transport: httpx.BaseTransport | None = None,
) -> _HttpProbe:
    """Pide `url` y devuelve headers y estado, sin descargar el cuerpo.

    Se usa `stream` porque los headers llegan antes del cuerpo: obtenerlos sin
    leer el contenido mantiene el escaneo ligero, que es un requisito del motor.

    Las redirecciones se siguen a mano en lugar de delegarlas a httpx. La razon
    es el presupuesto de tiempo: httpx aplica el timeout configurado a *cada*
    peticion de la cadena, asi que cinco saltos podrian consumir cinco veces el
    limite. Recalculando los timeouts antes de cada salto, el presupuesto acota
    la cadena completa.

    Args:
        transport: transporte alternativo. Permite probar el flujo completo sin
            red y deja la puerta abierta a inyectar proxies o reintentos.

    Raises:
        Excepciones de httpx, que el llamador clasifica.
    """
    redirect_chain: list[str] = []
    current_url = url
    effective_transport = transport or _PublicOnlyHTTPTransport(verify)

    with httpx.Client(
        verify=verify,
        follow_redirects=False,
        transport=effective_transport,
        headers={
            "User-Agent": config.user_agent,
            # Pedir identidad evita gastar CPU y tiempo descomprimiendo un
            # cuerpo que no vamos a leer.
            "Accept-Encoding": "identity",
        },
    ) as client:
        for _ in range(config.max_redirects + 1):
            timeout = _phase_timeouts(config, budget)
            if timeout is None:
                raise httpx.ConnectTimeout(
                    "presupuesto de tiempo agotado antes de completar la peticion",
                    request=httpx.Request("GET", current_url),
                )

            # Se repite en cada salto: un Location puede cambiar de host y
            # apuntar a loopback, red privada o metadata cloud. MockTransport
            # no abre sockets y se reserva exclusivamente para pruebas.
            if transport is None:
                _validate_public_url_target(current_url)

            # SNI explícito con el hostname de *este* salto. La conexión TCP va
            # a la IP validada, pero el TLS debe negociarse a nombre del dominio
            # o un CDN multi-tenant entregaría el certificado equivocado.
            request_extensions = {"sni_hostname": httpx.URL(current_url).host}

            with client.stream(
                "GET", current_url, timeout=timeout, extensions=request_extensions
            ) as response:
                next_request = response.next_request if follow_redirects else None
                if response.has_redirect_location and next_request is not None:
                    redirect_chain.append(str(response.url))
                    current_url = str(next_request.url)
                    continue

                return _HttpProbe(
                    # Copia: los headers deben sobrevivir al cierre del stream.
                    headers=httpx.Headers(response.headers),
                    http_status=response.status_code,
                    final_url=str(response.url),
                    final_scheme=response.url.scheme,
                    redirect_chain=redirect_chain,
                    tls_verified=verify if response.url.scheme == "https" else None,
                )

    raise httpx.TooManyRedirects(
        f"se excedio el maximo de {config.max_redirects} redirecciones",
        request=httpx.Request("GET", current_url),
    )


def _base_url(scheme: str, host: str, port: int, default_port: int) -> str:
    """Construye la URL raiz, omitiendo el puerto cuando es el default."""
    if port == default_port:
        return f"{scheme}://{host}/"
    return f"{scheme}://{host}:{port}/"


# ---------------------------------------------------------------------------
# API publica
# ---------------------------------------------------------------------------


def scan_security_headers(
    domain: str,
    port: int | None = None,
    config: HeadersScanConfig = DEFAULT_CONFIG,
    *,
    tenant_id: str | None = None,
    domain_id: str | None = None,
    scan_id: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> HeadersScanResult:
    """Evalua los headers de seguridad de un dominio.

    Secuencia:

    1. `GET https://dominio/` siguiendo redirecciones. Los headers se evaluan
       sobre la respuesta final, que es la que el navegador realmente aplica.
    2. Si el certificado no valida, se reintenta sin verificar TLS: el defecto
       del certificado lo reporta `scanner_core`, y descartar los headers por eso
       seria perder informacion sin ganar nada.
    3. Si no hay servicio HTTPS, se evalua HTTP en claro y se reporta la ausencia
       de HTTPS, que es un hallazgo mayor que cualquier header.
    4. Opcionalmente se sondea `http://dominio/` para verificar que redirige a
       HTTPS: sin esa redireccion, la primera visita de un usuario viaja en claro
       aunque HSTS este bien configurado.

    Cualquier codigo de estado HTTP (incluidos 404 y 500) cuenta como escaneo
    exitoso: el servidor respondio y sus headers son evaluables.

    Args:
        domain: dominio o URL. Se normaliza (esquema, ruta, puerto, IDNA).
        port: puerto explicito. Si se indica, se omiten el fallback a HTTP y el
            sondeo de redireccion, porque no se puede inferir cual seria el
            puerto en claro equivalente.
        config: umbrales y timeouts.
        tenant_id, domain_id, scan_id: contexto multi-tenant, se propaga tal cual.
        transport: transporte HTTP alternativo, para pruebas o para inyectar un
            proxy. Con `None` se usa el de httpx.

    Returns:
        Un `HeadersScanResult` siempre. Nunca lanza excepciones: los fallos se
        codifican en `status` y `error_detail` para que el orquestador continue
        con los modulos restantes.
    """
    budget = TimeBudget(config.total_timeout)
    scanned_at = datetime.now(timezone.utc)

    def build(status: ScanStatus, target: str, **kwargs: Any) -> HeadersScanResult:
        return HeadersScanResult(
            domain=target,
            status=status,
            duration_ms=budget.elapsed_ms(),
            scanned_at=scanned_at,
            tenant_id=tenant_id,
            domain_id=domain_id,
            scan_id=scan_id,
            **kwargs,
        )

    # --- Normalizacion ---
    try:
        hostname, embedded_port = normalize_domain(domain)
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

    explicit_port = port or embedded_port
    https_port = explicit_port or config.https_port
    https_url = _base_url("https", hostname, https_port, 443)

    findings: list[Finding] = []
    probe: _HttpProbe | None = None
    tls_verification_failed = False
    used_http_fallback = False

    # --- Fase 1: HTTPS con verificacion de certificado ---
    try:
        probe = _fetch(
            https_url, verify=True, config=config, budget=budget, transport=transport
        )
    except Exception as exc:
        https_error = exc
        logger.info("HTTPS fallo en %s: %s", hostname, exc)

        # --- Fase 2: el certificado no valida, pero los headers si son legibles ---
        if (
            _is_tls_verification_failure(exc)
            and config.retry_without_tls_verification
            and not budget.exhausted()
        ):
            try:
                probe = _fetch(
                    https_url,
                    verify=False,
                    config=config,
                    budget=budget,
                    transport=transport,
                )
                tls_verification_failed = True
                findings.append(
                    Finding(
                        code=FindingCode.TLS_VERIFICATION_FAILED,
                        severity=Severity.INFO,
                        title="Los headers se leyeron sin validar el certificado TLS",
                        evidence={
                            "url": https_url,
                            "reason": str(https_error),
                            "note": "El defecto del certificado lo reporta el modulo SSL/TLS.",
                        },
                    )
                )
            except Exception as retry_exc:
                logger.info("Reintento sin verificar fallo en %s: %s", hostname, retry_exc)

        # --- Fase 3: sin servicio HTTPS, evaluar HTTP en claro ---
        if (
            probe is None
            and config.allow_http_fallback
            and explicit_port is None
            and not _is_tls_verification_failure(exc)
            and not budget.exhausted()
        ):
            http_url = _base_url("http", hostname, config.http_port, 80)
            try:
                probe = _fetch(
                    http_url,
                    verify=False,
                    config=config,
                    budget=budget,
                    transport=transport,
                )
                used_http_fallback = True
                findings.append(
                    Finding(
                        code=FindingCode.HTTPS_UNAVAILABLE,
                        severity=Severity.CRITICAL,
                        title="El sitio no ofrece HTTPS y solo responde en HTTP sin cifrar",
                        evidence={
                            "https_url": https_url,
                            "https_error": str(https_error),
                            "http_url": http_url,
                        },
                        owasp_reference="OWASP ASVS 9.1.1 - Comunicaciones cifradas",
                    )
                )
            except Exception as http_exc:
                logger.info("HTTP tambien fallo en %s: %s", hostname, http_exc)

        if probe is None:
            status = _classify_transport_error(https_error)
            severity = (
                Severity.MEDIUM
                if status in (ScanStatus.TLS_ERROR, ScanStatus.PROTOCOL_ERROR)
                else Severity.INFO
            )
            return build(
                status,
                hostname,
                error_detail=f"{type(https_error).__name__}: {https_error}",
                findings=[
                    Finding(
                        code=FindingCode.SCAN_INCONCLUSIVE,
                        severity=severity,
                        title="No se pudo obtener una respuesta HTTP del servidor",
                        evidence={
                            "url": https_url,
                            "status": status.value,
                            "reason": str(https_error),
                        },
                    )
                ],
            )

    # --- Evaluacion de los headers de la respuesta final ---
    headers = parse_security_headers(probe.headers)
    findings.extend(
        evaluate_header_rules(
            headers,
            scheme=probe.final_scheme,
            http_status=probe.http_status,
            config=config,
        )
    )

    # Una redireccion de HTTPS a HTTP anula el cifrado de forma silenciosa. Se
    # excluye el fallback a HTTP: ahi nunca hubo una sesion HTTPS que degradar,
    # y la ausencia de HTTPS ya se reporto como hallazgo critico.
    if not used_http_fallback and probe.final_scheme == "http":
        findings.append(
            Finding(
                code=FindingCode.HTTPS_DOWNGRADE,
                severity=Severity.HIGH,
                title="La version HTTPS del sitio redirige a HTTP sin cifrar",
                evidence={
                    "start_url": https_url,
                    "final_url": probe.final_url,
                    "redirect_chain": probe.redirect_chain,
                },
                owasp_reference="OWASP ASVS 9.1.1 - Comunicaciones cifradas",
            )
        )

    # --- Sondeo de la redireccion HTTP -> HTTPS ---
    redirects_to_https: bool | None = None
    if (
        config.check_http_redirect
        and explicit_port is None
        and probe.final_scheme == "https"
        and not budget.exhausted(min_useful=1.0)
    ):
        http_url = _base_url("http", hostname, config.http_port, 80)
        try:
            http_probe = _fetch(
                http_url,
                verify=False,
                config=config,
                budget=budget,
                transport=transport,
            )
            redirects_to_https = http_probe.final_scheme == "https"
            if not redirects_to_https:
                findings.append(
                    Finding(
                        code=FindingCode.NO_HTTPS_REDIRECT,
                        severity=Severity.HIGH,
                        title="El sitio responde por HTTP sin redirigir a HTTPS",
                        evidence={
                            "http_url": http_url,
                            "final_url": http_probe.final_url,
                            "http_status": http_probe.http_status,
                            "redirect_chain": http_probe.redirect_chain,
                        },
                        owasp_reference="OWASP ASVS 9.1.1 - Comunicaciones cifradas",
                    )
                )
        except Exception as exc:
            # Sin servicio en el puerto 80 no hay exposicion en claro que
            # reportar: la ausencia de redireccion no es un hallazgo aqui.
            logger.info("Sondeo HTTP no concluyente en %s: %s", hostname, exc)

    return build(
        ScanStatus.COMPLETED,
        hostname,
        findings=findings,
        headers=headers,
        http_status=probe.http_status,
        final_url=probe.final_url,
        final_scheme=probe.final_scheme,
        redirect_chain=probe.redirect_chain,
        tls_verified=False if tls_verification_failed else probe.tls_verified,
        http_redirects_to_https=redirects_to_https,
    )


def scan_security_headers_batch(
    domains: Iterable[str],
    config: HeadersScanConfig = DEFAULT_CONFIG,
    *,
    max_workers: int = 16,
    tenant_id: str | None = None,
    scan_id: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> list[HeadersScanResult]:
    """Escanea varios dominios en paralelo preservando el orden de entrada.

    El trabajo es I/O bound, por lo que un pool de hilos escala bien sin la
    complejidad de asyncio. Cada dominio esta aislado: un fallo no afecta al resto.
    """
    targets: Sequence[str] = list(domains)
    if not targets:
        return []

    workers = max(1, min(max_workers, len(targets)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(
                scan_security_headers,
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


def _format_human(result: HeadersScanResult) -> str:
    lines = [f"\n{'=' * 68}", f"  {result.domain}", "=" * 68]

    icon = "OK" if result.is_conclusive and not result.findings else (
        "--" if result.is_conclusive else "??"
    )
    lines.append(f"  [{icon}] estado         : {result.status.value}")
    if result.http_status is not None:
        lines.append(f"       respuesta HTTP : {result.http_status}")
    lines.append(f"       duracion       : {result.duration_ms} ms")

    if result.final_url:
        lines.append(f"       url final      : {result.final_url}")
    if result.redirect_chain:
        lines.append(f"       redirecciones  : {len(result.redirect_chain)}")
    if result.tls_verified is not None:
        lines.append(
            f"       TLS verificado : {'si' if result.tls_verified else 'no'}"
        )
    if result.http_redirects_to_https is not None:
        lines.append(
            f"       http -> https  : "
            f"{'si' if result.http_redirects_to_https else 'NO'}"
        )

    headers = result.headers
    if headers:
        lines.append("")
        hsts = headers.hsts
        if hsts.present:
            detalle = f"max-age={hsts.max_age}"
            if hsts.include_subdomains:
                detalle += ", includeSubDomains"
            if hsts.preload:
                detalle += ", preload"
            if not hsts.syntax_valid:
                detalle = f"INVALIDO ({hsts.invalid_reason})"
            lines.append(f"       HSTS           : {detalle}")
        else:
            lines.append("       HSTS           : ausente")

        csp = headers.csp
        if csp.present:
            lines.append(
                f"       CSP            : {len(csp.policies)} politica(s), "
                f"{len(csp.directives)} directiva(s)"
            )
        elif csp.report_only_present:
            lines.append("       CSP            : solo Report-Only")
        else:
            lines.append("       CSP            : ausente")

        xfo = headers.frame_options
        lines.append(
            f"       X-Frame-Options: {xfo.value if xfo.present else 'ausente'}"
            + ("" if xfo.syntax_valid or not xfo.present else "  (invalido)")
        )
        if csp.has_frame_ancestors:
            lines.append("       frame-ancestors: presente en CSP")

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
        prog="headers_core",
        description="Zonguarn - modulo de pre-auditoria de headers de seguridad HTTP.",
    )
    parser.add_argument("domains", nargs="+", help="Dominios o URLs a evaluar.")
    parser.add_argument("--port", type=int, default=None, help="Puerto HTTPS explicito.")
    parser.add_argument(
        "--total-timeout",
        type=float,
        default=DEFAULT_CONFIG.total_timeout,
        help="Presupuesto de tiempo por dominio en segundos.",
    )
    parser.add_argument(
        "--no-redirect-check",
        action="store_true",
        help="Omitir el sondeo de la redireccion HTTP -> HTTPS.",
    )
    parser.add_argument("--json", action="store_true", help="Emitir JSON en lugar de texto.")
    parser.add_argument("--workers", type=int, default=16, help="Concurrencia maxima.")
    parser.add_argument("--verbose", action="store_true", help="Log de diagnostico en stderr.")
    args = parser.parse_args(argv)

    if args.verbose:
        logging.basicConfig(
            level=logging.INFO,
            format="%(levelname)-8s %(name)s: %(message)s",
            stream=sys.stderr,
        )

    config = HeadersScanConfig(
        total_timeout=args.total_timeout,
        check_http_redirect=not args.no_redirect_check,
    )
    results = scan_security_headers_batch(
        args.domains, config=config, max_workers=args.workers
    )

    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False))
    else:
        for result in results:
            print(_format_human(result))

    # Exit 1 si algun dominio evaluado de forma concluyente tiene hallazgos
    # accionables (por encima de INFO): permite usarlo en un cron o en CI.
    actionable = any(
        r.is_conclusive and r.max_severity and r.max_severity != Severity.INFO
        for r in results
    )
    return 1 if actionable else 0


if __name__ == "__main__":
    sys.exit(main())
