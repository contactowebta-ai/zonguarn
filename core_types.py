"""
Zonguarn V1.0 - core_types
==========================

Taxonomia compartida por todos los modulos del motor de escaneo.

Este archivo existe para que exista *un solo* vocabulario de severidad, estado y
hallazgo en todo el producto. El orquestador que calcula el Security Score
consume hallazgos de modulos heterogeneos (SSL/TLS, headers, puertos,
subdominios) y necesita compararlos y ponderarlos de forma uniforme; si cada
modulo definiera su propia escala, la ponderacion divergiria en silencio.

Deliberadamente no depende de nada fuera de la libreria estandar: cualquier
modulo puede importarlo sin arrastrar dependencias ajenas a su dominio.

Contrato con los modulos de escaneo
-----------------------------------
Cada modulo define su propio `FindingCode(str, Enum)` con codigos prefijados por
su dominio (`SSL_*`, `HDR_*`, `PORT_*`, ...) y los pasa a `Finding.code`. Al ser
enums con mixin `str`, los codigos se comparan e imprimen como texto plano, por
lo que `Finding` no necesita conocer el enum concreto de cada modulo.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import urlsplit

__all__ = [
    "Severity",
    "ScanStatus",
    "Finding",
    "TimeBudget",
    "normalize_domain",
    "code_value",
]


# ---------------------------------------------------------------------------
# Severidad
# ---------------------------------------------------------------------------


class Severity(str, Enum):
    """Severidad de un hallazgo.

    Escala unica para todo el motor. `penalty` son los puntos que el hallazgo
    resta al Security Score (que parte de 100), y vive aqui, junto a la escala,
    para que ningun modulo pueda inventar su propia ponderacion.

    Esta es la *unica* tabla de ponderacion del producto. Cambiar un valor
    cambia todos los scores historicos, asi que cualquier ajuste debe ser
    deliberado y versionado.
    """

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def penalty(self) -> int:
        """Puntos que este hallazgo resta al Security Score."""
        return _SEVERITY_PENALTIES[self]


_SEVERITY_PENALTIES: dict[Severity, int] = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 15,
    Severity.MEDIUM: 10,
    Severity.LOW: 5,
    Severity.INFO: 0,
}
"""INFO no resta: describe el contexto del escaneo, no un defecto del cliente."""


# ---------------------------------------------------------------------------
# Estado operativo
# ---------------------------------------------------------------------------


class ScanStatus(str, Enum):
    """Resultado operativo de un intento de escaneo. No es un juicio de seguridad.

    La distincion es central en Zonguarn: un dominio que no resuelve DNS no es
    "inseguro", es "no evaluable". Confundir ambas cosas produce exactamente el
    tipo de alerta ambigua que el producto evita. `COMPLETED` es el unico estado
    en el que los hallazgos representan una evaluacion real.

    `COMPLETED` significa "el servidor respondio y pudimos evaluarlo", no "todo
    esta bien". Un HTTP 404 o 500 es una respuesta valida del servidor: sus
    headers son evaluables y el estado es `COMPLETED`.
    """

    COMPLETED = "completed"
    DNS_ERROR = "dns_error"
    CONNECTION_REFUSED = "connection_refused"
    TIMEOUT = "timeout"
    TLS_ERROR = "tls_error"
    PROTOCOL_ERROR = "protocol_error"
    TOO_MANY_REDIRECTS = "too_many_redirects"
    UNEXPECTED_ERROR = "unexpected_error"


# ---------------------------------------------------------------------------
# Hallazgo
# ---------------------------------------------------------------------------


def code_value(code: Any) -> str:
    """Normaliza un `FindingCode` (o un str) a su representacion textual.

    Los enums con mixin `str` no serializan su valor con `str()` de forma
    consistente entre versiones de Python, asi que se lee `.value` cuando existe.
    """
    return getattr(code, "value", None) or str(code)


@dataclass
class Finding:
    """Hallazgo confirmado por una regla dura del motor de escaneo.

    Nunca lo produce un LLM. Cada instancia es la salida de una regla
    determinista sobre datos observados; la capa de IA solo lo consume ya cerrado
    para traducirlo a lenguaje de negocio.
    """

    code: str
    """Codigo estable del `FindingCode` del modulo que lo emitio. Es la clave de
    union con la capa de traduccion contextual y con el historico en base de
    datos: nunca renombrar un codigo ya publicado."""

    severity: Severity
    title: str

    evidence: dict[str, Any] = field(default_factory=dict)
    """Datos crudos observados que sustentan el hallazgo. Es la prueba auditable:
    permite reproducir la decision y le da a la capa de IA material concreto sin
    espacio para inventar."""

    owasp_reference: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": code_value(self.code),
            "severity": self.severity.value,
            "severity_penalty": self.severity.penalty,
            "title": self.title,
            "evidence": self.evidence,
            "owasp_reference": self.owasp_reference,
        }


# ---------------------------------------------------------------------------
# Presupuesto de tiempo
# ---------------------------------------------------------------------------


class TimeBudget:
    """Reloj monotono de pared para un escaneo completo.

    Los timeouts por socket no bastan: un host puede completar cada fase justo
    dentro de su limite individual y aun asi consumir varias veces el tiempo
    previsto si el modulo hace reintentos o peticiones sucesivas. Este
    presupuesto acota el total.

    Se usa `time.monotonic()` a proposito: no retrocede si el reloj del sistema
    se ajusta durante el escaneo.
    """

    def __init__(self, total: float) -> None:
        self._total = total
        self._start = time.monotonic()

    @property
    def total(self) -> float:
        return self._total

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self._start

    @property
    def remaining(self) -> float:
        return self._total - self.elapsed

    def slice_for(self, phase_timeout: float) -> float:
        """Timeout efectivo de una fase: nunca mas que lo que queda de presupuesto."""
        return max(0.0, min(phase_timeout, self.remaining))

    def exhausted(self, min_useful: float = 0.35) -> bool:
        """True si no queda tiempo suficiente para que otro intento valga la pena."""
        return self.remaining <= min_useful

    def elapsed_ms(self) -> int:
        return int(self.elapsed * 1000)


# ---------------------------------------------------------------------------
# Normalizacion de entrada
# ---------------------------------------------------------------------------


def normalize_domain(raw: str) -> tuple[str, int | None]:
    """Reduce una entrada arbitraria a `(hostname_ascii, puerto_explicito)`.

    Acepta lo que un usuario de PyME realmente escribe: `https://Ejemplo.com/`,
    `ejemplo.com:8443`, `www.ejemplo.com/ruta?x=1`. Aplica IDNA para dominios
    con acentos o eñes, comunes en LATAM (`mipyme-españa.com`).

    Returns:
        El hostname en minusculas y ASCII (punycode si hacia falta), y el puerto
        si venia explicito en la entrada. El puerto se devuelve aparte en lugar
        de aplicarse, porque el default correcto depende del modulo que llama
        (443 para TLS, 80/443 para HTTP).

    Raises:
        ValueError: si no queda un hostname utilizable.
    """
    if not raw or not raw.strip():
        raise ValueError("El dominio esta vacio.")

    candidate = raw.strip()

    # urlsplit solo separa el netloc si hay un esquema, asi que lo forzamos.
    if "//" not in candidate:
        candidate = "//" + candidate

    parts = urlsplit(candidate, scheme="https")
    hostname = parts.hostname
    port = parts.port  # urlsplit ya valida el rango 0-65535

    if not hostname:
        raise ValueError(f"No se pudo extraer un hostname de {raw!r}.")

    hostname = hostname.strip(".").lower()
    if not hostname:
        raise ValueError(f"No se pudo extraer un hostname de {raw!r}.")

    # Convertir a punycode solo si hay caracteres no ASCII.
    if not hostname.isascii():
        try:
            hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError(f"Dominio internacional invalido: {raw!r}") from exc

    return hostname, port
