"""
Zonguarn V1.0 - scanner_core
============================

Modulo de pre-auditoria: evaluacion de certificados SSL/TLS.

Este archivo es el primer modulo del motor de escaneo de Zonguarn. Implementa
el punto 2 del alcance de la Fase 1 (evaluacion de certificados SSL/TLS).

Principios de diseno
--------------------
1. `CODIGO PURO, CERO INFERENCIA`: todos los hallazgos (`Finding`) se derivan de
   reglas deterministas sobre datos observados del certificado. Ningun LLM
   participa en el diagnostico. La IA solo consume el `SSLScanResult` ya cerrado
   para traducirlo a lenguaje de negocio.
2. `NUNCA ABORTAR EL ESCANEO`: la funcion publica no propaga excepciones. Todo
   fallo de red, DNS, handshake o timeout se convierte en un resultado con
   `status` explicito para que el orquestador siga con los demas modulos.
3. `PRESUPUESTO DE TIEMPO ACOTADO`: cada escaneo tiene un limite de pared
   (`total_timeout`) ademas de timeouts por fase (conexion y handshake), de modo
   que un host que acepta TCP pero nunca responde el handshake no puede colgar
   el pipeline.
4. `MULTI-TENANT DESDE EL DIA UNO`: el resultado transporta `tenant_id`,
   `domain_id` y `scan_id` opcionales y serializa a un dict plano listo para
   persistir en una tabla particionada por tenant.

Uso rapido
----------
    from scanner_core import scan_ssl_certificate

    result = scan_ssl_certificate("ejemplo.com")
    print(result.status, result.is_valid, result.certificate.days_to_expiry)
    for finding in result.findings:
        print(finding.severity, finding.code, finding.title)

Extension futura (fuera del alcance de este archivo): sondeo activo de
protocolos legacy (TLS 1.0/1.1) y de suites debiles requiere handshakes
adicionales por version, por lo que se implementara como modulo aparte para no
degradar el presupuesto de ~1 minuto por dominio.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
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
    normalize_domain,
)

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
    from cryptography.x509.oid import ExtensionOID, NameOID
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "scanner_core requiere el paquete 'cryptography'. Instalalo con: "
        "pip install -r requirements.txt"
    ) from exc


__all__ = [
    # Re-exportados desde core_types por conveniencia del llamador.
    "Severity",
    "ScanStatus",
    "Finding",
    "normalize_domain",
    # Propios de este modulo.
    "FindingCode",
    "CertificateInfo",
    "SSLScanResult",
    "SSLScanConfig",
    "scan_ssl_certificate",
    "scan_ssl_certificate_batch",
]

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())


# ---------------------------------------------------------------------------
# Codigos de hallazgo propios del modulo
# ---------------------------------------------------------------------------


class FindingCode(str, Enum):
    """Codigos estables de hallazgo. Son la clave de union con la capa de IA.

    Nunca renombrar un codigo existente: la capa de traduccion contextual y el
    historico en base de datos dependen de su estabilidad.
    """

    CERT_EXPIRED = "SSL_CERT_EXPIRED"
    CERT_EXPIRING_SOON = "SSL_CERT_EXPIRING_SOON"
    CERT_NOT_YET_VALID = "SSL_CERT_NOT_YET_VALID"
    CERT_HOSTNAME_MISMATCH = "SSL_CERT_HOSTNAME_MISMATCH"
    CERT_SELF_SIGNED = "SSL_CERT_SELF_SIGNED"
    CERT_CHAIN_UNTRUSTED = "SSL_CERT_CHAIN_UNTRUSTED"
    CERT_WEAK_SIGNATURE = "SSL_CERT_WEAK_SIGNATURE"
    CERT_WEAK_KEY = "SSL_CERT_WEAK_KEY"
    CERT_LONG_LIFETIME = "SSL_CERT_LONG_LIFETIME"
    PROTOCOL_DEPRECATED = "SSL_PROTOCOL_DEPRECATED"
    TLS_UNAVAILABLE = "SSL_TLS_UNAVAILABLE"
    SCAN_INCONCLUSIVE = "SSL_SCAN_INCONCLUSIVE"


# ---------------------------------------------------------------------------
# Configuracion
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SSLScanConfig:
    """Parametros del escaneo TLS.

    Los defaults estan calibrados para el presupuesto de Fase 1: un dominio no
    evaluable debe fallar rapido (<= ~13 s en el peor caso) para dejar tiempo a
    los modulos de headers, puertos y subdominios.
    """

    port: int = 443

    # --- Timeouts (segundos) ---
    connect_timeout: float = 5.0
    """Limite para establecer el socket TCP."""

    handshake_timeout: float = 5.0
    """Limite para completar el handshake TLS una vez abierto el TCP."""

    total_timeout: float = 13.0
    """Presupuesto de pared para todo el escaneo, incluido el reintento."""

    # --- Umbrales de las reglas duras ---
    expiry_critical_days: int = 7
    expiry_high_days: int = 15
    expiry_medium_days: int = 30
    min_rsa_key_bits: int = 2048
    min_ec_key_bits: int = 224
    max_lifetime_days: int = 398
    """Vida maxima aceptada por los programas de raiz de los navegadores."""

    weak_signature_hashes: frozenset[str] = frozenset({"md5", "sha1"})
    deprecated_protocols: frozenset[str] = frozenset(
        {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
    )

    retry_without_verification: bool = True
    """Si la validacion falla, reintentar sin verificar para poder leer el
    certificado igualmente y reportar fechas y causa exacta. Sin esto, un
    certificado expirado seria indistinguible de un host caido."""


DEFAULT_CONFIG = SSLScanConfig()


# ---------------------------------------------------------------------------
# Modelo de datos
# ---------------------------------------------------------------------------


@dataclass
class CertificateInfo:
    """Datos observados del certificado de hoja (leaf).

    Todos los campos son observaciones, no juicios. Los juicios viven en
    `SSLScanResult.findings`.
    """

    subject_common_name: str | None = None
    subject: str | None = None
    issuer_common_name: str | None = None
    issuer: str | None = None
    serial_number: str | None = None

    # --- Ventana de validez (el objetivo central de este modulo) ---
    not_before: datetime | None = None
    not_after: datetime | None = None
    days_to_expiry: int | None = None
    is_expired: bool | None = None
    is_not_yet_valid: bool | None = None
    lifetime_days: int | None = None

    subject_alt_names: list[str] = field(default_factory=list)
    signature_algorithm: str | None = None
    public_key_algorithm: str | None = None
    public_key_bits: int | None = None
    is_self_signed: bool | None = None
    fingerprint_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["not_before"] = self.not_before.isoformat() if self.not_before else None
        data["not_after"] = self.not_after.isoformat() if self.not_after else None
        return data


@dataclass
class SSLScanResult:
    """Resultado cerrado y serializable de un escaneo TLS de un dominio."""

    domain: str
    port: int
    status: ScanStatus
    is_valid: bool
    """True solo si el certificado paso la validacion completa de confianza
    (cadena, vigencia y hostname) contra el almacen de CAs del sistema."""

    findings: list[Finding] = field(default_factory=list)
    certificate: CertificateInfo | None = None

    tls_protocol: str | None = None
    tls_cipher: str | None = None
    resolved_ip: str | None = None

    validation_error: str | None = None
    """Mensaje de la libreria cuando la validacion estricta fallo."""

    error_detail: str | None = None
    """Detalle tecnico cuando el escaneo no pudo completarse."""

    duration_ms: int = 0
    scanned_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    # --- Contexto multi-tenant (lo inyecta el orquestador) ---
    tenant_id: str | None = None
    domain_id: str | None = None
    scan_id: str | None = None

    @property
    def is_conclusive(self) -> bool:
        """True si el modulo pudo emitir un juicio de seguridad real."""
        return self.status == ScanStatus.COMPLETED

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: f.severity.penalty).severity

    def to_dict(self) -> dict[str, Any]:
        """Proyeccion plana lista para JSON / insercion en base de datos."""
        return {
            "module": "ssl_tls",
            "tenant_id": self.tenant_id,
            "domain_id": self.domain_id,
            "scan_id": self.scan_id,
            "domain": self.domain,
            "port": self.port,
            "status": self.status.value,
            "is_valid": self.is_valid,
            "is_conclusive": self.is_conclusive,
            "max_severity": self.max_severity.value if self.max_severity else None,
            "tls_protocol": self.tls_protocol,
            "tls_cipher": self.tls_cipher,
            "resolved_ip": self.resolved_ip,
            "validation_error": self.validation_error,
            "error_detail": self.error_detail,
            "duration_ms": self.duration_ms,
            "scanned_at": self.scanned_at.isoformat(),
            "certificate": self.certificate.to_dict() if self.certificate else None,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, **kwargs: Any) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, **kwargs)


# ---------------------------------------------------------------------------
# Sondeo TLS
# ---------------------------------------------------------------------------


@dataclass
class _Probe:
    """Salida cruda de un handshake TLS."""

    der: bytes | None = None
    protocol: str | None = None
    cipher: str | None = None
    resolved_ip: str | None = None
    verified: bool = False
    verify_error: str | None = None


def _build_context(verify: bool) -> ssl.SSLContext:
    """Construye el contexto TLS.

    Con `verify=False` se desactiva toda validacion a proposito: es un sondeo
    forense para poder leer un certificado que el sistema rechaza. El resultado
    jamas se reporta como valido; solo alimenta las reglas de diagnostico.
    """
    context = ssl.create_default_context()
    if not verify:
        # El orden importa: check_hostname debe apagarse antes de CERT_NONE.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _tls_probe(
    host: str,
    port: int,
    server_hostname: str,
    verify: bool,
    connect_timeout: float,
    handshake_timeout: float,
) -> _Probe:
    """Abre un socket TLS y extrae el certificado en formato DER.

    Aplica timeouts independientes a la conexion TCP y al handshake, ya que un
    host puede aceptar el SYN de inmediato y luego quedarse mudo en el handshake
    (patron tipico de firewalls y tarpits).

    Raises:
        Las excepciones de socket/ssl se propagan al llamador para su
        clasificacion en `scan_ssl_certificate`.
    """
    context = _build_context(verify)
    tls_sock: ssl.SSLSocket | None = None
    raw_sock: socket.socket | None = None

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        resolved_ip = infos[0][4][0]
        if not ipaddress.ip_address(resolved_ip).is_global:
            raise ValueError(
                f"El dominio resolvió a una dirección no pública: {resolved_ip}"
            )

        # Fijar la conexión a la IP validada evita una segunda resolución DNS.
        # El hostname original se conserva abajo para SNI y el certificado.
        raw_sock = socket.create_connection(
            (resolved_ip, port), timeout=connect_timeout
        )

        # Reajustar el timeout: a partir de aqui gobierna el handshake.
        raw_sock.settimeout(handshake_timeout)

        # server_hostname habilita SNI: sin el, un host compartido devuelve el
        # certificado por defecto y todo diagnostico posterior seria falso.
        tls_sock = context.wrap_socket(raw_sock, server_hostname=server_hostname)
        raw_sock = None  # la propiedad pasa al socket TLS

        return _Probe(
            der=tls_sock.getpeercert(binary_form=True),
            protocol=tls_sock.version(),
            cipher=(tls_sock.cipher() or (None,))[0],
            resolved_ip=resolved_ip,
            verified=verify,
        )
    finally:
        # Cerrar sin enmascarar la excepcion original en curso.
        for sock in (tls_sock, raw_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# Parseo del certificado
# ---------------------------------------------------------------------------


def _validity_window(cert: x509.Certificate) -> tuple[datetime, datetime]:
    """Devuelve `(not_before, not_after)` siempre con tzinfo UTC.

    cryptography >= 42 expone los atributos `*_utc`; en versiones anteriores los
    atributos son datetimes naive que representan UTC.
    """
    try:
        return cert.not_valid_before_utc, cert.not_valid_after_utc
    except AttributeError:  # cryptography < 42
        return (
            cert.not_valid_before.replace(tzinfo=timezone.utc),
            cert.not_valid_after.replace(tzinfo=timezone.utc),
        )


def _common_name(name: x509.Name) -> str | None:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not attrs:
        return None
    value = attrs[0].value
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def _subject_alt_names(cert: x509.Certificate) -> list[str]:
    """Extrae los DNS names del SAN. Un SAN ausente ya no es aceptado por
    ningun navegador moderno, por lo que devolver lista vacia es significativo."""
    try:
        ext = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        )
    except x509.ExtensionNotFound:
        return []
    try:
        return [n.lower() for n in ext.value.get_values_for_type(x509.DNSName)]
    except Exception:  # extension malformada: se trata como ausente
        return []


def _public_key_details(cert: x509.Certificate) -> tuple[str | None, int | None]:
    """Devuelve `(algoritmo, bits)` de la clave publica."""
    try:
        key = cert.public_key()
    except Exception:
        return None, None

    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC ({key.curve.name})", key.key_size
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 448
    return type(key).__name__, getattr(key, "key_size", None)


def _parse_certificate(der: bytes, now: datetime) -> CertificateInfo:
    """Convierte el DER crudo en observaciones estructuradas.

    No emite juicios de seguridad; solo calcula hechos (incluido
    `days_to_expiry`, que es aritmetica pura sobre `not_after`).
    """
    cert = x509.load_der_x509_certificate(der)
    not_before, not_after = _validity_window(cert)
    key_algorithm, key_bits = _public_key_details(cert)

    signature_algorithm: str | None
    try:
        algorithm = cert.signature_hash_algorithm
        signature_algorithm = algorithm.name if algorithm else None
    except Exception:
        # Firmas Ed25519/Ed448 no tienen hash separado.
        signature_algorithm = None

    # Truncar hacia abajo: "expira en 0 dias" significa "expira hoy", nunca
    # redondear hacia arriba y dar una sensacion falsa de holgura.
    days_to_expiry = int((not_after - now).total_seconds() // 86400)

    return CertificateInfo(
        subject_common_name=_common_name(cert.subject),
        subject=cert.subject.rfc4514_string(),
        issuer_common_name=_common_name(cert.issuer),
        issuer=cert.issuer.rfc4514_string(),
        serial_number=format(cert.serial_number, "x"),
        not_before=not_before,
        not_after=not_after,
        days_to_expiry=days_to_expiry,
        is_expired=now > not_after,
        is_not_yet_valid=now < not_before,
        lifetime_days=int((not_after - not_before).total_seconds() // 86400),
        subject_alt_names=_subject_alt_names(cert),
        signature_algorithm=signature_algorithm,
        public_key_algorithm=key_algorithm,
        public_key_bits=key_bits,
        is_self_signed=cert.issuer == cert.subject,
        fingerprint_sha256=cert.fingerprint(hashes.SHA256()).hex(),
    )


# ---------------------------------------------------------------------------
# Motor de reglas (deterministas, sin inferencia)
# ---------------------------------------------------------------------------


def _hostname_matches(hostname: str, pattern: str) -> bool:
    """Coincidencia de hostname segun RFC 6125.

    Se implementa explicitamente en lugar de usar `ssl.match_hostname` (retirado
    en Python 3.12) para que la regla sea auditable y estable entre versiones.
    Solo se admite un wildcard, en la etiqueta mas a la izquierda, y no cubre
    subdominios anidados: `*.ejemplo.com` valida `a.ejemplo.com` pero no
    `a.b.ejemplo.com` ni `ejemplo.com`.
    """
    hostname = hostname.rstrip(".").lower()
    pattern = pattern.rstrip(".").lower()

    if not hostname or not pattern:
        return False
    if "*" not in pattern:
        return hostname == pattern

    pattern_labels = pattern.split(".")
    host_labels = hostname.split(".")

    if pattern_labels.count("*") > 1 or "*" not in pattern_labels[0]:
        return False
    if len(pattern_labels) != len(host_labels):
        return False
    # Un wildcard no puede cubrir un dominio de nivel superior.
    if len(pattern_labels) < 3:
        return False
    if pattern_labels[1:] != host_labels[1:]:
        return False

    # Wildcards parciales (`www*.ejemplo.com`) son legales pero acotados.
    prefix, _, suffix = pattern_labels[0].partition("*")
    label = host_labels[0]
    return (
        len(label) >= len(prefix) + len(suffix)
        and label.startswith(prefix)
        and label.endswith(suffix)
    )


def _evaluate_certificate_rules(
    domain: str,
    cert_info: CertificateInfo,
    tls_protocol: str | None,
    config: SSLScanConfig,
) -> list[Finding]:
    """Aplica las reglas duras al certificado observado.

    Funcion pura: mismas entradas producen siempre los mismos hallazgos. Esto es
    lo que permite versionar reglas y comparar escaneos historicos sin ruido.
    """
    findings: list[Finding] = []

    # --- Regla 1: vigencia temporal ---
    if cert_info.is_expired:
        findings.append(
            Finding(
                code=FindingCode.CERT_EXPIRED,
                severity=Severity.CRITICAL,
                title="El certificado SSL/TLS ya expiro",
                evidence={
                    "not_after": cert_info.not_after.isoformat()
                    if cert_info.not_after
                    else None,
                    "days_since_expiry": abs(cert_info.days_to_expiry or 0),
                },
                owasp_reference="OWASP ASVS 9.1.1 - Comunicaciones cifradas",
            )
        )
    elif cert_info.is_not_yet_valid:
        findings.append(
            Finding(
                code=FindingCode.CERT_NOT_YET_VALID,
                severity=Severity.CRITICAL,
                title="El certificado SSL/TLS aun no es valido",
                evidence={
                    "not_before": cert_info.not_before.isoformat()
                    if cert_info.not_before
                    else None
                },
                owasp_reference="OWASP ASVS 9.1.1 - Comunicaciones cifradas",
            )
        )
    elif cert_info.days_to_expiry is not None:
        days = cert_info.days_to_expiry
        severity = None
        if days <= config.expiry_critical_days:
            severity = Severity.CRITICAL
        elif days <= config.expiry_high_days:
            severity = Severity.HIGH
        elif days <= config.expiry_medium_days:
            severity = Severity.MEDIUM

        if severity is not None:
            findings.append(
                Finding(
                    code=FindingCode.CERT_EXPIRING_SOON,
                    severity=severity,
                    title=f"El certificado SSL/TLS expira en {days} dia(s)",
                    evidence={
                        "days_to_expiry": days,
                        "not_after": cert_info.not_after.isoformat()
                        if cert_info.not_after
                        else None,
                        "threshold_days": config.expiry_medium_days,
                    },
                    owasp_reference="OWASP ASVS 9.1.1 - Comunicaciones cifradas",
                )
            )

    # --- Regla 2: identidad (el certificado cubre este dominio?) ---
    names = list(cert_info.subject_alt_names)
    if not names and cert_info.subject_common_name:
        # Fallback historico: solo si no hay SAN, segun RFC 6125.
        names = [cert_info.subject_common_name.lower()]

    if names and not any(_hostname_matches(domain, name) for name in names):
        findings.append(
            Finding(
                code=FindingCode.CERT_HOSTNAME_MISMATCH,
                severity=Severity.HIGH,
                title="El certificado no corresponde al dominio consultado",
                evidence={"requested": domain, "certificate_names": names},
                owasp_reference="OWASP ASVS 9.2.1 - Validacion de certificado de servidor",
            )
        )

    # --- Regla 3: confianza de la cadena ---
    if cert_info.is_self_signed:
        findings.append(
            Finding(
                code=FindingCode.CERT_SELF_SIGNED,
                severity=Severity.HIGH,
                title="El certificado es autofirmado",
                evidence={"issuer": cert_info.issuer, "subject": cert_info.subject},
                owasp_reference="OWASP ASVS 9.2.1 - Validacion de certificado de servidor",
            )
        )

    # --- Regla 4: robustez criptografica ---
    signature = (cert_info.signature_algorithm or "").lower()
    if signature in config.weak_signature_hashes:
        findings.append(
            Finding(
                code=FindingCode.CERT_WEAK_SIGNATURE,
                severity=Severity.HIGH,
                title=f"El certificado usa un algoritmo de firma obsoleto ({signature.upper()})",
                evidence={"signature_algorithm": signature},
                owasp_reference="OWASP ASVS 6.2.5 - Algoritmos criptograficos inseguros",
            )
        )

    algorithm = cert_info.public_key_algorithm or ""
    bits = cert_info.public_key_bits
    if bits is not None:
        is_weak = (
            algorithm.startswith(("RSA", "DSA")) and bits < config.min_rsa_key_bits
        ) or (algorithm.startswith("EC") and bits < config.min_ec_key_bits)
        if is_weak:
            findings.append(
                Finding(
                    code=FindingCode.CERT_WEAK_KEY,
                    severity=Severity.HIGH,
                    title=f"La clave publica del certificado es insuficiente ({bits} bits)",
                    evidence={"algorithm": algorithm, "bits": bits},
                    owasp_reference="OWASP ASVS 6.2.1 - Longitud de clave adecuada",
                )
            )

    # --- Regla 5: vida util excesiva ---
    if cert_info.lifetime_days and cert_info.lifetime_days > config.max_lifetime_days:
        findings.append(
            Finding(
                code=FindingCode.CERT_LONG_LIFETIME,
                severity=Severity.LOW,
                title=f"El certificado tiene una vigencia de {cert_info.lifetime_days} dias",
                evidence={
                    "lifetime_days": cert_info.lifetime_days,
                    "max_allowed_days": config.max_lifetime_days,
                },
                owasp_reference="CA/Browser Forum Baseline Requirements",
            )
        )

    # --- Regla 6: version de protocolo negociada ---
    if tls_protocol and tls_protocol in config.deprecated_protocols:
        findings.append(
            Finding(
                code=FindingCode.PROTOCOL_DEPRECATED,
                severity=Severity.HIGH,
                title=f"La conexion se negocio con un protocolo obsoleto ({tls_protocol})",
                evidence={"negotiated_protocol": tls_protocol},
                owasp_reference="OWASP ASVS 9.1.3 - Solo versiones TLS aprobadas",
            )
        )

    return findings


# ---------------------------------------------------------------------------
# API publica
# ---------------------------------------------------------------------------


def scan_ssl_certificate(
    domain: str,
    port: int | None = None,
    config: SSLScanConfig = DEFAULT_CONFIG,
    *,
    tenant_id: str | None = None,
    domain_id: str | None = None,
    scan_id: str | None = None,
) -> SSLScanResult:
    """Evalua el certificado SSL/TLS de un dominio.

    Estrategia de dos fases:

    1. Handshake con validacion completa (cadena + vigencia + hostname) contra
       el almacen de CAs del sistema. Si pasa, `is_valid=True`.
    2. Si la validacion falla y queda presupuesto, se repite el handshake sin
       verificar para leer el certificado rechazado y poder decir *por que*
       falla. `is_valid` permanece en False. Sin esta fase, un certificado
       expirado seria indistinguible de un servidor caido, lo que produciria
       exactamente el tipo de alerta ambigua que Zonguarn evita.

    Args:
        domain: dominio o URL. Se normaliza (esquema, ruta, puerto, IDNA).
        port: puerto TLS. Precede al puerto embebido en `domain` y al default.
        config: umbrales y timeouts.
        tenant_id, domain_id, scan_id: contexto multi-tenant, se propaga tal cual.

    Returns:
        Un `SSLScanResult` siempre. Nunca lanza excepciones: los fallos se
        codifican en `status` y `error_detail` para que el orquestador continue
        con los modulos restantes.
    """
    budget = TimeBudget(config.total_timeout)
    now = datetime.now(timezone.utc)

    def build(status: ScanStatus, **kwargs: Any) -> SSLScanResult:
        return SSLScanResult(
            domain=kwargs.pop("domain", domain),
            port=kwargs.pop("port", port or config.port),
            status=status,
            is_valid=kwargs.pop("is_valid", False),
            duration_ms=budget.elapsed_ms(),
            scanned_at=now,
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

    target_port = port or embedded_port or config.port

    def build_for_target(status: ScanStatus, **kwargs: Any) -> SSLScanResult:
        return build(status, domain=hostname, port=target_port, **kwargs)

    # --- Fase 1: handshake con validacion estricta ---
    probe: _Probe | None = None
    validation_error: str | None = None

    try:
        probe = _tls_probe(
            host=hostname,
            port=target_port,
            server_hostname=hostname,
            verify=True,
            connect_timeout=budget.slice_for(config.connect_timeout),
            handshake_timeout=budget.slice_for(config.handshake_timeout),
        )

    except ssl.SSLCertVerificationError as exc:
        # Fallo esperable y diagnosticable: el certificado existe pero no valida.
        validation_error = (
            f"{getattr(exc, 'verify_message', None) or exc} "
            f"(codigo OpenSSL {getattr(exc, 'verify_code', 'n/d')})"
        ).strip()
        logger.info("Validacion fallida en %s: %s", hostname, validation_error)

    except socket.gaierror as exc:
        logger.info("DNS no resuelve %s: %s", hostname, exc)
        return build_for_target(
            ScanStatus.DNS_ERROR,
            error_detail=f"El dominio no resuelve en DNS: {exc}",
            findings=[
                Finding(
                    code=FindingCode.SCAN_INCONCLUSIVE,
                    severity=Severity.INFO,
                    title="El dominio no resuelve en DNS",
                    evidence={"domain": hostname, "reason": str(exc)},
                )
            ],
        )

    except (socket.timeout, TimeoutError) as exc:
        logger.info("Timeout en %s:%s", hostname, target_port)
        return build_for_target(
            ScanStatus.TIMEOUT,
            error_detail=f"Timeout tras {budget.elapsed:.1f}s: {exc}",
            findings=[
                Finding(
                    code=FindingCode.SCAN_INCONCLUSIVE,
                    severity=Severity.INFO,
                    title="El servidor no respondio dentro del tiempo limite",
                    evidence={
                        "domain": hostname,
                        "port": target_port,
                        "elapsed_seconds": round(budget.elapsed, 2),
                    },
                )
            ],
        )

    except ConnectionRefusedError as exc:
        # Puerto cerrado: dato de superficie de ataque, no una vulnerabilidad TLS.
        logger.info("Conexion rechazada en %s:%s", hostname, target_port)
        return build_for_target(
            ScanStatus.CONNECTION_REFUSED,
            error_detail=f"Puerto {target_port} cerrado o filtrado: {exc}",
            findings=[
                Finding(
                    code=FindingCode.TLS_UNAVAILABLE,
                    severity=Severity.INFO,
                    title=f"El puerto {target_port} no acepta conexiones",
                    evidence={"domain": hostname, "port": target_port},
                )
            ],
        )

    except ssl.SSLError as exc:
        # Handshake roto por razones distintas a la validacion del certificado:
        # sin protocolo comun, alerta del servidor, TLS ausente en el puerto.
        logger.info("Error TLS en %s: %s", hostname, exc)
        return build_for_target(
            ScanStatus.TLS_ERROR,
            error_detail=f"Handshake TLS fallido: {exc}",
            findings=[
                Finding(
                    code=FindingCode.TLS_UNAVAILABLE,
                    severity=Severity.MEDIUM,
                    title="No se pudo establecer una sesion TLS con el servidor",
                    evidence={
                        "domain": hostname,
                        "port": target_port,
                        "reason": str(exc),
                    },
                )
            ],
        )

    except OSError as exc:
        logger.info("Error de red en %s: %s", hostname, exc)
        return build_for_target(
            ScanStatus.UNEXPECTED_ERROR,
            error_detail=f"Error de red: {exc}",
            findings=[
                Finding(
                    code=FindingCode.SCAN_INCONCLUSIVE,
                    severity=Severity.INFO,
                    title="Error de red al contactar el servidor",
                    evidence={"domain": hostname, "reason": str(exc)},
                )
            ],
        )

    except Exception as exc:  # red de seguridad: el escaneo nunca debe abortar
        logger.exception("Fallo inesperado escaneando %s", hostname)
        return build_for_target(
            ScanStatus.UNEXPECTED_ERROR,
            error_detail=f"{type(exc).__name__}: {exc}",
            findings=[
                Finding(
                    code=FindingCode.SCAN_INCONCLUSIVE,
                    severity=Severity.INFO,
                    title="Error inesperado durante el escaneo TLS",
                    evidence={"domain": hostname, "reason": str(exc)},
                )
            ],
        )

    # --- Fase 2: relectura forense del certificado rechazado ---
    if probe is None and config.retry_without_verification:
        if budget.exhausted():
            logger.info("Sin presupuesto para reintentar %s", hostname)
        else:
            try:
                probe = _tls_probe(
                    host=hostname,
                    port=target_port,
                    server_hostname=hostname,
                    verify=False,
                    connect_timeout=budget.slice_for(config.connect_timeout),
                    handshake_timeout=budget.slice_for(config.handshake_timeout),
                )
            except Exception as exc:
                # El reintento es best-effort: si falla, se reporta la causa de
                # la fase 1, que es la informacion realmente accionable.
                logger.info("Reintento sin verificacion fallido en %s: %s", hostname, exc)

    if probe is None or not probe.der:
        return build_for_target(
            ScanStatus.TLS_ERROR,
            validation_error=validation_error,
            error_detail="No se pudo obtener el certificado del servidor.",
            findings=[
                Finding(
                    code=FindingCode.SCAN_INCONCLUSIVE,
                    severity=Severity.MEDIUM,
                    title="El certificado no valida y no pudo ser recuperado para analisis",
                    evidence={
                        "domain": hostname,
                        "port": target_port,
                        "validation_error": validation_error,
                    },
                )
            ],
        )

    # --- Parseo y evaluacion ---
    try:
        cert_info = _parse_certificate(probe.der, now)
    except Exception as exc:
        logger.exception("Certificado ilegible en %s", hostname)
        return build_for_target(
            ScanStatus.TLS_ERROR,
            tls_protocol=probe.protocol,
            tls_cipher=probe.cipher,
            resolved_ip=probe.resolved_ip,
            validation_error=validation_error,
            error_detail=f"Certificado ilegible: {type(exc).__name__}: {exc}",
            findings=[
                Finding(
                    code=FindingCode.SCAN_INCONCLUSIVE,
                    severity=Severity.MEDIUM,
                    title="El certificado del servidor no pudo ser interpretado",
                    evidence={"domain": hostname, "reason": str(exc)},
                )
            ],
        )

    findings = _evaluate_certificate_rules(
        domain=hostname,
        cert_info=cert_info,
        tls_protocol=probe.protocol,
        config=config,
    )

    # La validacion estricta de OpenSSL rechazo el certificado pero ninguna regla
    # local lo explica (p. ej. CA desconocida o revocada). Se reporta igual: el
    # motor nunca guarda silencio sobre un fallo de confianza observado.
    if validation_error and not any(
        f.code
        in (
            FindingCode.CERT_EXPIRED,
            FindingCode.CERT_NOT_YET_VALID,
            FindingCode.CERT_HOSTNAME_MISMATCH,
            FindingCode.CERT_SELF_SIGNED,
        )
        for f in findings
    ):
        findings.append(
            Finding(
                code=FindingCode.CERT_CHAIN_UNTRUSTED,
                severity=Severity.HIGH,
                title="La cadena de confianza del certificado no pudo ser validada",
                evidence={
                    "issuer": cert_info.issuer,
                    "validation_error": validation_error,
                },
                owasp_reference="OWASP ASVS 9.2.1 - Validacion de certificado de servidor",
            )
        )

    return build_for_target(
        ScanStatus.COMPLETED,
        is_valid=probe.verified,
        certificate=cert_info,
        findings=findings,
        tls_protocol=probe.protocol,
        tls_cipher=probe.cipher,
        resolved_ip=probe.resolved_ip,
        validation_error=validation_error,
    )


def scan_ssl_certificate_batch(
    domains: Iterable[str],
    config: SSLScanConfig = DEFAULT_CONFIG,
    *,
    max_workers: int = 16,
    tenant_id: str | None = None,
    scan_id: str | None = None,
) -> list[SSLScanResult]:
    """Escanea varios dominios en paralelo preservando el orden de entrada.

    El trabajo es I/O bound y `socket`/`ssl` liberan el GIL, por lo que un pool
    de hilos escala bien sin la complejidad de asyncio. `max_workers` acota la
    concurrencia para no saturar el resolver DNS ni parecer un escaneo abusivo.

    Cada dominio esta aislado: un fallo no afecta al resto.
    """
    targets: Sequence[str] = list(domains)
    if not targets:
        return []

    workers = max(1, min(max_workers, len(targets)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(
                scan_ssl_certificate,
                target,
                config=config,
                tenant_id=tenant_id,
                scan_id=scan_id,
            )
            for target in targets
        ]
        return [f.result() for f in futures]


# ---------------------------------------------------------------------------
# CLI de verificacion manual
# ---------------------------------------------------------------------------


def _format_human(result: SSLScanResult) -> str:
    lines = [f"\n{'=' * 68}", f"  {result.domain}:{result.port}", "=" * 68]

    icon = "OK" if result.is_valid else ("--" if result.is_conclusive else "??")
    lines.append(f"  [{icon}] estado         : {result.status.value}")
    lines.append(f"       certificado    : {'VALIDO' if result.is_valid else 'NO VALIDO'}")
    lines.append(f"       duracion       : {result.duration_ms} ms")

    if result.tls_protocol:
        lines.append(f"       protocolo      : {result.tls_protocol} / {result.tls_cipher}")
    if result.resolved_ip:
        lines.append(f"       ip             : {result.resolved_ip}")

    cert = result.certificate
    if cert:
        lines.append("")
        lines.append(f"       emitido para   : {cert.subject_common_name or 'n/d'}")
        lines.append(f"       emitido por    : {cert.issuer_common_name or 'n/d'}")
        lines.append(
            f"       valido desde   : "
            f"{cert.not_before.strftime('%Y-%m-%d %H:%M UTC') if cert.not_before else 'n/d'}"
        )
        lines.append(
            f"       valido hasta   : "
            f"{cert.not_after.strftime('%Y-%m-%d %H:%M UTC') if cert.not_after else 'n/d'}"
        )
        lines.append(f"       dias restantes : {cert.days_to_expiry}")
        lines.append(f"       clave          : {cert.public_key_algorithm} {cert.public_key_bits} bits")
        lines.append(f"       firma          : {cert.signature_algorithm}")
        san = ", ".join(cert.subject_alt_names[:6])
        if len(cert.subject_alt_names) > 6:
            san += f" (+{len(cert.subject_alt_names) - 6} mas)"
        lines.append(f"       SAN            : {san or 'ninguno'}")

    if result.error_detail:
        lines.append(f"\n       detalle        : {result.error_detail}")

    lines.append("")
    if result.findings:
        lines.append(f"  Hallazgos ({len(result.findings)}):")
        for finding in result.findings:
            lines.append(f"    - [{finding.severity.value.upper():8}] {finding.title}")
            lines.append(f"      {finding.code.value}")
    else:
        lines.append("  Hallazgos: ninguno.")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="scanner_core",
        description="Zonguarn - modulo de pre-auditoria de certificados SSL/TLS.",
    )
    parser.add_argument("domains", nargs="+", help="Dominios o URLs a evaluar.")
    parser.add_argument("--port", type=int, default=None, help="Puerto TLS (default 443).")
    parser.add_argument(
        "--total-timeout",
        type=float,
        default=DEFAULT_CONFIG.total_timeout,
        help="Presupuesto de tiempo por dominio en segundos.",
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

    config = SSLScanConfig(
        port=args.port or DEFAULT_CONFIG.port,
        total_timeout=args.total_timeout,
    )
    results = scan_ssl_certificate_batch(
        args.domains, config=config, max_workers=args.workers
    )

    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False))
    else:
        for result in results:
            print(_format_human(result))

    # Exit 1 si algun dominio tiene un certificado no valido y concluyente:
    # permite usar el modulo directamente en un cron o pipeline de CI.
    return 1 if any(r.is_conclusive and not r.is_valid for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
