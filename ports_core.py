"""
Zonguarn V1.0 - ports_core
==========================

Modulo de pre-auditoria: puertos expuestos.

Tercer modulo del motor de escaneo. Implementa el punto 2 del alcance de la
Fase 1 (puertos expuestos).

Alcance deliberadamente acotado
-------------------------------
No se escanean los 65535 puertos. Se sondea un catalogo curado de servicios que
en una PyME casi nunca deberian estar accesibles desde internet, priorizando los
que son vectores reales de incidente: bases de datos sin autenticacion,
escritorio remoto, comparticion de archivos y APIs de infraestructura.

La razon no es solo rendimiento. Un escaneo completo tardaria minutos, seria
indistinguible de un ataque para cualquier IDS del cliente, y devolveria decenas
de puertos irrelevantes: exactamente el ruido que la filosofia "certeza sobre
volumen" evita.

Principios de diseno
--------------------
1. `CODIGO PURO, CERO INFERENCIA`: la severidad de cada puerto esta declarada en
   el catalogo, y `evaluate_port_rules()` es una funcion pura sobre las
   observaciones. Ningun LLM decide que es grave.
2. `TIMEOUT MUY CORTO`: un firewall que descarta paquetes en silencio no
   responde nada, y cada puerto filtrado consume el timeout completo. Con 2 s y
   un pool de hilos, un host que filtra todo se resuelve en segundos en lugar de
   minutos.
3. `TRES ESTADOS, NO DOS`: abierto, cerrado y filtrado son distintos. Un puerto
   cerrado (RST recibido) prueba que el host esta vivo; uno filtrado (sin
   respuesta) no prueba nada. Esa diferencia decide si el escaneo es concluyente.
4. `NUNCA ABORTAR`: la funcion publica no propaga excepciones.

Uso rapido
----------
    from ports_core import scan_ports

    result = scan_ports("ejemplo.com")
    print(result.status, result.open_ports)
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

__all__ = [
    "FindingCode",
    "PortCategory",
    "PortState",
    "PortDefinition",
    "PortObservation",
    "PortsScanResult",
    "PortsScanConfig",
    "PORT_CATALOG",
    "evaluate_port_rules",
    "scan_ports",
    "scan_ports_batch",
]

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())

MODULE_NAME = "exposed_ports"


# ---------------------------------------------------------------------------
# Taxonomia del modulo
# ---------------------------------------------------------------------------


class FindingCode(str, Enum):
    """Codigos estables de hallazgo.

    Se agrupan por categoria de servicio en lugar de emitir un codigo por puerto.
    Un codigo por puerto daria decenas de codigos casi identicos y obligaria a la
    capa de traduccion a mantener un texto para cada uno; agrupando, el codigo
    dice *que clase de problema es* y la evidencia dice *cual puerto exactamente*.
    """

    DATABASE_EXPOSED = "PORT_DATABASE_EXPOSED"
    REMOTE_ADMIN_EXPOSED = "PORT_REMOTE_ADMIN_EXPOSED"
    FILE_SHARING_EXPOSED = "PORT_FILE_SHARING_EXPOSED"
    INFRASTRUCTURE_EXPOSED = "PORT_INFRASTRUCTURE_EXPOSED"
    MAIL_SERVICE_EXPOSED = "PORT_MAIL_SERVICE_EXPOSED"
    WEB_SERVICE_DETECTED = "PORT_WEB_SERVICE_DETECTED"
    UNEXPECTED_SERVICE = "PORT_UNEXPECTED_SERVICE"

    HOST_UNRESPONSIVE = "PORT_HOST_UNRESPONSIVE"
    SCAN_INCOMPLETE = "PORT_SCAN_INCOMPLETE"
    SCAN_INCONCLUSIVE = "PORT_SCAN_INCONCLUSIVE"


class PortCategory(str, Enum):
    """Clase de servicio. Determina el codigo de hallazgo."""

    DATABASE = "database"
    REMOTE_ADMIN = "remote_admin"
    FILE_SHARING = "file_sharing"
    INFRASTRUCTURE = "infrastructure"
    MAIL = "mail"
    WEB = "web"
    OTHER = "other"


_CATEGORY_CODES: dict[PortCategory, FindingCode] = {
    PortCategory.DATABASE: FindingCode.DATABASE_EXPOSED,
    PortCategory.REMOTE_ADMIN: FindingCode.REMOTE_ADMIN_EXPOSED,
    PortCategory.FILE_SHARING: FindingCode.FILE_SHARING_EXPOSED,
    PortCategory.INFRASTRUCTURE: FindingCode.INFRASTRUCTURE_EXPOSED,
    PortCategory.MAIL: FindingCode.MAIL_SERVICE_EXPOSED,
    PortCategory.WEB: FindingCode.WEB_SERVICE_DETECTED,
    PortCategory.OTHER: FindingCode.UNEXPECTED_SERVICE,
}


class PortState(str, Enum):
    """Resultado del sondeo de un puerto.

    Distinguir `CLOSED` de `FILTERED` es central para la precision del modulo:

    - `CLOSED`: el host respondio con RST. Esta vivo y no hay servicio ahi. Es
      informacion positiva y confirmada.
    - `FILTERED`: no hubo respuesta alguna. Puede ser un firewall descartando
      paquetes, o el host puede estar caido. No se puede distinguir con TCP.
    """

    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    SKIPPED = "skipped"
    """No se sondeo porque se agoto el presupuesto de tiempo."""


# ---------------------------------------------------------------------------
# Catalogo de puertos
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PortDefinition:
    """Un puerto del catalogo, con su severidad ya declarada.

    La severidad vive aqui, como dato, y no en la logica: el motor solo la
    aplica. Asi se puede auditar y ajustar el criterio sin tocar codigo.
    """

    port: int
    service: str
    category: PortCategory
    severity: Severity
    rationale: str
    """Por que este puerto expuesto importa. Insumo para la capa de traduccion."""


PORT_CATALOG: tuple[PortDefinition, ...] = (
    # --- Bases de datos: nunca deberian ser alcanzables desde internet. Varias
    # traen autenticacion desactivada por defecto, asi que un puerto abierto
    # suele equivaler a lectura y escritura completas. ---
    PortDefinition(1433, "Microsoft SQL Server", PortCategory.DATABASE, Severity.CRITICAL,
                    "Base de datos accesible desde internet; objetivo directo de ransomware."),
    PortDefinition(1521, "Oracle Database", PortCategory.DATABASE, Severity.CRITICAL,
                    "Base de datos accesible desde internet."),
    PortDefinition(3306, "MySQL / MariaDB", PortCategory.DATABASE, Severity.CRITICAL,
                    "Base de datos accesible desde internet; permite ataques de fuerza bruta continuos."),
    PortDefinition(5432, "PostgreSQL", PortCategory.DATABASE, Severity.CRITICAL,
                    "Base de datos accesible desde internet."),
    PortDefinition(5984, "CouchDB", PortCategory.DATABASE, Severity.CRITICAL,
                    "Base de datos accesible desde internet; historicamente sin autenticacion por defecto."),
    PortDefinition(6379, "Redis", PortCategory.DATABASE, Severity.CRITICAL,
                    "Redis no exige autenticacion por defecto; expuesto permite ejecucion remota de comandos."),
    PortDefinition(9042, "Cassandra", PortCategory.DATABASE, Severity.CRITICAL,
                    "Base de datos accesible desde internet."),
    PortDefinition(9200, "Elasticsearch", PortCategory.DATABASE, Severity.CRITICAL,
                    "Elasticsearch expuesto suele permitir leer y borrar todos los indices sin credenciales."),
    PortDefinition(11211, "Memcached", PortCategory.DATABASE, Severity.CRITICAL,
                    "Sin autenticacion y utilizable para amplificar ataques de denegacion de servicio."),
    PortDefinition(27017, "MongoDB", PortCategory.DATABASE, Severity.CRITICAL,
                    "MongoDB expuesto es una de las causas mas frecuentes de filtracion masiva de datos."),

    # --- Administracion remota ---
    PortDefinition(22, "SSH", PortCategory.REMOTE_ADMIN, Severity.MEDIUM,
                    "Acceso administrativo alcanzable desde internet; sufre fuerza bruta constante."),
    PortDefinition(23, "Telnet", PortCategory.REMOTE_ADMIN, Severity.CRITICAL,
                    "Telnet transmite credenciales en texto claro; no debe usarse."),
    PortDefinition(3389, "RDP (Escritorio remoto)", PortCategory.REMOTE_ADMIN, Severity.CRITICAL,
                    "RDP expuesto es la principal via de entrada de ransomware en PyMEs."),
    PortDefinition(5900, "VNC", PortCategory.REMOTE_ADMIN, Severity.CRITICAL,
                    "VNC expuesto se despliega con frecuencia sin contrasena."),
    PortDefinition(5985, "WinRM (HTTP)", PortCategory.REMOTE_ADMIN, Severity.HIGH,
                    "Administracion remota de Windows sin cifrado de transporte."),
    PortDefinition(5986, "WinRM (HTTPS)", PortCategory.REMOTE_ADMIN, Severity.MEDIUM,
                    "Administracion remota de Windows alcanzable desde internet."),

    # --- Comparticion de archivos ---
    PortDefinition(21, "FTP", PortCategory.FILE_SHARING, Severity.HIGH,
                    "FTP transmite credenciales y archivos en texto claro."),
    PortDefinition(139, "NetBIOS", PortCategory.FILE_SHARING, Severity.HIGH,
                    "Servicio de red local que no deberia cruzar el perimetro."),
    PortDefinition(445, "SMB", PortCategory.FILE_SHARING, Severity.CRITICAL,
                    "SMB expuesto fue el vector de WannaCry; nunca debe ser publico."),
    PortDefinition(2049, "NFS", PortCategory.FILE_SHARING, Severity.HIGH,
                    "Sistema de archivos en red alcanzable desde internet."),

    # --- Infraestructura y paneles ---
    PortDefinition(111, "rpcbind", PortCategory.INFRASTRUCTURE, Severity.MEDIUM,
                    "Revela los servicios RPC disponibles y facilita el reconocimiento."),
    PortDefinition(135, "MSRPC", PortCategory.INFRASTRUCTURE, Severity.HIGH,
                    "Servicio interno de Windows que no deberia cruzar el perimetro."),
    PortDefinition(2375, "Docker API (sin TLS)", PortCategory.INFRASTRUCTURE, Severity.CRITICAL,
                    "La API de Docker sin TLS permite control total del servidor anfitrion sin credenciales."),
    PortDefinition(2379, "etcd", PortCategory.INFRASTRUCTURE, Severity.CRITICAL,
                    "etcd guarda la configuracion y los secretos del cluster."),
    PortDefinition(10250, "kubelet", PortCategory.INFRASTRUCTURE, Severity.HIGH,
                    "Permite interactuar con los contenedores del nodo."),
    PortDefinition(10000, "Webmin", PortCategory.INFRASTRUCTURE, Severity.HIGH,
                    "Panel de administracion del servidor alcanzable desde internet."),
    PortDefinition(8080, "HTTP alternativo", PortCategory.INFRASTRUCTURE, Severity.LOW,
                    "Suele alojar paneles internos o aplicaciones sin endurecer."),
    PortDefinition(8443, "HTTPS alternativo", PortCategory.INFRASTRUCTURE, Severity.LOW,
                    "Suele alojar paneles de administracion."),

    # --- Correo ---
    PortDefinition(25, "SMTP", PortCategory.MAIL, Severity.LOW,
                    "Legitimo en un servidor de correo; conviene verificar que no permita relay abierto."),
    PortDefinition(110, "POP3", PortCategory.MAIL, Severity.MEDIUM,
                    "POP3 sin cifrar transmite credenciales en texto claro."),
    PortDefinition(143, "IMAP", PortCategory.MAIL, Severity.MEDIUM,
                    "IMAP sin cifrar transmite credenciales en texto claro."),

    # --- Web: se espera que esten abiertos. Se reportan como contexto, no como
    # defecto, y con severidad INFO no afectan el Security Score. ---
    PortDefinition(80, "HTTP", PortCategory.WEB, Severity.INFO,
                    "Servicio web sin cifrar. La redireccion a HTTPS la evalua el modulo de headers."),
    PortDefinition(443, "HTTPS", PortCategory.WEB, Severity.INFO,
                    "Servicio web cifrado; se espera que este abierto."),
)

_CATALOG_BY_PORT: dict[int, PortDefinition] = {d.port: d for d in PORT_CATALOG}


def _definition_for(port: int) -> PortDefinition:
    """Definicion de un puerto, sintetizando una para los que no estan en el catalogo."""
    known = _CATALOG_BY_PORT.get(port)
    if known is not None:
        return known
    return PortDefinition(
        port=port,
        service="servicio no identificado",
        category=PortCategory.OTHER,
        severity=Severity.LOW,
        rationale="Puerto abierto fuera del catalogo de servicios conocidos.",
    )


# ---------------------------------------------------------------------------
# Configuracion
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PortsScanConfig:
    """Parametros del escaneo de puertos."""

    connect_timeout: float = 2.0
    """Deliberadamente corto. Un firewall que descarta paquetes en silencio no
    responde nada, asi que cada puerto filtrado cuesta el timeout completo; con
    valores altos, un solo host mal configurado bloquearia el pool de hilos
    durante minutos."""

    total_timeout: float = 20.0
    """Presupuesto de pared para el modulo completo."""

    max_workers: int = 16
    """Sondeos simultaneos. Con el catalogo actual y 2 s de timeout, un host que
    filtra todo se resuelve en unos 5 s. Se mantiene moderado para no parecer un
    ataque ni saturar la conexion del cliente."""

    ports: tuple[int, ...] | None = None
    """Puertos a sondear. `None` usa el catalogo completo."""


DEFAULT_CONFIG = PortsScanConfig()


# ---------------------------------------------------------------------------
# Modelo de datos
# ---------------------------------------------------------------------------


@dataclass
class PortObservation:
    """Lo observado en un puerto. Hechos, no juicios."""

    port: int
    state: PortState
    service: str
    category: PortCategory
    latency_ms: int | None = None
    detail: str | None = None

    @property
    def is_open(self) -> bool:
        return self.state == PortState.OPEN

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["state"] = self.state.value
        data["category"] = self.category.value
        return data


@dataclass
class PortsScanResult:
    """Resultado cerrado y serializable del escaneo de puertos de un dominio."""

    domain: str
    status: ScanStatus

    findings: list[Finding] = field(default_factory=list)
    observations: list[PortObservation] = field(default_factory=list)

    resolved_ip: str | None = None
    error_detail: str | None = None
    duration_ms: int = 0
    scanned_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    # --- Contexto multi-tenant (lo inyecta el orquestador) ---
    tenant_id: str | None = None
    domain_id: str | None = None
    scan_id: str | None = None

    @property
    def open_ports(self) -> list[int]:
        return sorted(o.port for o in self.observations if o.state == PortState.OPEN)

    @property
    def closed_ports(self) -> list[int]:
        return sorted(o.port for o in self.observations if o.state == PortState.CLOSED)

    @property
    def filtered_ports(self) -> list[int]:
        return sorted(o.port for o in self.observations if o.state == PortState.FILTERED)

    @property
    def skipped_ports(self) -> list[int]:
        return sorted(o.port for o in self.observations if o.state == PortState.SKIPPED)

    @property
    def host_responded(self) -> bool:
        """True si algun puerto dio una respuesta definitiva (abierto o cerrado).

        Es la prueba de que el host esta vivo. Si ningun puerto respondio, no se
        puede distinguir un firewall que descarta todo de un host caido.
        """
        return any(
            o.state in (PortState.OPEN, PortState.CLOSED) for o in self.observations
        )

    @property
    def is_conclusive(self) -> bool:
        """True si el escaneo pudo emitir un juicio real.

        Exige que el host haya respondido a algo. Reportar "cero puertos
        expuestos" sobre un host que quizas esta caido seria falsa tranquilidad:
        el motor no afirma lo que no midio.
        """
        return self.status == ScanStatus.COMPLETED and self.host_responded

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
            "resolved_ip": self.resolved_ip,
            "host_responded": self.host_responded,
            "ports_scanned": len(self.observations),
            "open_ports": self.open_ports,
            "closed_ports": self.closed_ports,
            "filtered_ports": self.filtered_ports,
            "skipped_ports": self.skipped_ports,
            "error_detail": self.error_detail,
            "duration_ms": self.duration_ms,
            "scanned_at": self.scanned_at.isoformat(),
            "observations": [o.to_dict() for o in self.observations],
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, **kwargs: Any) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, **kwargs)


# ---------------------------------------------------------------------------
# Sondeo TCP
# ---------------------------------------------------------------------------


def _resolve(host: str) -> str:
    """Resuelve el host a una IP, una sola vez para todo el escaneo.

    Resolver una vez y sondear siempre la misma IP no es solo mas rapido: con DNS
    de tipo round-robin, resolver por puerto podria repartir los sondeos entre
    varios servidores distintos y producir un retrato que no corresponde a
    ninguno. Si el dominio tiene varias direcciones, se sondea la primera.

    Raises:
        socket.gaierror: si el host no resuelve.
    """
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    resolved_ip = infos[0][4][0]
    if not ipaddress.ip_address(resolved_ip).is_global:
        raise ValueError(
            f"El dominio resolvió a una dirección no pública: {resolved_ip}"
        )
    return resolved_ip


def _probe_port(ip: str, port: int, timeout: float) -> tuple[PortState, str | None]:
    """Intenta un handshake TCP contra un puerto y clasifica el resultado.

    No se envia ni se lee un solo byte: se abre y se cierra. Basta para saber si
    hay un servicio escuchando, y evita cualquier interaccion con el que pudiera
    alterar su estado (requisito de "cero friccion").
    """
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return PortState.OPEN, None
    except (socket.timeout, TimeoutError):
        # Sin respuesta: firewall descartando paquetes, o host caido.
        return PortState.FILTERED, "sin respuesta dentro del timeout"
    except ConnectionRefusedError:
        # RST recibido: el host esta vivo y no hay servicio en ese puerto.
        return PortState.CLOSED, "conexion rechazada"
    except ConnectionResetError:
        return PortState.CLOSED, "conexion reiniciada por el host"
    except OSError as exc:
        # Red inalcanzable, ruta inexistente, limite de descriptores.
        return PortState.FILTERED, f"{type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# Motor de reglas (deterministas, sin inferencia)
# ---------------------------------------------------------------------------


def evaluate_port_rules(observations: list[PortObservation]) -> list[Finding]:
    """Traduce las observaciones en hallazgos.

    Funcion pura: las mismas observaciones producen siempre los mismos
    hallazgos. Solo los puertos abiertos generan hallazgo; cerrado y filtrado son
    ausencia de exposicion.

    La severidad no se decide aqui: se lee del catalogo, que es donde vive el
    criterio y donde se puede auditar.
    """
    findings: list[Finding] = []

    for observation in sorted(observations, key=lambda o: o.port):
        if not observation.is_open:
            continue

        definition = _definition_for(observation.port)
        code = _CATEGORY_CODES[definition.category]

        if definition.category == PortCategory.WEB:
            title = f"Servicio web detectado en el puerto {definition.port} ({definition.service})"
        else:
            title = (
                f"Puerto {definition.port} abierto desde internet: {definition.service}"
            )

        findings.append(
            Finding(
                code=code,
                severity=definition.severity,
                title=title,
                evidence={
                    "port": definition.port,
                    "service": definition.service,
                    "category": definition.category.value,
                    "state": observation.state.value,
                    "rationale": definition.rationale,
                    "latency_ms": observation.latency_ms,
                },
                owasp_reference=(
                    "OWASP ASVS 14.1.1 - Superficie de ataque y endurecimiento"
                ),
            )
        )

    skipped = [o.port for o in observations if o.state == PortState.SKIPPED]
    if skipped:
        findings.append(
            Finding(
                code=FindingCode.SCAN_INCOMPLETE,
                severity=Severity.INFO,
                title=f"{len(skipped)} puerto(s) no se pudieron sondear por falta de tiempo",
                evidence={"skipped_ports": sorted(skipped)},
            )
        )

    return findings


# ---------------------------------------------------------------------------
# API publica
# ---------------------------------------------------------------------------


def scan_ports(
    domain: str,
    config: PortsScanConfig = DEFAULT_CONFIG,
    *,
    tenant_id: str | None = None,
    domain_id: str | None = None,
    scan_id: str | None = None,
) -> PortsScanResult:
    """Sondea los puertos del catalogo en un dominio.

    El host se resuelve una vez y los puertos se sondean en paralelo con un
    timeout corto. Si el presupuesto se agota, los puertos restantes quedan como
    `SKIPPED` y se reporta un hallazgo informativo: el reporte declara lo que no
    alcanzo a medir en lugar de presentarlo como limpio.

    Si el dominio trae un puerto explicito (`ejemplo.com:8443`), se agrega al
    conjunto a sondear.

    Args:
        domain: dominio, URL o IP. Se normaliza (esquema, ruta, IDNA).
        config: timeouts, concurrencia y lista de puertos.
        tenant_id, domain_id, scan_id: contexto multi-tenant, se propaga tal cual.

    Returns:
        Un `PortsScanResult` siempre. Nunca lanza excepciones: los fallos se
        codifican en `status` y `error_detail` para que el orquestador continue
        con los modulos restantes.
    """
    budget = TimeBudget(config.total_timeout)
    scanned_at = datetime.now(timezone.utc)

    def build(status: ScanStatus, target: str, **kwargs: Any) -> PortsScanResult:
        return PortsScanResult(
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

    targets = sorted(set(config.ports or tuple(d.port for d in PORT_CATALOG)) |
                     ({embedded_port} if embedded_port else set()))

    # --- Resolucion DNS ---
    try:
        ip = _resolve(hostname)
    except socket.gaierror as exc:
        logger.info("DNS no resuelve %s: %s", hostname, exc)
        return build(
            ScanStatus.DNS_ERROR,
            hostname,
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
    except Exception as exc:  # red de seguridad
        logger.exception("Fallo resolviendo %s", hostname)
        return build(
            ScanStatus.UNEXPECTED_ERROR,
            hostname,
            error_detail=f"{type(exc).__name__}: {exc}",
            findings=[
                Finding(
                    code=FindingCode.SCAN_INCONCLUSIVE,
                    severity=Severity.INFO,
                    title="Error inesperado al resolver el dominio",
                    evidence={"domain": hostname, "reason": str(exc)},
                )
            ],
        )

    # --- Sondeo en paralelo ---
    observations = _probe_all(ip, targets, config=config, budget=budget)
    findings = evaluate_port_rules(observations)

    result = build(
        ScanStatus.COMPLETED,
        hostname,
        findings=findings,
        observations=observations,
        resolved_ip=ip,
    )

    # Ningun puerto respondio: no se puede distinguir un firewall que descarta
    # todo de un host caido, asi que el escaneo no es concluyente y se declara.
    if not result.host_responded:
        result.findings.insert(
            0,
            Finding(
                code=FindingCode.HOST_UNRESPONSIVE,
                severity=Severity.INFO,
                title="Ningun puerto respondio: el host filtra todo el trafico o no esta activo",
                evidence={
                    "domain": hostname,
                    "resolved_ip": ip,
                    "ports_probed": len(observations),
                    "note": (
                        "Sin una sola respuesta TCP no se puede distinguir un "
                        "firewall bien configurado de un host caido."
                    ),
                },
            ),
        )

    return result


def _probe_all(
    ip: str,
    ports: Sequence[int],
    *,
    config: PortsScanConfig,
    budget: TimeBudget,
) -> list[PortObservation]:
    """Sondea todos los puertos en paralelo, respetando el presupuesto.

    Los sondeos son I/O bound y `socket` libera el GIL, asi que un pool de hilos
    escala bien. El timeout de cada sondeo se acota al presupuesto restante, y
    los puertos que ya no caben se marcan `SKIPPED` en lugar de quedar fuera del
    reporte sin explicacion.
    """
    if not ports:
        return []

    def probe(port: int) -> PortObservation:
        definition = _definition_for(port)
        timeout = budget.slice_for(config.connect_timeout)

        if timeout <= 0.05:
            return PortObservation(
                port=port,
                state=PortState.SKIPPED,
                service=definition.service,
                category=definition.category,
                detail="presupuesto de tiempo agotado",
            )

        started = budget.elapsed
        state, detail = _probe_port(ip, port, timeout)
        latency_ms = int((budget.elapsed - started) * 1000)

        return PortObservation(
            port=port,
            state=state,
            service=definition.service,
            category=definition.category,
            latency_ms=latency_ms if state == PortState.OPEN else None,
            detail=detail,
        )

    workers = max(1, min(config.max_workers, len(ports)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        return sorted(pool.map(probe, ports), key=lambda o: o.port)


def scan_ports_batch(
    domains: Iterable[str],
    config: PortsScanConfig = DEFAULT_CONFIG,
    *,
    max_workers: int = 4,
    tenant_id: str | None = None,
    scan_id: str | None = None,
) -> list[PortsScanResult]:
    """Escanea varios dominios preservando el orden de entrada.

    `max_workers` cuenta dominios, y cada dominio abre su propio pool de puertos,
    asi que la concurrencia real es `max_workers * config.max_workers`. Se deja
    bajo a proposito: abrir cientos de sockets a la vez agota descriptores y hace
    que el escaneo parezca un ataque.
    """
    targets: Sequence[str] = list(domains)
    if not targets:
        return []

    workers = max(1, min(max_workers, len(targets)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(
                scan_ports,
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


def _format_human(result: PortsScanResult) -> str:
    lines = [f"\n{'=' * 68}", f"  {result.domain}", "=" * 68]

    icon = "OK" if result.is_conclusive and not result.open_ports else (
        "--" if result.is_conclusive else "??"
    )
    lines.append(f"  [{icon}] estado         : {result.status.value}")
    if result.resolved_ip:
        lines.append(f"       ip             : {result.resolved_ip}")
    lines.append(f"       concluyente    : {'si' if result.is_conclusive else 'no'}")
    lines.append(f"       duracion       : {result.duration_ms} ms")
    lines.append("")
    lines.append(f"       sondeados      : {len(result.observations)}")
    lines.append(f"       abiertos       : {len(result.open_ports)}")
    lines.append(f"       cerrados       : {len(result.closed_ports)}")
    lines.append(f"       filtrados      : {len(result.filtered_ports)}")
    if result.skipped_ports:
        lines.append(f"       sin sondear    : {len(result.skipped_ports)}")

    if result.open_ports:
        lines.append("")
        lines.append("  Puertos abiertos:")
        for observation in result.observations:
            if observation.is_open:
                lines.append(
                    f"    {observation.port:>6}  {observation.service:32} "
                    f"{observation.category.value:16} {observation.latency_ms} ms"
                )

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


def _parse_ports(raw: str) -> tuple[int, ...]:
    """Interpreta `22,80,8000-8010` como una tupla de puertos."""
    ports: set[int] = set()
    for chunk in raw.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, _, end = chunk.partition("-")
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(chunk))
    invalid = [p for p in ports if not 1 <= p <= 65535]
    if invalid:
        raise argparse.ArgumentTypeError(f"puertos fuera de rango: {invalid}")
    return tuple(sorted(ports))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ports_core",
        description="Zonguarn - modulo de pre-auditoria de puertos expuestos.",
    )
    parser.add_argument("domains", nargs="+", help="Dominios, URLs o IPs a evaluar.")
    parser.add_argument(
        "--ports",
        type=_parse_ports,
        default=None,
        help="Puertos a sondear, ej. '22,80,8000-8010'. Por defecto, el catalogo.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_CONFIG.connect_timeout,
        help="Timeout de conexion por puerto en segundos.",
    )
    parser.add_argument(
        "--total-timeout",
        type=float,
        default=DEFAULT_CONFIG.total_timeout,
        help="Presupuesto de tiempo por dominio en segundos.",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=DEFAULT_CONFIG.max_workers,
        help="Sondeos simultaneos por dominio.",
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

    config = PortsScanConfig(
        connect_timeout=args.timeout,
        total_timeout=args.total_timeout,
        max_workers=args.concurrency,
        ports=args.ports,
    )
    results = scan_ports_batch(args.domains, config=config)

    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False))
    else:
        for result in results:
            print(_format_human(result))

    # Exit 1 si algun dominio expone un puerto accionable (por encima de INFO).
    actionable = any(
        r.is_conclusive and r.max_severity and r.max_severity != Severity.INFO
        for r in results
    )
    return 1 if actionable else 0


if __name__ == "__main__":
    sys.exit(main())
