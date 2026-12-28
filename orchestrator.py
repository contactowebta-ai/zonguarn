"""
Zonguarn V1.0 - orchestrator
============================

Orquestador de escaneo y calculo del Security Score.

Ejecuta todos los modulos de la Fase 1 sobre un dominio, consolida sus hallazgos
y produce el reporte que consumen la capa de IA, el dashboard y el PDF.

Responsabilidades
-----------------
1. `EJECUTAR EN PARALELO`: los modulos son independientes y su trabajo es I/O
   bound, asi que corren a la vez. El tiempo total del dominio es el del modulo
   mas lento, no la suma, lo que sostiene el presupuesto de ~1 minuto.
2. `AISLAR FALLOS`: un modulo que falle no puede tumbar el reporte. Los modulos
   ya devuelven su error codificado en `status`, y aqui se anade una red de
   seguridad por si alguno lanzara una excepcion inesperada.
3. `CONSOLIDAR`: una sola lista de hallazgos, cada uno etiquetado con el modulo
   que lo emitio y ordenada por severidad descendente, para que el reporte
   empiece por lo que importa.
4. `PONDERAR`: el Security Score (0-100) usando la unica tabla de penalizaciones
   del producto, la de `core_types.Severity.penalty`.

Distincion entre "no medido" y "seguro"
--------------------------------------
Si ningun modulo pudo evaluar el dominio (DNS caido, host inalcanzable), todos
los hallazgos son INFO y la formula daria 100: un puntaje perfecto sobre un
dominio del que no sabemos nada. En ese caso el score se reporta como `None` con
`is_complete=False`. El motor nunca afirma lo que no midio.

La misma regla aplica cuando la mitad o menos de los modulos pudo medir: con
tan poca cobertura un score alto se leeria como "riesgo bajo". El score queda
en `None` y `coverage.status` vale `incomplete`. Los hallazgos confirmados se
conservan.

Si solo falta una minoria de los modulos, se reporta el score de lo evaluado y
`coverage.status` vale `partial`.

Uso rapido
----------
    from orchestrator import scan_domain

    report = scan_domain("ejemplo.com", tenant_id="agencia-01")
    print(report.security_score)
    print(report.to_json(indent=2))
"""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import json
import logging
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Protocol, Sequence

from core_types import Finding, ScanStatus, Severity, code_value
from headers_core import HeadersScanConfig, scan_security_headers
from ports_core import PortsScanConfig, scan_ports
from scanner_core import SSLScanConfig, scan_ssl_certificate
from subdomains_core import SubdomainsScanConfig, scan_subdomains

__all__ = [
    "BASE_SCORE",
    "COVERAGE_COMPLETE",
    "COVERAGE_INCOMPLETE",
    "COVERAGE_PARTIAL",
    "HEADERS_MODULE",
    "PORTS_MODULE",
    "SSL_MODULE",
    "SUBDOMAINS_MODULE",
    "DomainScanReport",
    "ModuleOutcome",
    "calculate_security_score",
    "coverage_status",
    "scan_domain",
    "scan_domain_async",
    "scan_domains",
]

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())

BASE_SCORE = 100
"""Puntaje de partida. Cada hallazgo resta segun su severidad."""

COVERAGE_COMPLETE = "complete"
"""Todos los modulos fueron concluyentes."""
COVERAGE_PARTIAL = "partial"
"""Falto algun modulo, pero se midio mas de la mitad: el score sigue siendo util."""
COVERAGE_INCOMPLETE = "incomplete"
"""La mitad o menos de los modulos fue concluyente: no se publica score."""

SSL_MODULE = "ssl_tls"
HEADERS_MODULE = "security_headers"
PORTS_MODULE = "exposed_ports"
SUBDOMAINS_MODULE = "subdomains"

# Orden de presentacion de los hallazgos: primero lo mas grave.
_SEVERITY_ORDER = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)


# ---------------------------------------------------------------------------
# Security Score
# ---------------------------------------------------------------------------


def calculate_security_score(findings: list[Finding]) -> int:
    """Calcula el Security Score (0-100) a partir de los hallazgos.

    Parte de `BASE_SCORE` (100) y resta la penalizacion de cada hallazgo segun su
    severidad, usando la tabla de `core_types.Severity.penalty`:

    | Severidad | Penalizacion |
    |-----------|--------------|
    | CRITICAL  | -30          |
    | HIGH      | -15          |
    | MEDIUM    | -10          |
    | LOW       | -5           |
    | INFO      | 0            |

    INFO no resta porque describe el contexto del escaneo (una respuesta 404, un
    certificado leido sin verificar), no un defecto del cliente.

    El resultado se acota inferiormente en 0: un sitio con muchos problemas graves
    llega a 0 y no baja mas. La escala no distingue entre "muy malo" y
    "catastrofico" porque para el dueno del negocio la accion es la misma.

    Es una funcion pura: no consulta la red ni el reloj, y el mismo conjunto de
    hallazgos produce siempre el mismo puntaje, independientemente del orden.

    Args:
        findings: hallazgos ya confirmados por las reglas duras de los modulos.

    Returns:
        Un entero entre 0 y 100.
    """
    penalty = sum(finding.severity.penalty for finding in findings)
    return max(0, BASE_SCORE - penalty)


def coverage_status(modules_total: int, modules_conclusive: int) -> str:
    """Clasifica cuanto del dominio se pudo medir.

    Con los cuatro modulos de la Fase 1: 4 concluyentes es `complete`, 3 es
    `partial` y 2 o menos (cobertura <= 50%) es `incomplete`.
    """
    if modules_total <= 0 or modules_conclusive * 2 <= modules_total:
        return COVERAGE_INCOMPLETE
    if modules_conclusive >= modules_total:
        return COVERAGE_COMPLETE
    return COVERAGE_PARTIAL


# ---------------------------------------------------------------------------
# Modelo de datos
# ---------------------------------------------------------------------------


class _ScanResult(Protocol):
    """Contrato minimo que cumple el resultado de cualquier modulo de escaneo.

    Definirlo como Protocol permite anadir los modulos de puertos y subdominios
    sin tocar el orquestador: basta que su resultado exponga estos miembros.
    """

    status: ScanStatus
    findings: list[Finding]

    @property
    def is_conclusive(self) -> bool: ...

    def to_dict(self) -> dict[str, Any]: ...


@dataclass
class ModuleOutcome:
    """Como le fue a un modulo en este escaneo."""

    module: str
    status: ScanStatus
    is_conclusive: bool
    findings: list[Finding] = field(default_factory=list)
    max_severity: Severity | None = None
    duration_ms: int = 0
    detail: dict[str, Any] | None = None
    """Resultado completo del modulo. Se omite del reporte salvo que se pida
    explicitamente, para que el JSON principal quede limpio."""

    @property
    def findings_count(self) -> int:
        return len(self.findings)

    def to_dict(self, include_detail: bool = False) -> dict[str, Any]:
        data: dict[str, Any] = {
            "status": self.status.value,
            "is_conclusive": self.is_conclusive,
            "findings_count": self.findings_count,
            "max_severity": self.max_severity.value if self.max_severity else None,
            "duration_ms": self.duration_ms,
        }
        if include_detail:
            data["detail"] = self.detail
        return data


@dataclass
class DomainScanReport:
    """Reporte consolidado de un dominio. `to_dict()` es la carga util JSON."""

    domain: str
    scanned_at: datetime
    duration_ms: int

    security_score: int | None
    """None si la mitad o menos de los modulos pudo evaluar el dominio: el motor
    no afirma lo que no midio."""

    modules: dict[str, ModuleOutcome] = field(default_factory=dict)
    findings: list[tuple[str, Finding]] = field(default_factory=list)
    """Pares `(modulo, hallazgo)` ordenados por severidad descendente."""

    tenant_id: str | None = None
    domain_id: str | None = None
    scan_id: str | None = None

    # --- Cobertura ---
    @property
    def modules_total(self) -> int:
        return len(self.modules)

    @property
    def modules_conclusive(self) -> int:
        return sum(1 for outcome in self.modules.values() if outcome.is_conclusive)

    @property
    def is_complete(self) -> bool:
        """True si todos los modulos pudieron evaluar el dominio."""
        return self.modules_total > 0 and self.modules_conclusive == self.modules_total

    @property
    def coverage_status(self) -> str:
        return coverage_status(self.modules_total, self.modules_conclusive)

    @property
    def score_available(self) -> bool:
        return self.security_score is not None

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(
            (finding for _, finding in self.findings),
            key=lambda f: f.severity.penalty,
        ).severity

    def severity_counts(self) -> dict[str, int]:
        """Conteo de hallazgos por severidad, para el dashboard."""
        counts = {severity.value: 0 for severity in _SEVERITY_ORDER}
        for _, finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def to_dict(self, include_details: bool = False) -> dict[str, Any]:
        """Proyeccion plana lista para JSON, API o insercion en base de datos.

        Args:
            include_details: incluir el resultado completo de cada modulo. Por
                defecto se omite para que el reporte quede legible; el dashboard
                y el PDF solo necesitan score, estados y hallazgos.
        """
        return {
            "domain": self.domain,
            "scanned_at": self.scanned_at.isoformat(),
            "duration_ms": self.duration_ms,
            "tenant_id": self.tenant_id,
            "domain_id": self.domain_id,
            "scan_id": self.scan_id,
            "security_score": self.security_score,
            "score_available": self.score_available,
            "max_severity": self.max_severity.value if self.max_severity else None,
            "coverage": {
                "modules_total": self.modules_total,
                "modules_conclusive": self.modules_conclusive,
                "is_complete": self.is_complete,
                # Dentro de `coverage` para que el historial lo persista tal cual.
                "status": self.coverage_status,
            },
            "modules": {
                name: outcome.to_dict(include_detail=include_details)
                for name, outcome in self.modules.items()
            },
            "findings_summary": {
                **self.severity_counts(),
                "total": len(self.findings),
            },
            "findings": [
                {"module": module, **finding.to_dict()}
                for module, finding in self.findings
            ],
        }

    def to_json(self, include_details: bool = False, **kwargs: Any) -> str:
        return json.dumps(
            self.to_dict(include_details=include_details),
            ensure_ascii=False,
            **kwargs,
        )


# ---------------------------------------------------------------------------
# Ejecucion de modulos
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _ModuleRunner:
    """Un modulo listo para ejecutar, con su nombre para el reporte."""

    name: str
    run: Callable[[], _ScanResult]


def _run_module(runner: _ModuleRunner) -> ModuleOutcome:
    """Ejecuta un modulo y traduce su resultado a `ModuleOutcome`.

    Los modulos ya garantizan no lanzar excepciones, pero se envuelve igualmente:
    el orquestador es el ultimo punto donde un error puede degradarse a un
    reporte parcial en lugar de perder el escaneo completo.
    """
    try:
        result = runner.run()
    except Exception as exc:  # pragma: no cover - red de seguridad
        logger.exception("El modulo %s lanzo una excepcion", runner.name)
        return ModuleOutcome(
            module=runner.name,
            status=ScanStatus.UNEXPECTED_ERROR,
            is_conclusive=False,
            detail={"error": f"{type(exc).__name__}: {exc}"},
        )

    return ModuleOutcome(
        module=runner.name,
        status=result.status,
        is_conclusive=result.is_conclusive,
        findings=list(result.findings),
        max_severity=getattr(result, "max_severity", None),
        duration_ms=getattr(result, "duration_ms", 0),
        detail=result.to_dict(),
    )


def _sorted_findings(
    outcomes: Sequence[tuple[str, list[Finding]]],
) -> list[tuple[str, Finding]]:
    """Consolida y ordena los hallazgos por severidad descendente.

    El orden importa para la UX: el reporte debe empezar por lo mas grave para que
    sea comprensible en segundos. Dentro de una misma severidad se preserva el
    orden de los modulos, lo que hace el reporte estable entre escaneos.
    """
    rank = {severity: index for index, severity in enumerate(_SEVERITY_ORDER)}
    pairs = [
        (module, finding) for module, findings in outcomes for finding in findings
    ]
    return sorted(pairs, key=lambda pair: rank.get(pair[1].severity, len(rank)))


# ---------------------------------------------------------------------------
# API publica
# ---------------------------------------------------------------------------


def scan_domain(
    domain: str,
    *,
    ssl_config: SSLScanConfig | None = None,
    headers_config: HeadersScanConfig | None = None,
    ports_config: PortsScanConfig | None = None,
    subdomains_config: SubdomainsScanConfig | None = None,
    tenant_id: str | None = None,
    domain_id: str | None = None,
    scan_id: str | None = None,
) -> DomainScanReport:
    """Escanea un dominio con todos los modulos y calcula su Security Score.

    Los modulos corren en paralelo porque son independientes y su trabajo es I/O
    bound: el tiempo total es el del modulo mas lento, no la suma.

    Nunca lanza excepciones. Un modulo que falle queda reflejado en su
    `ModuleOutcome` con `is_conclusive=False`, y el reporte se emite con la
    cobertura que se haya logrado.

    Args:
        domain: dominio o URL. Cada modulo lo normaliza por su cuenta.
        ssl_config, headers_config, ports_config, subdomains_config:
            configuracion por modulo. `None` usa los defaults, calibrados para el
            presupuesto de ~1 minuto por dominio.
        tenant_id, domain_id, scan_id: contexto multi-tenant, se propaga a los
            modulos y al reporte.

    Returns:
        Un `DomainScanReport`. Usa `.to_dict()` o `.to_json()` para la carga util.
    """
    started = datetime.now(timezone.utc)
    monotonic_start = _monotonic_ms()

    runners = (
        _ModuleRunner(
            name=SSL_MODULE,
            run=lambda: scan_ssl_certificate(
                domain,
                config=ssl_config or SSLScanConfig(),
                tenant_id=tenant_id,
                domain_id=domain_id,
                scan_id=scan_id,
            ),
        ),
        _ModuleRunner(
            name=HEADERS_MODULE,
            run=lambda: scan_security_headers(
                domain,
                config=headers_config or HeadersScanConfig(),
                tenant_id=tenant_id,
                domain_id=domain_id,
                scan_id=scan_id,
            ),
        ),
        _ModuleRunner(
            name=PORTS_MODULE,
            run=lambda: scan_ports(
                domain,
                config=ports_config or PortsScanConfig(),
                tenant_id=tenant_id,
                domain_id=domain_id,
                scan_id=scan_id,
            ),
        ),
        _ModuleRunner(
            name=SUBDOMAINS_MODULE,
            run=lambda: scan_subdomains(
                domain,
                config=subdomains_config or SubdomainsScanConfig(),
                tenant_id=tenant_id,
                domain_id=domain_id,
                scan_id=scan_id,
            ),
        ),
    )

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(runners)) as pool:
        outcomes = list(pool.map(_run_module, runners))

    modules = {outcome.module: outcome for outcome in outcomes}
    findings = _sorted_findings(
        [(outcome.module, outcome.findings) for outcome in outcomes]
    )

    conclusive = sum(1 for outcome in outcomes if outcome.is_conclusive)
    score = (
        calculate_security_score([finding for _, finding in findings])
        if coverage_status(len(outcomes), conclusive) != COVERAGE_INCOMPLETE
        else None
    )

    return DomainScanReport(
        domain=domain,
        scanned_at=started,
        duration_ms=_monotonic_ms() - monotonic_start,
        security_score=score,
        modules=modules,
        findings=findings,
        tenant_id=tenant_id,
        domain_id=domain_id,
        scan_id=scan_id,
    )


async def scan_domain_async(
    domain: str,
    **kwargs: Any,
) -> DomainScanReport:
    """Version asincrona de `scan_domain`, para un backend async (FastAPI).

    Los modulos usan `socket`/`ssl` y `httpx.Client`, que son bloqueantes.
    Reescribirlos en async duplicaria su logica sin ganar nada: el paralelismo
    entre modulos ya lo da el pool de hilos. `asyncio.to_thread` ofrece un punto
    de entrada compatible con async sin esa duplicacion, y libera el event loop
    mientras el escaneo corre.
    """
    return await asyncio.to_thread(scan_domain, domain, **kwargs)


def scan_domains(
    domains: Iterable[str],
    *,
    max_workers: int = 8,
    **kwargs: Any,
) -> list[DomainScanReport]:
    """Escanea varios dominios en paralelo preservando el orden de entrada.

    `max_workers` cuenta dominios, no modulos: cada dominio abre su propio pool
    interno, asi que la concurrencia real es `max_workers * numero de modulos`.
    Se deja bajo a proposito para no saturar el resolver DNS ni parecer abusivo.
    """
    targets: Sequence[str] = list(domains)
    if not targets:
        return []

    workers = max(1, min(max_workers, len(targets)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(scan_domain, target, **kwargs) for target in targets
        ]
        return [future.result() for future in futures]


def _monotonic_ms() -> int:
    """Reloj monotono en milisegundos: no retrocede si el reloj del sistema se ajusta."""
    return int(time.monotonic() * 1000)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _score_bar(score: int | None, width: int = 40) -> str:
    if score is None:
        return "[" + "?" * width + "]"
    filled = round(width * score / 100)
    return "[" + "#" * filled + "-" * (width - filled) + "]"


def _format_human(report: DomainScanReport) -> str:
    lines = ["", "=" * 68, f"  {report.domain}", "=" * 68, ""]

    # El Security Score es el foco visual: va primero y solo.
    if report.security_score is None:
        lines.append("  SECURITY SCORE: no disponible")
        if report.modules_conclusive:
            lines.append(
                f"  Analisis incompleto: solo {report.modules_conclusive} de "
                f"{report.modules_total} modulos pudieron medir este dominio."
            )
        else:
            lines.append("  El dominio no pudo ser evaluado por ningun modulo.")
    else:
        lines.append(f"  SECURITY SCORE: {report.security_score} / 100")
        lines.append(f"  {_score_bar(report.security_score)}")
    lines.append("")

    if not report.is_complete:
        lines.append(
            f"  Cobertura parcial: {report.modules_conclusive} de "
            f"{report.modules_total} modulos pudieron evaluar el dominio."
        )
        lines.append("")

    lines.append("  Modulos:")
    for name, outcome in report.modules.items():
        marca = "OK" if outcome.is_conclusive else "??"
        lines.append(
            f"    [{marca}] {name:20} {outcome.status.value:20} "
            f"{outcome.findings_count} hallazgo(s)  {outcome.duration_ms} ms"
        )
    lines.append("")

    counts = report.severity_counts()
    resumen = "  ".join(
        f"{severity.value}: {counts[severity.value]}" for severity in _SEVERITY_ORDER
    )
    lines.append(f"  Resumen: {resumen}")
    lines.append("")

    if report.findings:
        lines.append(f"  Hallazgos ({len(report.findings)}), de mayor a menor gravedad:")
        for module, finding in report.findings:
            penalizacion = finding.severity.penalty
            resta = f"-{penalizacion}" if penalizacion else " 0"
            lines.append(
                f"    {resta:>4}  [{finding.severity.value.upper():8}] {finding.title}"
            )
            lines.append(f"          {module} / {code_value(finding.code)}")
    else:
        lines.append("  Hallazgos: ninguno.")

    lines.append("")
    lines.append(f"  Duracion total: {report.duration_ms} ms")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="orchestrator",
        description="Zonguarn - escaneo completo y Security Score de un dominio.",
    )
    parser.add_argument("domains", nargs="+", help="Dominios o URLs a evaluar.")
    parser.add_argument("--json", action="store_true", help="Emitir JSON en lugar de texto.")
    parser.add_argument(
        "--details",
        action="store_true",
        help="Incluir el resultado completo de cada modulo en el JSON.",
    )
    parser.add_argument("--workers", type=int, default=8, help="Dominios en paralelo.")
    parser.add_argument("--verbose", action="store_true", help="Log de diagnostico en stderr.")
    args = parser.parse_args(argv)

    if args.verbose:
        logging.basicConfig(
            level=logging.INFO,
            format="%(levelname)-8s %(name)s: %(message)s",
            stream=sys.stderr,
        )

    reports = scan_domains(args.domains, max_workers=args.workers)

    if args.json:
        payload = [r.to_dict(include_details=args.details) for r in reports]
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for report in reports:
            print(_format_human(report))

    # Exit 1 si algun dominio evaluado tiene un score por debajo de 70, o si no
    # se pudo evaluar: sirve como puerta en un cron o pipeline de CI.
    problematico = any(
        r.security_score is None or r.security_score < 70 for r in reports
    )
    return 1 if problematico else 0


if __name__ == "__main__":
    sys.exit(main())
