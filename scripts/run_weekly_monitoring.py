"""
Zonguarn - worker de monitoreo semanal y alertas de regresión.

Pensado para un Cron Job (p. ej. Render Cron, `0 6 * * *`). En cada ejecución:

1. Lista los usuarios `business`/`agencia` con suscripción vigente, usando el
   mismo criterio que la API (`stripe_billing.plan_grants_access`).
2. Recorre sus dominios respetando la cuota del plan: si la cuenta excede su
   límite (p. ej. bajó de Agencia a Business), se monitorean solo los dominios
   más antiguos que caben en ella.
3. Re-escanea los dominios cuyo `lastScanAt` tiene `--interval-days` o más.
4. Lee el escaneo anterior, registra el nuevo con `recordedBy: "scheduler"` y
   compara ambos.
5. Si hay regresión (score -5 o más, o nuevos `finding_code` critical/high),
   envía una alerta por correo al titular de la cuenta.

Un fallo en un dominio o un usuario se registra y la ejecución continúa con el
siguiente. Los escaneos son secuenciales: con ~1 minuto por dominio, el
presupuesto de cada ejecución crece linealmente con los dominios vencidos, y
ejecutar el cron a diario reparte la carga semanal.

Uso
---
    # Ver qué dominios se re-escanearían, sin escanear, escribir ni enviar nada:
    python scripts/run_weekly_monitoring.py --dry-run

    # Ejecución real con intervalo por defecto (7 días):
    python scripts/run_weekly_monitoring.py

    python scripts/run_weekly_monitoring.py --interval-days 3

`--dry-run` solo lee la lista de usuarios y dominios de Firestore: no ejecuta
escaneos de red contra los dominios, no escribe en Firestore y no abre
conexiones SMTP. Cada dominio vencido se reporta en el log.

Códigos de salida: 0 sin errores, 1 si algún dominio falló, 2 si no se pudo
inicializar Firebase.
"""

from __future__ import annotations

import argparse
import logging
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core_types import normalize_domain  # noqa: E402  (import tras ajustar sys.path)
from domain_registry import (  # noqa: E402
    RESCAN_PLANS,
    domain_limit_for,
    get_latest_scan,
    normalize_plan,
    record_scan,
)
from email_alerts import (  # noqa: E402
    AlertFinding,
    EmailConfigError,
    RegressionAlert,
    SmtpSettings,
    send_alert,
)
from orchestrator import scan_domain  # noqa: E402
from stripe_billing import init_firebase_admin, plan_grants_access  # noqa: E402

logger = logging.getLogger("zonguarn.monitoring")

DEFAULT_INTERVAL_DAYS = 7
MONITORED_PLANS = RESCAN_PLANS
"""Solo los planes con re-escaneo incluyen monitoreo continuo."""

SCORE_DROP_THRESHOLD = 5
ALERT_SEVERITIES = frozenset({"critical", "high"})
RECORDED_BY = "scheduler"

_FAR_FUTURE = datetime(9999, 1, 1, tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Criterios puros (sin red)
# ---------------------------------------------------------------------------


def to_utc_datetime(value: Any) -> datetime | None:
    """Normaliza un Timestamp de Firestore, datetime o ISO 8601 a UTC aware."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return None


def is_due(domain_data: dict[str, Any], *, now: datetime, interval_days: int) -> bool:
    """True si `lastScanAt` tiene `interval_days` o más. Sin fecha, se escanea."""
    last = to_utc_datetime(domain_data.get("lastScanAt"))
    if last is None:
        return True
    return now - last >= timedelta(days=interval_days)


def _score(scan: dict[str, Any]) -> int | None:
    value = scan.get("security_score")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return int(value)


def _finding_code(finding: dict[str, Any]) -> str:
    return str(finding.get("code") or finding.get("finding_code") or "").strip()


def _is_complete(scan: dict[str, Any]) -> bool:
    coverage = scan.get("coverage")
    return isinstance(coverage, dict) and bool(coverage.get("is_complete"))


def _conclusive_modules(scan: dict[str, Any]) -> set[str] | None:
    """Módulos concluyentes del escaneo, o None si el documento no lo detalla.

    El historial guarda el resumen en `module_status`; un reporte recién
    salido del motor lo trae en `modules`.
    """
    modules = scan.get("module_status") or scan.get("modules")
    if not isinstance(modules, dict) or not modules:
        return None
    return {
        str(name)
        for name, outcome in modules.items()
        if isinstance(outcome, dict) and outcome.get("is_conclusive")
    }


def _comparable_modules(previous: dict[str, Any]) -> set[str] | None:
    """Módulos cuya ausencia de hallazgos en `previous` es evidencia real.

    None significa "todos": el escaneo anterior fue completo. Si fue parcial y
    no detalla sus módulos, no hay ninguno comparable.
    """
    modules = _conclusive_modules(previous)
    if modules is not None:
        return modules
    return None if _is_complete(previous) else set()


def _same_coverage(previous: dict[str, Any], current: dict[str, Any]) -> bool:
    """El score solo es comparable si ambos escaneos midieron lo mismo."""
    if _is_complete(previous) and _is_complete(current):
        return True
    before, after = _conclusive_modules(previous), _conclusive_modules(current)
    return bool(before) and before == after


def detect_regression(
    domain: str,
    previous: dict[str, Any] | None,
    current: dict[str, Any],
) -> RegressionAlert | None:
    """Compara el escaneo fresco con el anterior. None si no hay regresión.

    Reglas (deterministas, sin IA):

    - El `security_score` cayó `SCORE_DROP_THRESHOLD` puntos o más. Solo se
      evalúa si ambos escaneos tienen score y la misma cobertura: una caída
      causada por un módulo que la vez anterior no midió no es una regresión.
    - Aparece un `finding_code` critical/high que no estaba en el escaneo
      anterior, siempre que su módulo fuera concluyente entonces. Si no lo fue,
      que el hallazgo faltara no prueba que sea nuevo.

    Sin escaneo anterior no hay línea base y nunca se alerta.
    """
    if not previous:
        return None

    previous_score, current_score = _score(previous), _score(current)
    score_dropped = False
    if previous_score is not None and current_score is not None:
        if _same_coverage(previous, current):
            score_dropped = current_score - previous_score <= -SCORE_DROP_THRESHOLD
        else:
            logger.info("%s: cobertura distinta entre escaneos, el score no se compara", domain)

    previous_codes = {
        _finding_code(item) for item in previous.get("findings") or [] if isinstance(item, dict)
    }
    comparable = _comparable_modules(previous)
    new_findings: list[AlertFinding] = []
    seen: set[str] = set()
    for item in current.get("findings") or []:
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity") or "").strip().lower()
        code = _finding_code(item)
        module = str(item.get("module") or "")
        if severity not in ALERT_SEVERITIES or not code or code in previous_codes or code in seen:
            continue
        if comparable is not None and module not in comparable:
            logger.info(
                "%s: %s no se trata como nuevo (módulo %s no concluyente antes)",
                domain,
                code,
                module or "?",
            )
            continue
        seen.add(code)
        new_findings.append(
            AlertFinding(
                code=code,
                severity=severity,
                title=str(item.get("title") or code),
                module=module,
            )
        )

    if not score_dropped and not new_findings:
        return None
    return RegressionAlert(
        domain=domain,
        previous_score=previous_score,
        current_score=current_score,
        score_dropped=score_dropped,
        new_findings=tuple(new_findings),
        previous_scanned_at=str(previous.get("scanned_at") or ""),
        current_scanned_at=str(current.get("scanned_at") or ""),
    )


# ---------------------------------------------------------------------------
# Acceso a Firestore (solo lecturas; las escrituras pasan por record_scan)
# ---------------------------------------------------------------------------


def iter_monitored_users(db: Any) -> Iterator[tuple[str, dict[str, Any]]]:
    """Usuarios business/agencia con suscripción vigente. Stream, sin cargar todo."""
    query = db.collection("users").where("plan", "in", sorted(MONITORED_PLANS))
    for snapshot in query.stream():
        profile = snapshot.to_dict() or {}
        if plan_grants_access(profile):
            yield str(snapshot.id), profile
        else:
            logger.info(
                "uid=%s omitido: plan=%s subscriptionStatus=%s",
                snapshot.id,
                profile.get("plan"),
                profile.get("subscriptionStatus"),
            )


def select_domains(
    db: Any, uid: str, plan: str
) -> tuple[list[tuple[str, dict[str, Any]]], int]:
    """Dominios monitoreables dentro de la cuota, del más antiguo al más nuevo.

    Returns:
        `(seleccionados, omitidos_por_cuota)`.
    """
    snapshots = db.collection("users").document(uid).collection("domains").stream()
    domains = [(str(snap.id), snap.to_dict() or {}) for snap in snapshots]
    domains.sort(
        key=lambda pair: (to_utc_datetime(pair[1].get("createdAt")) or _FAR_FUTURE, pair[0])
    )
    limit = domain_limit_for(plan)
    return domains[:limit], max(0, len(domains) - limit)


# ---------------------------------------------------------------------------
# Ejecución
# ---------------------------------------------------------------------------


@dataclass
class RunSummary:
    dry_run: bool
    users: int = 0
    domains_checked: int = 0
    domains_over_quota: int = 0
    scans: int = 0
    recorded: int = 0
    regressions: int = 0
    alerts_sent: int = 0
    errors: int = 0

    def log(self) -> None:
        prefix = "[DRY-RUN] " if self.dry_run else ""
        logger.info(
            "%sResumen: usuarios=%d dominios=%d fuera_de_cuota=%d escaneos=%d "
            "registrados=%d regresiones=%d alertas=%d errores=%d",
            prefix,
            self.users,
            self.domains_checked,
            self.domains_over_quota,
            self.scans,
            self.recorded,
            self.regressions,
            self.alerts_sent,
            self.errors,
        )


class MonitoringRun:
    """Una pasada del worker. Los colaboradores externos son inyectables."""

    def __init__(
        self,
        db: Any,
        *,
        interval_days: int = DEFAULT_INTERVAL_DAYS,
        dry_run: bool = False,
        now: datetime | None = None,
        scanner: Callable[..., Any] | None = None,
        notifier: Callable[..., None] | None = None,
    ) -> None:
        self.db = db
        self.interval_days = interval_days
        self.dry_run = dry_run
        self.now = now or datetime.now(timezone.utc)
        self.scanner = scanner or scan_domain
        self.notifier = notifier or send_alert
        self.summary = RunSummary(dry_run=dry_run)
        self._smtp: SmtpSettings | None = None
        self._smtp_error: str | None = None

    def run(self) -> RunSummary:
        try:
            users = iter_monitored_users(self.db)
            for uid, profile in users:
                self.summary.users += 1
                try:
                    self._process_user(uid, profile)
                except Exception as exc:
                    self.summary.errors += 1
                    logger.error("uid=%s: fallo procesando la cuenta: %s", uid, exc, exc_info=True)
        except Exception as exc:
            self.summary.errors += 1
            logger.error("No se pudo listar usuarios a monitorear: %s", exc, exc_info=True)
        self.summary.log()
        return self.summary

    def _process_user(self, uid: str, profile: dict[str, Any]) -> None:
        plan = normalize_plan(profile.get("plan"))
        domains, over_quota = select_domains(self.db, uid, plan)
        if over_quota:
            self.summary.domains_over_quota += over_quota
            logger.warning(
                "uid=%s excede la cuota de %s: %d dominio(s) sin monitorear",
                uid,
                plan,
                over_quota,
            )
        for domain_id, domain_data in domains:
            self.summary.domains_checked += 1
            try:
                self._process_domain(uid, profile, domain_id, domain_data)
            except Exception as exc:
                self.summary.errors += 1
                logger.error("uid=%s dominio=%s: %s", uid, domain_id, exc, exc_info=True)

    def _process_domain(
        self,
        uid: str,
        profile: dict[str, Any],
        domain_id: str,
        domain_data: dict[str, Any],
    ) -> None:
        if not is_due(domain_data, now=self.now, interval_days=self.interval_days):
            logger.debug("%s: escaneado hace menos de %d días", domain_id, self.interval_days)
            return
        domain, _ = normalize_domain(str(domain_data.get("domain") or domain_id))

        if self.dry_run:
            logger.info(
                "[DRY-RUN] %s: se re-escanearía (lastScanAt=%s) y se registraría con origen=%s",
                domain,
                domain_data.get("lastScanAt") or "nunca",
                RECORDED_BY,
            )
            self.summary.scans += 1
            return

        # El anterior se lee ANTES de registrar el nuevo: después, "el último"
        # sería el propio escaneo recién guardado.
        previous = self._previous_scan(uid, domain)
        report = self.scanner(domain, tenant_id=uid, domain_id=domain)
        current = report.to_dict()
        self.summary.scans += 1
        alert = detect_regression(domain, previous, current)
        if alert is not None:
            self.summary.regressions += 1

        try:
            record_scan(uid, domain, current, recorded_by=RECORDED_BY)
            self.summary.recorded += 1
        except Exception as exc:
            # La alerta se envía igualmente: el escaneo es real aunque el
            # historial no se haya podido guardar.
            self.summary.errors += 1
            logger.error("%s: no se pudo registrar el escaneo: %s", domain, exc, exc_info=True)

        if alert is not None:
            self._send(alert, profile)

    def _previous_scan(self, uid: str, domain: str) -> dict[str, Any] | None:
        try:
            return get_latest_scan(uid, domain)
        except Exception as exc:
            logger.warning("%s: no se pudo leer el escaneo anterior: %s", domain, exc)
            return None

    def _smtp_settings(self) -> SmtpSettings | None:
        if self._smtp is None and self._smtp_error is None:
            try:
                self._smtp = SmtpSettings.from_env()
            except EmailConfigError as exc:
                self._smtp_error = str(exc)
                logger.error("Alertas por correo deshabilitadas: %s", exc)
        return self._smtp

    def _send(self, alert: RegressionAlert, profile: dict[str, Any]) -> None:
        recipient = str(profile.get("email") or "").strip()
        if not recipient:
            logger.warning("%s: regresión sin destinatario (perfil sin email)", alert.domain)
            return
        settings = self._smtp_settings()
        if settings is None:
            self.summary.errors += 1
            return
        try:
            self.notifier(alert, recipient, settings=settings)
        except Exception as exc:
            self.summary.errors += 1
            logger.error("%s: no se pudo enviar la alerta: %s", alert.domain, exc, exc_info=True)
            return
        self.summary.alerts_sent += 1
        logger.info("%s: alerta enviada a %s", alert.domain, recipient)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _positive_int(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{raw!r} no es un entero") from None
    if value < 1:
        raise argparse.ArgumentTypeError("debe ser 1 o mayor")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Re-escanea dominios business/agencia y alerta regresiones de seguridad.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Lista los dominios vencidos sin escanear, escribir en Firestore ni enviar correos.",
    )
    parser.add_argument(
        "--interval-days",
        type=_positive_int,
        default=DEFAULT_INTERVAL_DAYS,
        help=f"Antigüedad mínima de lastScanAt para re-escanear (por defecto {DEFAULT_INTERVAL_DAYS}).",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Log detallado.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    try:
        db = init_firebase_admin()
    except Exception as exc:
        logger.error("No se pudo inicializar Firebase Admin: %s", exc)
        return 2

    if args.dry_run:
        logger.info(
            "[DRY-RUN] No se escaneará ningún dominio, no se escribirá en Firestore "
            "ni se enviarán correos."
        )
    summary = MonitoringRun(
        db, interval_days=args.interval_days, dry_run=args.dry_run
    ).run()
    return 1 if summary.errors else 0


if __name__ == "__main__":
    sys.exit(main())
