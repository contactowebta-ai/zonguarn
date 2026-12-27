"""
Zonguarn - siembra de datos de prueba para verificar el Bloque C en la UI.

Inyecta en Firestore, para un `uid` concreto:

1. `users/{uid}` con plan Agencia activo (`plan`, `subscriptionStatus`, `paidAt`).
2. Dos clientes en `users/{uid}/clients` para el `<select>` del modal
   "Nuevo dominio".
3. Un dominio de prueba con dos escaneos en `scans/`:
   - Escaneo A: 2 critical + 1 high, **sin** `ai_remediation_md` (botón Gemini).
   - Escaneo B: hallazgos **con** `ai_remediation_md` (Markdown directo, sin botón).

El panel muestra el escaneo más reciente de `scans/` (A, más nuevo), tanto en
la carga inicial como al pulsar el dominio. `escaneos/{uid}` es el documento
legado, con una copia del escaneo B: el panel solo lo lee si no hay historial.
Para ver el Markdown cacheado, borre `scans/seed-scan-a` y recargue.

Uso
---
    python scripts/seed_ui_test.py <uid>

    python scripts/seed_ui_test.py <uid> --dry-run
    python scripts/seed_ui_test.py <uid> --clean [--dry-run]

`--clean` elimina solo `clients/seed-acme`, `clients/seed-norte` y
`domains/seed-ui.example.com` con todos sus `scans`. No revierte el plan de
`users/{uid}` ni borra `escaneos/{uid}`: la siembra los sobrescribe y el
script no guarda su valor anterior.

Credenciales: las mismas que el backend (`FIREBASE_SERVICE_ACCOUNT_JSON` o
`GOOGLE_APPLICATION_CREDENTIALS`). Si el entorno o el proyecto de Firebase
apuntan a producción, el script pide confirmación explícita (y/n) **antes**
de escribir o eliminar nada.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, TextIO

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from stripe_billing import init_firebase_admin  # noqa: E402

logger = logging.getLogger("zonguarn.seed")

UID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
SEED_DOMAIN = "seed-ui.example.com"
SCAN_A_ID = "seed-scan-a"
SCAN_B_ID = "seed-scan-b"
CLIENT_ACME_ID = "seed-acme"
CLIENT_NORTE_ID = "seed-norte"

DELETE_BATCH_SIZE = 400
"""Firestore admite 500 operaciones por lote; se deja margen."""

PRODUCTION_PROJECT_IDS = frozenset({"zonguarn"})
PRODUCTION_ENV_KEYS = (
    "ZONGUARN_ENV",
    "ZONGUARN_FIREBASE_ENV",
    "FIREBASE_ENV",
    "ENVIRONMENT",
    "APP_ENV",
    "ENV",
)
PRODUCTION_ENV_VALUES = frozenset({"prod", "production", "live"})
PROJECT_ENV_KEYS = (
    "FIREBASE_PROJECT_ID",
    "GCLOUD_PROJECT",
    "GOOGLE_CLOUD_PROJECT",
)
PRODUCTION_NAME_TOKENS = frozenset({"prod", "production", "live"})
AFFIRMATIVE = frozenset({"y", "yes", "s", "si", "sí"})

CACHED_PLAN_MD = """\
# Plan de Acción Ejecutivo y Técnico
## Resumen ejecutivo
El certificado TLS de seed-ui.example.com caducó. Hay que renovarlo para que
el navegador deje de advertir a clientes y proveedores.
## SSL_CERT_EXPIRED — Certificado TLS caducado
**Prioridad:** Crítica
### Acción ejecutiva
Aprobar la renovación del certificado con el proveedor actual.
### Pasos técnicos
1. Emitir un certificado nuevo para seed-ui.example.com.
2. Instalarlo en el balanceador o el origen HTTPS.
3. Recargar la configuración y comprobar la cadena completa.
### Verificación
Abrir el sitio sin aviso de certificado y confirmar la fecha de caducidad.
"""


@dataclass(frozen=True)
class ProductionSignal:
    """Por qué este destino se trata como producción."""

    reason: str
    project_id: str


@dataclass(frozen=True)
class SeedReport:
    uid: str
    domain: str
    client_ids: tuple[str, ...]
    scan_a: str
    scan_b: str
    project_id: str


def parse_uid(raw: str) -> str:
    uid = str(raw or "").strip()
    if not UID_PATTERN.fullmatch(uid):
        raise argparse.ArgumentTypeError(
            "uid inválido: use el identificador de Firebase Auth (letras, dígitos, _ o -)."
        )
    return uid


def project_id_from_service_account(raw: str) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return ""
    if not isinstance(data, dict):
        return ""
    return str(data.get("project_id") or "").strip()


def project_id_from_credentials_file(path: str) -> str:
    candidate = Path(path)
    if not candidate.is_file():
        return ""
    try:
        return project_id_from_service_account(candidate.read_text(encoding="utf-8"))
    except OSError:
        return ""


def project_id_from_environ(environ: Mapping[str, str]) -> str:
    for key in PROJECT_ENV_KEYS:
        value = str(environ.get(key) or "").strip()
        if value:
            return value
    from_json = project_id_from_service_account(environ.get("FIREBASE_SERVICE_ACCOUNT_JSON", ""))
    if from_json:
        return from_json
    return project_id_from_credentials_file(environ.get("GOOGLE_APPLICATION_CREDENTIALS", ""))


def project_id_from_app(app: Any | None) -> str:
    if app is None:
        return ""
    for attr in ("project_id", "projectId"):
        value = getattr(app, attr, None)
        if value:
            return str(value).strip()
    options = getattr(app, "options", None) or {}
    if isinstance(options, dict):
        for key in ("projectId", "project_id"):
            value = options.get(key)
            if value:
                return str(value).strip()
    return ""


def env_signals_production(environ: Mapping[str, str]) -> str:
    """Clave=valor que marca producción, o cadena vacía."""
    for key in PRODUCTION_ENV_KEYS:
        value = str(environ.get(key) or "").strip().lower()
        if value in PRODUCTION_ENV_VALUES:
            return f"{key}={value}"
    return ""


def project_looks_like_production(project_id: str) -> bool:
    pid = str(project_id or "").strip().lower()
    if not pid:
        return False
    if pid in PRODUCTION_PROJECT_IDS:
        return True
    tokens = {part for part in pid.replace("_", "-").split("-") if part}
    return bool(tokens & PRODUCTION_NAME_TOKENS)


def detect_production(
    environ: Mapping[str, str],
    *,
    project_id: str = "",
) -> ProductionSignal | None:
    env_reason = env_signals_production(environ)
    if env_reason:
        return ProductionSignal(reason=env_reason, project_id=project_id)
    if project_looks_like_production(project_id):
        return ProductionSignal(
            reason=f"proyecto Firebase «{project_id}»",
            project_id=project_id,
        )
    return None


def confirm_production(
    signal: ProductionSignal,
    *,
    action: str = "escribirá",
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> bool:
    """Pide y/n. Sin TTY no escribe: aborta en lugar de colgarse."""
    out = stdout or sys.stdout
    inp = stdin or sys.stdin
    print(
        f"Este script {action} datos de prueba en {signal.reason}, "
        "que parece PRODUCCIÓN.",
        file=out,
    )
    if not hasattr(inp, "isatty") or not inp.isatty():
        print("Abortado: no hay consola interactiva para confirmar.", file=out)
        return False
    print("¿Continuar? [y/n]: ", end="", file=out, flush=True)
    try:
        answer = (inp.readline() or "").strip().lower()
    except EOFError:
        return False
    return answer in AFFIRMATIVE


def _finding(
    *,
    module: str,
    code: str,
    severity: str,
    title: str,
    owasp: str,
) -> dict[str, Any]:
    return {
        "module": module,
        "code": code,
        "severity": severity,
        "title": title,
        "evidence": {"observed": True, "seed": True},
        "owasp_reference": owasp,
    }


def _scan_document(
    *,
    uid: str,
    domain: str,
    scan_id: str,
    scanned_at: datetime,
    findings: list[dict[str, Any]],
    security_score: int,
    max_severity: str,
    markdown: str | None,
) -> dict[str, Any]:
    summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0}
    for item in findings:
        severity = str(item.get("severity") or "info")
        if severity in summary:
            summary[severity] += 1
        summary["total"] += 1
    document: dict[str, Any] = {
        "uid": uid,
        "domain": domain,
        "scan_id": scan_id,
        "scanned_at": scanned_at.isoformat(),
        "duration_ms": 8_000,
        "security_score": security_score,
        "score_available": True,
        "max_severity": max_severity,
        "coverage": {
            "modules_total": 4,
            "modules_conclusive": 4,
            "is_complete": True,
        },
        "findings_summary": summary,
        "findings": findings,
        "recordedBy": "api",
        "source": "seed-ui-test",
        "createdAt": scanned_at,
        "updatedAt": scanned_at,
    }
    if markdown is not None:
        document["ai_remediation_md"] = markdown
    return document


def build_seed(uid: str, *, now: datetime) -> dict[str, dict[str, Any]]:
    """Mapa path → documento. Puro: no toca la red."""
    scan_b_at = now - timedelta(days=2)
    scan_a_at = now - timedelta(hours=1)
    findings_a = [
        _finding(
            module="ssl_tls",
            code="SSL_CERT_EXPIRED",
            severity="critical",
            title="Certificado TLS caducado",
            owasp="OWASP ASVS 9.2.1",
        ),
        _finding(
            module="ports",
            code="PORT_RDP_OPEN",
            severity="critical",
            title="RDP expuesto a Internet",
            owasp="OWASP ASVS 12.3.1",
        ),
        _finding(
            module="security_headers",
            code="HDR_HSTS_MISSING",
            severity="high",
            title="Falta el encabezado HSTS",
            owasp="OWASP ASVS 14.4.5",
        ),
    ]
    findings_b = [
        _finding(
            module="ssl_tls",
            code="SSL_CERT_EXPIRED",
            severity="critical",
            title="Certificado TLS caducado",
            owasp="OWASP ASVS 9.2.1",
        )
    ]
    scan_a = _scan_document(
        uid=uid,
        domain=SEED_DOMAIN,
        scan_id=SCAN_A_ID,
        scanned_at=scan_a_at,
        findings=findings_a,
        security_score=25,
        max_severity="critical",
        markdown=None,
    )
    scan_b = _scan_document(
        uid=uid,
        domain=SEED_DOMAIN,
        scan_id=SCAN_B_ID,
        scanned_at=scan_b_at,
        findings=findings_b,
        security_score=70,
        max_severity="critical",
        markdown=CACHED_PLAN_MD,
    )
    clients = {
        f"users/{uid}/clients/{CLIENT_ACME_ID}": {
            "name": "Acme Industrial",
            "email": "it@acme.test",
            "company": "Acme SA de CV",
            "createdAt": now,
            "updatedAt": now,
        },
        f"users/{uid}/clients/{CLIENT_NORTE_ID}": {
            "name": "Clínica Norte",
            "email": "seguridad@norte.test",
            "company": "Clínica Norte",
            "createdAt": now,
            "updatedAt": now,
        },
    }
    domain_doc = {
        "domain": SEED_DOMAIN,
        "clientId": CLIENT_ACME_ID,
        "scanCount": 2,
        "lastScanId": SCAN_A_ID,
        "lastScore": scan_a["security_score"],
        "lastScoreAvailable": True,
        "lastMaxSeverity": scan_a["max_severity"],
        "lastFindingsSummary": scan_a["findings_summary"],
        "lastScanAt": scan_a_at,
        "createdAt": now,
        "updatedAt": now,
        "createdBy": "seed-ui-test",
    }
    return {
        f"users/{uid}": {
            "plan": "agencia",
            "subscriptionStatus": "active",
            "paidAt": now,
            "updatedAt": now,
        },
        **clients,
        f"users/{uid}/domains/{SEED_DOMAIN}": domain_doc,
        f"users/{uid}/domains/{SEED_DOMAIN}/scans/{SCAN_A_ID}": scan_a,
        f"users/{uid}/domains/{SEED_DOMAIN}/scans/{SCAN_B_ID}": scan_b,
        f"escaneos/{uid}": scan_b,
    }


def apply_seed(db: Any, uid: str, *, now: datetime) -> None:
    documents = build_seed(uid, now=now)
    batch = db.batch()
    for path, data in documents.items():
        ref = _ref_for(db, path)
        batch.set(ref, data, merge=True)
    batch.commit()


def _ref_for(db: Any, path: str) -> Any:
    parts = path.split("/")
    ref: Any = db
    for i, part in enumerate(parts):
        if i % 2 == 0:
            ref = ref.collection(part)
        else:
            ref = ref.document(part)
    return ref


def find_seed_refs(db: Any, uid: str) -> list[Any]:
    """Referencias `seed-*` que existen en la cuenta. Solo lee.

    Los `scans` se enumeran en lugar de asumir los dos ids sembrados: re-escanear
    el dominio de prueba desde el panel añade otros, y Firestore no borra las
    subcolecciones al eliminar el documento padre. Van primero para que una
    limpieza interrumpida se pueda repetir.
    """
    user = f"users/{uid}"
    domain_ref = _ref_for(db, f"{user}/domains/{SEED_DOMAIN}")
    refs = list(domain_ref.collection("scans").list_documents())
    parents = (
        domain_ref,
        _ref_for(db, f"{user}/clients/{CLIENT_ACME_ID}"),
        _ref_for(db, f"{user}/clients/{CLIENT_NORTE_ID}"),
    )
    refs.extend(ref for ref in parents if ref.get().exists)
    return refs


def delete_refs(db: Any, refs: list[Any]) -> None:
    for start in range(0, len(refs), DELETE_BATCH_SIZE):
        batch = db.batch()
        for ref in refs[start : start + DELETE_BATCH_SIZE]:
            batch.delete(ref)
        batch.commit()


def _run_clean(
    db: Any,
    uid: str,
    *,
    dry_run: bool,
    signal: ProductionSignal | None,
    stdin: TextIO | None,
    stdout: TextIO | None,
) -> int:
    """Flujo de `--clean`. Devuelve el código de salida."""
    out = stdout or sys.stdout
    prefix = "[DRY-RUN] " if dry_run else ""
    try:
        refs = find_seed_refs(db, uid)
    except Exception as exc:
        logger.error("No se pudieron buscar los documentos de prueba: %s", exc)
        return 2
    if not refs:
        print(f"{prefix}No hay documentos de prueba que eliminar en uid={uid}.", file=out)
        return 0

    print(f"{prefix}Documentos de prueba a eliminar ({len(refs)}):", file=out)
    for ref in refs:
        print(f"{prefix}  {ref.path}", file=out)
    if dry_run:
        print("[DRY-RUN] No se eliminó nada.", file=out)
        return 0

    if signal and not confirm_production(signal, action="eliminará", stdin=stdin, stdout=stdout):
        print("Abortado: no se eliminó nada.", file=out)
        return 1
    try:
        delete_refs(db, refs)
    except Exception as exc:
        logger.error("No se pudo completar la limpieza: %s", exc)
        return 2
    print("Limpieza confirmada en Firestore.", file=out)
    print(f"Sin cambios: el plan de users/{uid} y escaneos/{uid}.", file=out)
    return 0


def _print_report(report: SeedReport, *, dry_run: bool) -> None:
    prefix = "[DRY-RUN] " if dry_run else ""
    print(f"{prefix}Semilla Bloque C lista para uid={report.uid}")
    print(f"{prefix}  proyecto:     {report.project_id or '(sin identificar)'}")
    print(f"{prefix}  plan:         agencia / active")
    print(f"{prefix}  clientes:     {', '.join(report.client_ids)}")
    print(f"{prefix}  dominio:      {report.domain}")
    print(f"{prefix}  escaneo A:    {report.scan_a}  (sin plan IA → botón Gemini)")
    print(f"{prefix}  escaneo B:    {report.scan_b}  (Markdown cacheado, sin botón)")
    print()
    print(f"{prefix}Cómo verificarlo en dashboard.html:")
    print(f"{prefix}  1. Recarga el panel: carga inicial = escaneo A (aparece el botón).")
    print(f"{prefix}  2. Borra scans/{report.scan_a} y recarga: escaneo B (plan renderizado).")
    print(f"{prefix}  3. Añadir dominio: el selector de Cliente lista Acme y Clínica Norte.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Siembra datos de prueba del Bloque C (plan Agencia, CRM y escaneos IA).",
    )
    parser.add_argument("uid", type=parse_uid, help="UID de Firebase Auth del usuario de prueba.")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Muestra lo que se escribiría o eliminaría sin modificar Firestore.",
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="Elimina solo los documentos seed-* de la cuenta, sin sembrar nada.",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Log detallado.")
    return parser


def main(
    argv: list[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )
    env = environ if environ is not None else os.environ

    try:
        db = init_firebase_admin()
    except Exception as exc:
        logger.error("No se pudo inicializar Firebase Admin: %s", exc)
        return 2

    project_id = (
        str(getattr(db, "project", "") or "").strip()
        or project_id_from_app(getattr(db, "_app", None))
        or project_id_from_environ(env)
    )
    if not project_id:
        try:
            from firebase_admin import get_app

            project_id = project_id_from_app(get_app()) or project_id
        except Exception:
            pass

    signal = detect_production(env, project_id=project_id)
    if args.clean:
        return _run_clean(
            db, args.uid, dry_run=args.dry_run, signal=signal, stdin=stdin, stdout=stdout
        )

    report = SeedReport(
        uid=args.uid,
        domain=SEED_DOMAIN,
        client_ids=(CLIENT_ACME_ID, CLIENT_NORTE_ID),
        scan_a=SCAN_A_ID,
        scan_b=SCAN_B_ID,
        project_id=project_id,
    )
    _print_report(report, dry_run=args.dry_run)

    if args.dry_run:
        print("[DRY-RUN] No se escribió nada. Ejecute sin --dry-run para aplicar.")
        return 0

    if signal and not confirm_production(signal, stdin=stdin, stdout=stdout):
        print("Abortado: no se escribió nada.", file=stdout or sys.stdout)
        return 1

    try:
        apply_seed(db, args.uid, now=datetime.now(timezone.utc))
    except Exception as exc:
        logger.error("No se pudo escribir la semilla: %s", exc)
        return 2
    print("Escritura confirmada en Firestore.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
