"""
Zonguarn - migracion de perfiles heredados: "starter" sin pago -> "free".

Contexto
--------
Hasta la Etapa 3, `ensureUserProfile()` creaba toda cuenta nueva con
`plan: "starter"`. Ahora "starter" es un plan de pago unico que solo asigna el
webhook de Stripe, y las altas nacen como "free". Los perfiles antiguos que
nunca pagaron siguen diciendo "starter" y, aunque el backend ya les niega la
IA y el PDF (no tienen evidencia de cobro), el dashboard les muestra un plan
que no tienen. Este script corrige ese dato.

Criterio (el mismo que aplica `main._plan_grants_access` y
`stripe_billing._has_paid_one_time_plan`): un usuario con `plan == "starter"`
SE CONSERVA si cumple cualquiera de estas condiciones, y se migra a "free" en
caso contrario.

    1. Tiene `paidAt` en su documento (lo escribe el webhook al cobrar).
    2. Su `subscriptionStatus` es "active" o "trialing".
    3. Existe un pago confirmado en `customers/{uid}/payments` con
       `plan == "starter"` y `status == "paid"`.

Uso
---
    # Previsualizar sin escribir nada:
    python scripts/migrate_legacy_users.py --dry-run

    # Aplicar:
    python scripts/migrate_legacy_users.py

Credenciales: las mismas que el backend (`FIREBASE_SERVICE_ACCOUNT_JSON` o
`GOOGLE_APPLICATION_CREDENTIALS`; en su defecto, Application Default
Credentials). El script es idempotente: una segunda ejecucion no encuentra
nada que migrar.
"""

from __future__ import annotations

import argparse
import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

# El script vive en scripts/, pero reutiliza la inicializacion de Firebase y
# las constantes de plan del backend para no duplicar criterios.
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from stripe_billing import (  # noqa: E402  (import tras ajustar sys.path)
    ACTIVE_SUBSCRIPTION_STATUSES,
    FREE_PLAN,
    ONE_TIME_PLAN,
    init_firebase_admin,
)

logger = logging.getLogger("zonguarn.migrate")

LEGACY_PLAN = ONE_TIME_PLAN
"""Plan que las altas antiguas recibian por defecto sin haber pagado."""

BATCH_SIZE = 400
"""Firestore admite 500 operaciones por lote; se deja margen."""


@dataclass(frozen=True)
class Decision:
    """Veredicto por usuario. `migrate=False` siempre lleva el motivo."""

    uid: str
    email: str | None
    migrate: bool
    reason: str


# ---------------------------------------------------------------------------
# Criterio (puro, sin red): facil de probar y de leer
# ---------------------------------------------------------------------------


def has_payment_evidence(data: dict[str, Any]) -> str | None:
    """Motivo para conservar el plan segun el propio documento, o None."""
    if data.get("paidAt"):
        return "tiene paidAt"
    status = str(data.get("subscriptionStatus") or "").strip().lower()
    if status in ACTIVE_SUBSCRIPTION_STATUSES:
        return f"subscriptionStatus={status}"
    return None


def decide(
    uid: str,
    data: dict[str, Any],
    has_confirmed_payment: Callable[[str], bool],
) -> Decision:
    """Decide si `users/{uid}` debe pasar de starter a free.

    `has_confirmed_payment` se consulta solo si el documento no basta: es la
    comprobacion cara (otra lectura) y la mayoria de casos se resuelve antes.
    """
    email = data.get("email")
    plan = str(data.get("plan") or "").strip().lower()
    if plan != LEGACY_PLAN:
        return Decision(uid, email, False, f"plan={plan or 'vacío'}, no es {LEGACY_PLAN}")

    reason = has_payment_evidence(data)
    if reason:
        return Decision(uid, email, False, reason)

    if has_confirmed_payment(uid):
        return Decision(uid, email, False, "pago starter confirmado en customers/payments")

    return Decision(uid, email, True, "starter sin paidAt, sin suscripción activa ni pago")


# ---------------------------------------------------------------------------
# Acceso a Firestore
# ---------------------------------------------------------------------------


def has_confirmed_starter_payment(db: Any, uid: str) -> bool:
    """True si hay un pago Starter cobrado en `customers/{uid}/payments`."""
    try:
        matches = (
            db.collection("customers")
            .document(uid)
            .collection("payments")
            .where("plan", "==", ONE_TIME_PLAN)
            .where("status", "==", "paid")
            .limit(1)
            .get()
        )
    except Exception as exc:
        # Ante la duda se CONSERVA el plan: migrar es irreversible para el
        # usuario (perderia IA/PDF) y se puede reintentar despues.
        logger.warning("No se pudo leer pagos de %s, se conserva: %s", uid, exc)
        return True
    return bool(matches)


def iter_legacy_users(db: Any) -> Iterator[tuple[str, dict[str, Any]]]:
    """Recorre `users` con plan starter. Stream: no carga todo en memoria."""
    query = db.collection("users").where("plan", "==", LEGACY_PLAN)
    for snap in query.stream():
        yield snap.id, snap.to_dict() or {}


def plan_migration(db: Any) -> list[Decision]:
    """Evalua a todos los candidatos sin escribir nada."""
    return [
        decide(uid, data, lambda u: has_confirmed_starter_payment(db, u))
        for uid, data in iter_legacy_users(db)
    ]


def apply_migration(db: Any, decisions: Iterable[Decision]) -> int:
    """Escribe `plan: free` en lotes. Devuelve cuantos documentos se tocaron."""
    from firebase_admin import firestore

    to_migrate = [d for d in decisions if d.migrate]
    users = db.collection("users")
    written = 0

    for start in range(0, len(to_migrate), BATCH_SIZE):
        chunk = to_migrate[start : start + BATCH_SIZE]
        batch = db.batch()
        for decision in chunk:
            batch.update(
                users.document(decision.uid),
                {
                    "plan": FREE_PLAN,
                    # Trazabilidad: permite auditar o revertir caso por caso.
                    "legacyPlan": LEGACY_PLAN,
                    "migratedAt": firestore.SERVER_TIMESTAMP,
                    "updatedAt": firestore.SERVER_TIMESTAMP,
                },
            )
        batch.commit()
        written += len(chunk)
        logger.info("Lote confirmado: %d documentos (%d acumulados)", len(chunk), written)

    return written


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _print_report(decisions: list[Decision], *, dry_run: bool) -> None:
    prefix = "[DRY-RUN] " if dry_run else ""
    migrate = [d for d in decisions if d.migrate]
    keep = [d for d in decisions if not d.migrate]

    print(f"\n{prefix}Usuarios con plan '{LEGACY_PLAN}' evaluados: {len(decisions)}")
    print(f"{prefix}  -> migrar a '{FREE_PLAN}': {len(migrate)}")
    print(f"{prefix}  -> conservar:        {len(keep)}\n")

    if migrate:
        print(f"{prefix}MIGRAR")
        for d in migrate:
            print(f"{prefix}  {d.uid:<30} {d.email or '-':<36} {d.reason}")
        print()
    if keep:
        print(f"{prefix}CONSERVAR")
        for d in keep:
            print(f"{prefix}  {d.uid:<30} {d.email or '-':<36} {d.reason}")
        print()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=f"Migra usuarios '{LEGACY_PLAN}' sin pago confirmado a '{FREE_PLAN}'.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Lista los cambios que se harían sin escribir en Firestore.",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="Log detallado."
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )

    try:
        db = init_firebase_admin()
    except Exception as exc:
        logger.error("No se pudo inicializar Firebase Admin: %s", exc)
        return 2

    decisions = plan_migration(db)
    _print_report(decisions, dry_run=args.dry_run)

    if args.dry_run:
        print("[DRY-RUN] No se escribió nada. Ejecute sin --dry-run para aplicar.")
        return 0

    written = apply_migration(db, decisions)
    print(f"Migración aplicada: {written} documento(s) actualizados a '{FREE_PLAN}'.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
