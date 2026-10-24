"""
Zonguarn V1.0 - domain_registry
===============================

Alta de dominios monitoreados con cuota por plan, aplicada en el servidor.

Hasta ahora el limite de dominios vivia solo en el cliente (`PLAN_DOMAIN_LIMIT`
en permissions.js), y las reglas de Firestore no pueden contar documentos. Este
modulo mueve la decision al backend: la unica forma de crear
`users/{uid}/domains/{domain}` es a traves de `register_domain`, que cuenta los
dominios existentes y crea el nuevo **dentro de una transaccion**, de modo que
dos peticiones simultaneas no puedan colarse por encima del limite.

Lo que el cliente sigue haciendo directamente en Firestore (y las reglas se lo
permiten): leer sus dominios, actualizar el resumen tras cada escaneo y crear
los documentos del historial `scans/{scanId}`.

Fuente de verdad de los limites: `PLAN_DOMAIN_LIMIT` aqui y en permissions.js
deben coincidir. El cliente lo usa para la UX (deshabilitar botones antes de
llamar a la API); el servidor es quien decide.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass
from typing import Any, Callable

from firebase_admin import firestore

from stripe_billing import init_firebase_admin

logger = logging.getLogger("zonguarn.domains")

__all__ = [
    "PLAN_DOMAIN_LIMIT",
    "DEFAULT_PLAN",
    "DomainQuotaExceeded",
    "DomainRegistration",
    "domain_limit_for",
    "register_domain",
]

DEFAULT_PLAN = "free"

PLAN_DOMAIN_LIMIT: dict[str, int] = {
    "free": 1,
    "starter": 1,
    "business": 1,
    "agencia": 25,
}
"""Dominios en monitoreo que admite cada plan. Espejo de permissions.js."""

PLAN_LABEL = {
    "free": "Free",
    "starter": "Starter",
    "business": "Business",
    "agencia": "Agencia",
}

_transactional: Callable[[Callable[..., Any]], Callable[..., Any]] = firestore.transactional
"""Indireccion para poder sustituir el decorador en pruebas sin red."""


def domain_limit_for(plan: str | None) -> int:
    """Limite del plan; un plan desconocido o vacio recibe el de `free`."""
    key = str(plan or "").strip().lower()
    return PLAN_DOMAIN_LIMIT.get(key, PLAN_DOMAIN_LIMIT[DEFAULT_PLAN])


def normalize_plan(plan: str | None) -> str:
    key = str(plan or "").strip().lower()
    return key if key in PLAN_DOMAIN_LIMIT else DEFAULT_PLAN


@dataclass(frozen=True)
class DomainRegistration:
    """Resultado del alta. `created=False` significa que ya existia."""

    domain: str
    created: bool
    count: int
    limit: int
    plan: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class DomainQuotaExceeded(Exception):
    """El usuario ya tiene tantos dominios como permite su plan."""

    def __init__(self, plan: str, count: int, limit: int) -> None:
        self.plan = plan
        self.count = count
        self.limit = limit
        super().__init__(quota_message(plan, limit))


def quota_message(plan: str, limit: int) -> str:
    """Texto que ve el usuario. Lo redacta el servidor para que la UI no lo invente."""
    label = PLAN_LABEL.get(plan, plan.capitalize() or "Free")
    if plan == "agencia":
        return f"Has alcanzado el máximo de {limit} dominios de tu plan Agencia."
    unidad = "dominio" if limit == 1 else "dominios"
    return (
        f"Tu plan {label} permite monitorear {limit} {unidad}. "
        f"Actualiza a Agencia para añadir hasta {PLAN_DOMAIN_LIMIT['agencia']}."
    )


def _new_domain_document(domain: str) -> dict[str, Any]:
    """Documento inicial. `lastScanAt` se fija para que el cliente, que ordena
    por ese campo, vea el dominio aunque todavia no tenga escaneos."""
    now = firestore.SERVER_TIMESTAMP
    return {
        "domain": domain,
        "scanCount": 0,
        "lastScanId": None,
        "lastScore": None,
        "lastScoreAvailable": None,
        "lastMaxSeverity": None,
        "lastFindingsSummary": {},
        "lastScanAt": now,
        "createdAt": now,
        "updatedAt": now,
        "createdBy": "api",
    }


def _register_in_transaction(
    transaction: Any,
    domains_ref: Any,
    doc_ref: Any,
    *,
    domain: str,
    plan: str,
    limit: int,
) -> DomainRegistration:
    """Cuerpo de la transaccion: lecturas primero, escritura al final.

    Separado de `register_domain` para poder probarlo con dobles de Firestore
    sin necesitar el runtime transaccional real.
    """
    snapshot = doc_ref.get(transaction=transaction)
    existing = list(domains_ref.get(transaction=transaction))
    count = len(existing)

    if snapshot.exists:
        return DomainRegistration(domain, created=False, count=count, limit=limit, plan=plan)

    if count >= limit:
        raise DomainQuotaExceeded(plan, count, limit)

    transaction.set(doc_ref, _new_domain_document(domain))
    return DomainRegistration(domain, created=True, count=count + 1, limit=limit, plan=plan)


def register_domain(uid: str, domain: str, plan: str | None) -> DomainRegistration:
    """Da de alta `domain` para `uid` respetando la cuota de `plan`.

    Idempotente: si el dominio ya existe no cuenta contra la cuota ni se
    modifica, y se devuelve `created=False`.

    Raises:
        ValueError: uid o dominio vacios.
        DomainQuotaExceeded: el alta superaria el limite del plan.
        Exception: cualquier fallo de Firestore se propaga tal cual para que la
            API lo convierta en 503 y lo registre.
    """
    uid = str(uid or "").strip()
    domain = str(domain or "").strip().lower()
    if not uid or not domain:
        raise ValueError("uid y domain son obligatorios")

    plan_key = normalize_plan(plan)
    limit = domain_limit_for(plan_key)

    db = init_firebase_admin()
    domains_ref = db.collection("users").document(uid).collection("domains")
    doc_ref = domains_ref.document(domain)

    @_transactional
    def _run(transaction: Any) -> DomainRegistration:
        return _register_in_transaction(
            transaction, domains_ref, doc_ref, domain=domain, plan=plan_key, limit=limit
        )

    result = _run(db.transaction())
    logger.info(
        "users/%s/domains/%s %s (plan=%s %d/%d)",
        uid,
        domain,
        "creado" if result.created else "ya existia",
        plan_key,
        result.count,
        limit,
    )
    return result
