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
    "RECORDED_BY_VALUES",
    "RESCAN_PLANS",
    "ClientNotFound",
    "DomainQuotaExceeded",
    "DomainRegistration",
    "DomainStatus",
    "ScanAlreadyRecorded",
    "ScanRecord",
    "adopt_scan",
    "domain_limit_for",
    "get_domain_status",
    "get_latest_scan",
    "over_quota_message",
    "record_scan",
    "register_domain",
]

DEFAULT_PLAN = "free"

RESCAN_PLANS = frozenset({"business", "agencia"})
"""Planes que pueden volver a escanear un dominio ya escaneado.

free y starter incluyen unicamente el escaneo inicial de su dominio
(`scanCount == 1`); cualquier re-escaneo exige business o agencia con
suscripcion vigente. La comprobacion de vigencia la hace la API con el perfil.
"""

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
    client_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DomainStatus:
    """Situacion de un dominio concreto dentro de la cuenta.

    Es lo que necesitan /scan, /translate y /report/pdf para decidir: si el
    dominio esta dado de alta, cuantos dominios tiene la cuenta frente a su
    limite y cuantos escaneos lleva ese dominio.
    """

    domain: str
    registered: bool
    count: int
    limit: int
    plan: str
    scan_count: int = 0

    @property
    def over_quota(self) -> bool:
        """True si la cuenta tiene mas dominios de los que admite su plan
        (p. ej. tras bajar de Agencia a Business conservando 25 dominios)."""
        return self.count > self.limit


@dataclass(frozen=True)
class ScanRecord:
    """Resultado de registrar un escaneo en el historial del dominio."""

    domain: str
    scan_id: str
    scan_count: int

    def to_dict(self) -> dict[str, Any]:
        return {"recorded": True, "scan_id": self.scan_id, "scan_count": self.scan_count}


class DomainQuotaExceeded(Exception):
    """El usuario ya tiene tantos dominios como permite su plan."""

    def __init__(self, plan: str, count: int, limit: int) -> None:
        self.plan = plan
        self.count = count
        self.limit = limit
        super().__init__(quota_message(plan, limit))


class ClientNotFound(LookupError):
    """El `client_id` no existe en el CRM (`users/{uid}/clients`) del usuario."""

    def __init__(self, client_id: str) -> None:
        self.client_id = client_id
        super().__init__(f"El cliente {client_id} no existe en tu CRM.")


class ScanAlreadyRecorded(Exception):
    """El dominio ya tiene al menos un escaneo; adopt-scan no puede pisarlo."""

    def __init__(self, domain: str, scan_count: int) -> None:
        self.domain = domain
        self.scan_count = scan_count
        super().__init__(
            f"El escaneo inicial de {domain} ya se registró. "
            "No se puede adoptar otro reporte de la landing."
        )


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


def over_quota_message(plan: str, count: int, limit: int) -> str:
    """Cuenta con mas dominios de los que admite el plan actual."""
    label = PLAN_LABEL.get(plan, plan.capitalize() or "Free")
    unidad = "dominio" if limit == 1 else "dominios"
    return (
        f"Tu cuenta tiene {count} dominios registrados pero tu plan {label} "
        f"admite {limit} {unidad}. Amplía el plan para seguir usando los reportes."
    )


def _domain_key(uid: str, domain: str) -> tuple[str, str]:
    uid = str(uid or "").strip()
    domain = str(domain or "").strip().lower()
    if not uid or not domain:
        raise ValueError("uid y domain son obligatorios")
    return uid, domain


def get_domain_status(uid: str, domain: str, plan: str | None) -> DomainStatus:
    """Lee `users/{uid}/domains/{domain}` y cuenta los dominios de la cuenta.

    Lecturas sueltas (no transaccionales): se usan para autorizar, no para
    escribir, y una carrera aqui solo puede dar un conteo desfasado en uno.

    Raises:
        ValueError: uid o dominio vacios.
        Exception: fallo de Firestore, para que la API responda 503.
    """
    uid, domain = _domain_key(uid, domain)
    plan_key = normalize_plan(plan)
    limit = domain_limit_for(plan_key)

    db = init_firebase_admin()
    domains_ref = db.collection("users").document(uid).collection("domains")
    snapshot = domains_ref.document(domain).get()
    count = len(list(domains_ref.get()))

    scan_count = 0
    if snapshot.exists:
        data = snapshot.to_dict() or {}
        try:
            scan_count = max(0, int(data.get("scanCount") or 0))
        except (TypeError, ValueError):
            scan_count = 0

    return DomainStatus(
        domain=domain,
        registered=bool(snapshot.exists),
        count=count,
        limit=limit,
        plan=plan_key,
        scan_count=scan_count,
    )


_SCAN_FIELDS = (
    "domain",
    "scanned_at",
    "duration_ms",
    "tenant_id",
    "domain_id",
    "scan_id",
    "security_score",
    "score_available",
    "max_severity",
    "coverage",
    "findings_summary",
    "findings",
)
"""Proyeccion del reporte que se guarda en el historial. Misma forma que la
que escribia el cliente, para que el dashboard la lea sin distinguir origen.
Los detalles crudos de cada modulo se omiten: pesan y el panel no los usa."""

_MODULE_SUMMARY_FIELDS = ("status", "is_conclusive", "findings_count", "max_severity")

RECORDED_BY_VALUES = frozenset({"api", "scheduler"})
"""Origenes validos de un escaneo del historial: la API (panel, API key) o el
worker de monitoreo programado."""


def _module_summary(report: dict[str, Any]) -> dict[str, dict[str, Any]] | None:
    """Estado de cada modulo, sin `detail`.

    El monitoreo lo necesita para comparar escaneos con certeza: un hallazgo
    solo es "nuevo" si su modulo fue concluyente la vez anterior. Sin esto, una
    caida puntual de un modulo haria aparecer como nuevos todos sus hallazgos.
    """
    modules = report.get("modules")
    if not isinstance(modules, dict):
        return None
    return {
        str(name): {key: outcome.get(key) for key in _MODULE_SUMMARY_FIELDS if key in outcome}
        for name, outcome in modules.items()
        if isinstance(outcome, dict)
    }


def record_scan(
    uid: str,
    domain: str,
    report: dict[str, Any],
    *,
    recorded_by: str = "api",
) -> ScanRecord:
    """Guarda un escaneo en `scans/{scanId}` y actualiza el resumen del dominio.

    Lo llama la API tras un escaneo autenticado. Que sea el servidor quien
    incrementa `scanCount` es lo que da valor a la regla "starter solo escaneo
    inicial": el cliente no decide cuantos escaneos lleva su dominio.

    El documento del dominio debe existir (lo crea `register_domain`); el
    `set(merge=True)` sobre el resumen no lo crearia con la forma completa.

    Args:
        recorded_by: origen del escaneo, uno de `RECORDED_BY_VALUES`. El
            worker semanal usa "scheduler" para distinguirlo en el historial.

    Raises:
        ValueError: uid o dominio vacios, o `recorded_by` desconocido.
        Exception: fallo de Firestore, que la API registra sin ocultar el
            resultado del escaneo al usuario.
    """
    uid, domain = _domain_key(uid, domain)
    if recorded_by not in RECORDED_BY_VALUES:
        raise ValueError(f"recorded_by debe ser uno de {sorted(RECORDED_BY_VALUES)}")

    db = init_firebase_admin()
    domain_ref = db.collection("users").document(uid).collection("domains").document(domain)
    scans_ref = domain_ref.collection("scans")
    requested_id = str(report.get("scan_id") or "").strip()
    scan_ref = scans_ref.document(requested_id) if requested_id else scans_ref.document()

    now = firestore.SERVER_TIMESTAMP
    scan_doc: dict[str, Any] = {key: report.get(key) for key in _SCAN_FIELDS if key in report}
    modules = _module_summary(report)
    if modules is not None:
        scan_doc["module_status"] = modules
    scan_doc.update({"uid": uid, "recordedBy": recorded_by, "createdAt": now, "updatedAt": now})

    summary = {
        "domain": domain,
        "lastScanId": scan_ref.id,
        "lastScore": report.get("security_score"),
        "lastScoreAvailable": report.get("score_available"),
        "lastMaxSeverity": report.get("max_severity"),
        "lastFindingsSummary": report.get("findings_summary") or {},
        "lastScanAt": now,
        "scanCount": firestore.Increment(1),
        "updatedAt": now,
    }

    batch = db.batch()
    batch.set(scan_ref, scan_doc)
    batch.set(domain_ref, summary, merge=True)
    batch.commit()

    refreshed = domain_ref.get()
    data = (refreshed.to_dict() or {}) if refreshed.exists else {}
    try:
        scan_count = int(data.get("scanCount") or 0)
    except (TypeError, ValueError):
        scan_count = 0

    logger.info(
        "users/%s/domains/%s escaneo registrado (%s, total=%d, origen=%s)",
        uid,
        domain,
        scan_ref.id,
        scan_count,
        recorded_by,
    )
    return ScanRecord(domain=domain, scan_id=scan_ref.id, scan_count=scan_count)


def _scan_count_from(data: dict[str, Any] | None) -> int:
    try:
        return max(0, int((data or {}).get("scanCount") or 0))
    except (TypeError, ValueError):
        return 0


def get_latest_scan(uid: str, domain: str) -> dict[str, Any] | None:
    """Devuelve el ultimo documento de `scans/` o None si no hay historial.

    Ordena por `scanned_at` descendente. Un documento sin hallazgos validos
    se ignora para que /translate y /report/pdf no traduzcan basura.

    Raises:
        ValueError: uid o dominio vacios.
        Exception: fallo de Firestore, para que la API responda 503.
    """
    uid, domain = _domain_key(uid, domain)
    db = init_firebase_admin()
    scans_ref = (
        db.collection("users")
        .document(uid)
        .collection("domains")
        .document(domain)
        .collection("scans")
    )
    matches = list(
        scans_ref.order_by("scanned_at", direction=firestore.Query.DESCENDING).limit(1).get()
    )
    if not matches:
        return None
    data = matches[0].to_dict() or {}
    if not data.get("findings") and data.get("security_score") is None:
        return None
    data.setdefault("scan_id", matches[0].id)
    return data


def _adopt_in_transaction(
    transaction: Any,
    domain_ref: Any,
    scans_ref: Any,
    *,
    uid: str,
    domain: str,
    report: dict[str, Any],
) -> ScanRecord:
    """Cuerpo transaccional de adopt-scan: lee scanCount, escribe si es 0."""
    snapshot = domain_ref.get(transaction=transaction)
    if not snapshot.exists:
        raise LookupError(f"El dominio {domain} no está registrado en tu cuenta.")

    scan_count = _scan_count_from(snapshot.to_dict())
    if scan_count != 0:
        raise ScanAlreadyRecorded(domain, scan_count)

    requested_id = str(report.get("scan_id") or "").strip()
    scan_ref = scans_ref.document(requested_id) if requested_id else scans_ref.document()
    now = firestore.SERVER_TIMESTAMP
    scan_doc: dict[str, Any] = {key: report.get(key) for key in _SCAN_FIELDS if key in report}
    modules = _module_summary(report)
    if modules is not None:
        scan_doc["module_status"] = modules
    scan_doc.update(
        {
            "uid": uid,
            "recordedBy": "api",
            "source": "adopt-scan",
            "createdAt": now,
            "updatedAt": now,
        }
    )
    summary = {
        "domain": domain,
        "lastScanId": scan_ref.id,
        "lastScore": report.get("security_score"),
        "lastScoreAvailable": report.get("score_available"),
        "lastMaxSeverity": report.get("max_severity"),
        "lastFindingsSummary": report.get("findings_summary") or {},
        "lastScanAt": now,
        "scanCount": 1,
        "updatedAt": now,
    }
    transaction.set(scan_ref, scan_doc)
    transaction.set(domain_ref, summary, merge=True)
    return ScanRecord(domain=domain, scan_id=scan_ref.id, scan_count=1)


def adopt_scan(uid: str, domain: str, report: dict[str, Any]) -> ScanRecord:
    """Registra el escaneo inicial de un dominio que llega desde la landing.

    `report` debe salir del motor (`DomainScanReport.to_dict()`), nunca del
    navegador: de aqui se alimentan el PDF y el plan de IA.

    Solo procede si `scanCount == 0`. La comprobacion y la escritura van
    dentro de una transaccion: dos pestañas no pueden colar dos adopciones.

    El documento se marca `recordedBy: "api"`, igual que los escaneos del
    panel, y `source: "adopt-scan"`. El cliente no escribe en `scans/`.

    Raises:
        ValueError: uid, dominio o reporte vacios.
        LookupError: el dominio no esta dado de alta.
        ScanAlreadyRecorded: ya hay un escaneo; no se pisa.
        Exception: fallo de Firestore.
    """
    uid, domain = _domain_key(uid, domain)
    if not isinstance(report, dict) or not report:
        raise ValueError("El reporte a adoptar no es válido.")

    db = init_firebase_admin()
    domain_ref = db.collection("users").document(uid).collection("domains").document(domain)
    scans_ref = domain_ref.collection("scans")

    @_transactional
    def _run(transaction: Any) -> ScanRecord:
        return _adopt_in_transaction(
            transaction, domain_ref, scans_ref, uid=uid, domain=domain, report=report
        )

    result = _run(db.transaction())
    logger.info(
        "users/%s/domains/%s escaneo adoptado (%s)",
        uid,
        domain,
        result.scan_id,
    )
    return result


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
    client_ref: Any = None,
    client_id: str | None = None,
) -> DomainRegistration:
    """Cuerpo de la transaccion: lecturas primero, escritura al final.

    Separado de `register_domain` para poder probarlo con dobles de Firestore
    sin necesitar el runtime transaccional real.

    Con `client_id`, el cliente del CRM se lee dentro de la misma transaccion:
    si alguien lo borra a la vez, la asociacion falla en vez de quedar colgada.
    """
    snapshot = doc_ref.get(transaction=transaction)
    existing = list(domains_ref.get(transaction=transaction))
    if client_ref is not None and not client_ref.get(transaction=transaction).exists:
        raise ClientNotFound(str(client_id))
    count = len(existing)

    if snapshot.exists:
        current_client = (snapshot.to_dict() or {}).get("clientId")
        if client_id is not None and current_client != client_id:
            transaction.set(
                doc_ref,
                {"clientId": client_id, "updatedAt": firestore.SERVER_TIMESTAMP},
                merge=True,
            )
            current_client = client_id
        return DomainRegistration(
            domain, created=False, count=count, limit=limit, plan=plan, client_id=current_client
        )

    if count >= limit:
        raise DomainQuotaExceeded(plan, count, limit)

    document = _new_domain_document(domain)
    if client_id is not None:
        document["clientId"] = client_id
    transaction.set(doc_ref, document)
    return DomainRegistration(
        domain, created=True, count=count + 1, limit=limit, plan=plan, client_id=client_id
    )


def register_domain(
    uid: str,
    domain: str,
    plan: str | None,
    *,
    client_id: str | None = None,
) -> DomainRegistration:
    """Da de alta `domain` para `uid` respetando la cuota de `plan`.

    Idempotente: si el dominio ya existe no cuenta contra la cuota ni se
    modifica, y se devuelve `created=False`. La unica excepcion es
    `client_id`: si llega, el dominio (nuevo o existente) queda asociado a ese
    cliente del CRM de la agencia.

    Raises:
        ValueError: uid o dominio vacios.
        ClientNotFound: `client_id` no existe en `users/{uid}/clients`.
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
    user_ref = db.collection("users").document(uid)
    domains_ref = user_ref.collection("domains")
    doc_ref = domains_ref.document(domain)
    client_ref = user_ref.collection("clients").document(client_id) if client_id else None

    @_transactional
    def _run(transaction: Any) -> DomainRegistration:
        return _register_in_transaction(
            transaction,
            domains_ref,
            doc_ref,
            domain=domain,
            plan=plan_key,
            limit=limit,
            client_ref=client_ref,
            client_id=client_id,
        )

    result = _run(db.transaction())
    logger.info(
        "users/%s/domains/%s %s (plan=%s %d/%d cliente=%s)",
        uid,
        domain,
        "creado" if result.created else "ya existia",
        plan_key,
        result.count,
        limit,
        result.client_id,
    )
    return result
