"""
CRM básico del plan Agencia: clientes finales de la agencia MSP.

Modelo en Firestore::

    users/{uid}/clients/{clientId}   name, email, company, createdAt, updatedAt
    users/{uid}/domains/{domain}     clientId (opcional) -> asociación al cliente

Solo el backend escribe (las reglas niegan `write` al cliente). Todas las rutas
viven bajo `users/{uid}` del usuario autenticado, así que una agencia no puede
leer ni tocar los clientes de otra aunque adivine un id.
"""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response, status
from firebase_admin import firestore
from pydantic import BaseModel, Field, field_validator

from api.deps import require_agency
from stripe_billing import init_firebase_admin

logger = logging.getLogger("zonguarn.crm")

router = APIRouter(prefix="/api/v1/clients", tags=["CRM (Agencia)"])

MAX_CLIENTS = 500
"""Tope por agencia. Holgado frente a los 25 dominios del plan, pero evita que
una cuenta llene Firestore con altas automatizadas."""

CLIENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_EMAIL_PATTERN = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]+$")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_TEXT_MAX = 120
_EMAIL_MAX = 254


class ClientLimitReached(Exception):
    pass


def is_valid_client_id(value: Any) -> bool:
    return isinstance(value, str) and bool(CLIENT_ID_PATTERN.fullmatch(value))


def _clean_text(raw: Any, *, field: str, required: bool) -> str | None:
    text = " ".join(str(raw or "").split())
    if _CONTROL_CHARS.search(str(raw or "").replace("\t", " ").replace("\n", " ")):
        raise ValueError(f"{field} contiene caracteres no válidos.")
    if len(text) > _TEXT_MAX:
        raise ValueError(f"{field} admite como máximo {_TEXT_MAX} caracteres.")
    if required and not text:
        raise ValueError(f"{field} es obligatorio.")
    return text or None


class ClientIn(BaseModel):
    name: str = Field(..., max_length=_TEXT_MAX * 2, examples=["Ferretería López"])
    email: str | None = Field(default=None, max_length=_EMAIL_MAX, examples=["it@ferreteria.mx"])
    company: str | None = Field(default=None, max_length=_TEXT_MAX * 2)

    @field_validator("name")
    @classmethod
    def _name(cls, raw: str) -> str:
        return str(_clean_text(raw, field="name", required=True))

    @field_validator("company")
    @classmethod
    def _company(cls, raw: str | None) -> str | None:
        return _clean_text(raw, field="company", required=False)

    @field_validator("email")
    @classmethod
    def _email(cls, raw: str | None) -> str | None:
        text = str(raw or "").strip().lower()
        if not text:
            return None
        if not _EMAIL_PATTERN.fullmatch(text):
            raise ValueError("email no es una dirección válida.")
        return text


class ClientOut(BaseModel):
    id: str
    name: str
    email: str | None = None
    company: str | None = None
    createdAt: str | None = None
    updatedAt: str | None = None


class ClientList(BaseModel):
    clients: list[ClientOut]
    count: int
    limit: int


# ---------------------------------------------------------------------------
# Acceso a Firestore (síncrono; los endpoints lo llevan a un hilo)
# ---------------------------------------------------------------------------


def _clients_ref(db: Any, uid: str) -> Any:
    return db.collection("users").document(uid).collection("clients")


def _iso(value: Any) -> str | None:
    iso = getattr(value, "isoformat", None)
    return iso() if callable(iso) else (str(value) if value else None)


def _payload(client_id: str, data: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": client_id,
        "name": data.get("name") or "",
        "email": data.get("email"),
        "company": data.get("company"),
        "createdAt": _iso(data.get("createdAt")),
        "updatedAt": _iso(data.get("updatedAt")),
    }


def list_clients(uid: str) -> list[dict[str, Any]]:
    db = init_firebase_admin()
    items = [(snap.id, snap.to_dict() or {}) for snap in _clients_ref(db, uid).stream()]
    items.sort(key=lambda pair: (_iso(pair[1].get("createdAt")) or "", pair[0]))
    return [_payload(client_id, data) for client_id, data in items]


def create_client(uid: str, client: ClientIn) -> dict[str, Any]:
    """Crea el cliente. El tope es orientativo: dos altas simultáneas en el
    límite pueden pasarlo por uno, lo que no compromete nada."""
    db = init_firebase_admin()
    clients = _clients_ref(db, uid)
    if sum(1 for _ in clients.stream()) >= MAX_CLIENTS:
        raise ClientLimitReached()
    now = datetime.now(timezone.utc)
    data = {**client.model_dump(), "createdAt": now, "updatedAt": now}
    ref = clients.document()
    ref.set(data)
    return _payload(ref.id, data)


def get_client(uid: str, client_id: str) -> dict[str, Any] | None:
    db = init_firebase_admin()
    snap = _clients_ref(db, uid).document(client_id).get()
    return _payload(client_id, snap.to_dict() or {}) if snap.exists else None


def update_client(uid: str, client_id: str, client: ClientIn) -> dict[str, Any] | None:
    db = init_firebase_admin()
    ref = _clients_ref(db, uid).document(client_id)
    snap = ref.get()
    if not snap.exists:
        return None
    changes = {**client.model_dump(), "updatedAt": datetime.now(timezone.utc)}
    ref.update(changes)
    return _payload(client_id, {**(snap.to_dict() or {}), **changes})


def delete_client(uid: str, client_id: str) -> int | None:
    """Borra el cliente y desasocia sus dominios en un mismo lote.

    Returns:
        Dominios desasociados, o None si el cliente no existía. Los dominios
        no se borran: siguen monitoreándose, solo pierden la etiqueta.
    """
    db = init_firebase_admin()
    user_ref = db.collection("users").document(uid)
    ref = user_ref.collection("clients").document(client_id)
    if not ref.get().exists:
        return None
    linked = list(
        user_ref.collection("domains").where("clientId", "==", client_id).stream()
    )
    batch = db.batch()
    for snap in linked:
        batch.update(snap.reference, {"clientId": firestore.DELETE_FIELD})
    batch.delete(ref)
    batch.commit()
    return len(linked)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

_NOT_FOUND = "Cliente no encontrado."


def _require_client_id(client_id: str) -> None:
    if not is_valid_client_id(client_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=_NOT_FOUND)


async def _store(fn: Any, *args: Any, action: str) -> Any:
    try:
        return await asyncio.to_thread(fn, *args)
    except ClientLimitReached as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Has alcanzado el máximo de {MAX_CLIENTS} clientes.",
        ) from exc
    except Exception as exc:
        logger.error("CRM: fallo al %s: %s", action, exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"No se pudo {action}. Intente de nuevo.",
        ) from exc


_ACTION = "gestionar clientes"


@router.get("", response_model=ClientList, summary="Lista los clientes de la agencia")
async def list_clients_endpoint(request: Request) -> dict[str, Any]:
    uid, _ = await require_agency(request, action=_ACTION)
    clients = await _store(list_clients, uid, action="listar los clientes")
    return {"clients": clients, "count": len(clients), "limit": MAX_CLIENTS}


@router.post(
    "",
    response_model=ClientOut,
    status_code=status.HTTP_201_CREATED,
    summary="Registra un cliente final",
)
async def create_client_endpoint(request: Request, payload: ClientIn) -> dict[str, Any]:
    uid, _ = await require_agency(request, action=_ACTION)
    created = await _store(create_client, uid, payload, action="crear el cliente")
    logger.info("CRM: cliente %s creado uid=%s", created["id"], uid)
    return created


@router.get("/{client_id}", response_model=ClientOut, summary="Detalle de un cliente")
async def get_client_endpoint(request: Request, client_id: str) -> dict[str, Any]:
    uid, _ = await require_agency(request, action=_ACTION)
    _require_client_id(client_id)
    found = await _store(get_client, uid, client_id, action="leer el cliente")
    if found is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=_NOT_FOUND)
    return found


@router.put("/{client_id}", response_model=ClientOut, summary="Actualiza un cliente")
async def update_client_endpoint(
    request: Request, client_id: str, payload: ClientIn
) -> dict[str, Any]:
    uid, _ = await require_agency(request, action=_ACTION)
    _require_client_id(client_id)
    updated = await _store(update_client, uid, client_id, payload, action="actualizar el cliente")
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=_NOT_FOUND)
    return updated


@router.delete(
    "/{client_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    summary="Elimina un cliente y desasocia sus dominios",
)
async def delete_client_endpoint(request: Request, client_id: str) -> Response:
    uid, _ = await require_agency(request, action=_ACTION)
    _require_client_id(client_id)
    unlinked = await _store(delete_client, uid, client_id, action="eliminar el cliente")
    if unlinked is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=_NOT_FOUND)
    logger.info("CRM: cliente %s eliminado uid=%s (%d dominios desasociados)", client_id, uid, unlinked)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
