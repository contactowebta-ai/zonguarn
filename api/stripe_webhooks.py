"""
Webhook unificado de Stripe.

`POST /api/v1/webhooks/stripe` es la única puerta: checkout y ciclo de vida
de suscripciones. La firma se valida con `STRIPE_WEBHOOK_SECRET` antes de
interpretar el JSON. Firma ausente o inválida: 400. Sin secreto: 503.

Eventos
-------
- `checkout.session.completed`: asigna el plan y escribe `stripeCustomerId`
  y, si aplica, `stripeSubscriptionId` en `users/{uid}`.
- `customer.subscription.updated` / `deleted`: sincroniza `plan`,
  `subscriptionStatus` y `paidAt`. Un customer sin `users.stripeCustomerId`
  se registra en el log y se responde 200: reintentar no lo resolvería.

Garantías del ciclo de vida
---------------------------
- Escritura transaccional y ordenada (`stripeEventCreated`): un evento más
  antiguo que el último aplicado se descarta. Cancelar una suscripción que
  ya no es la vigente (p. ej. tras pasar de Business a Agencia) se ignora.
- Cancelar revierte a `free` y borra `paidAt`, salvo que exista un pago único
  Starter confirmado: entonces el plan cae a `starter` y `paidAt` se conserva
  o se restaura desde `customers/{uid}/payments.createdAt`, que es lo que
  `plan_grants_access` exige para no devolver 403.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

import stripe
from fastapi import APIRouter, HTTPException, Request, status
from firebase_admin import firestore

from stripe_billing import (
    ACTIVE_SUBSCRIPTION_STATUSES,
    FREE_PLAN,
    ONE_TIME_PLAN,
    _fallback_plan_after_revocation,
    _plan_from_subscription,
    apply_checkout_session_completed,
    init_firebase_admin,
    starter_paid_at_from_payment,
)

logger = logging.getLogger("zonguarn.stripe.webhooks")

router = APIRouter(tags=["Stripe"])

WEBHOOK_SECRET_ENV = "STRIPE_WEBHOOK_SECRET"
HANDLED_EVENTS = frozenset(
    {
        "checkout.session.completed",
        "customer.subscription.updated",
        "customer.subscription.deleted",
    }
)
CANCELED_STATUSES = frozenset({"canceled", "incomplete_expired"})
PAID_STATUS = "active"

_transactional: Callable[[Callable[..., Any]], Callable[..., Any]] = firestore.transactional
"""Indirección para sustituir el decorador en pruebas sin red."""


@dataclass(frozen=True)
class SubscriptionChange:
    """Lo que el evento pide aplicar, ya resuelto fuera de la transacción."""

    subscription_id: str
    customer_id: str
    status: str
    canceled: bool
    plan: str | None
    paid_at: datetime | None
    event_created: int


def _as_dict(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _period_start(subscription: dict[str, Any]) -> datetime | None:
    """Inicio del periodo cobrado. Las API de Stripe recientes lo movieron de
    la suscripción a cada item; se aceptan ambas formas."""
    raw = subscription.get("current_period_start")
    if raw is None:
        items = subscription.get("items") or {}
        data = items.get("data") if isinstance(items, dict) else None
        if data and isinstance(data[0], dict):
            raw = data[0].get("current_period_start")
    if isinstance(raw, (int, float)) and not isinstance(raw, bool) and raw > 0:
        return datetime.fromtimestamp(raw, tz=timezone.utc)
    return None


def find_user_by_customer(db: Any, customer_id: str) -> str | None:
    """uid cuyo `users.stripeCustomerId` coincide. Sin fallback a `customers`."""
    matches = list(
        db.collection("users").where("stripeCustomerId", "==", customer_id).limit(2).get()
    )
    if len(matches) > 1:
        logger.error("stripeCustomerId %s asociado a varios usuarios", customer_id)
        return None
    if matches:
        return str(matches[0].id)
    return None


def _apply_in_transaction(
    transaction: Any,
    user_ref: Any,
    change: SubscriptionChange,
    *,
    fallback_plan: str,
    starter_paid_at: Any = None,
) -> str:
    """Lee el usuario y escribe el cambio si procede. Devuelve el resultado."""
    snapshot = user_ref.get(transaction=transaction)
    if not snapshot.exists:
        return "missing_user"
    current = snapshot.to_dict() or {}

    last_event = current.get("stripeEventCreated")
    if isinstance(last_event, int) and change.event_created < last_event:
        return "stale_event"

    current_subscription = current.get("stripeSubscriptionId")
    if (
        change.canceled
        and current_subscription
        and current_subscription != change.subscription_id
    ):
        return "other_subscription"

    update: dict[str, Any] = {
        "subscriptionStatus": change.status,
        "stripeCustomerId": change.customer_id,
        "stripeEventCreated": change.event_created,
        "updatedAt": firestore.SERVER_TIMESTAMP,
    }
    if change.canceled:
        update["plan"] = fallback_plan
        if fallback_plan == FREE_PLAN:
            update["paidAt"] = firestore.DELETE_FIELD
        elif fallback_plan == ONE_TIME_PLAN and not current.get("paidAt") and starter_paid_at:
            update["paidAt"] = starter_paid_at
    else:
        update["stripeSubscriptionId"] = change.subscription_id
        if change.status in ACTIVE_SUBSCRIPTION_STATUSES and change.plan:
            update["plan"] = change.plan
        if change.status == PAID_STATUS and change.paid_at is not None:
            update["paidAt"] = change.paid_at
    transaction.set(user_ref, update, merge=True)
    return "updated"


def handle_subscription_event(event: dict[str, Any]) -> str:
    """Aplica un evento de suscripción. Devuelve una etiqueta del resultado.

    Raises:
        Exception: fallos de Firestore, para responder 503 y que Stripe reintente.
    """
    event_type = str(event.get("type") or "")
    subscription = _as_dict((_as_dict(event.get("data"))).get("object"))
    customer_id = str(subscription.get("customer") or "")
    subscription_id = str(subscription.get("id") or "")
    if not customer_id or not subscription_id:
        logger.warning("%s sin customer o id (evento %s)", event_type, event.get("id"))
        return "invalid_payload"

    db = init_firebase_admin()
    uid = find_user_by_customer(db, customer_id)
    if not uid:
        logger.warning(
            "Stripe customer %s no coincide con ningún usuario (evento %s, suscripción %s)",
            customer_id,
            event.get("id"),
            subscription_id,
        )
        return "unknown_customer"

    stripe_status = str(subscription.get("status") or "unknown").lower()
    deleted = event_type == "customer.subscription.deleted"
    canceled = deleted or stripe_status in CANCELED_STATUSES
    change = SubscriptionChange(
        subscription_id=subscription_id,
        customer_id=customer_id,
        status="canceled" if deleted else stripe_status,
        canceled=canceled,
        plan=None if canceled else _plan_from_subscription(subscription),
        paid_at=_period_start(subscription),
        event_created=int(event.get("created") or 0),
    )
    # El plan de respaldo consulta pagos previos: se resuelve fuera de la
    # transacción porque no depende del documento del usuario.
    fallback = FREE_PLAN
    starter_paid_at = None
    if canceled:
        customer_ref = db.collection("customers").document(uid)
        fallback = _fallback_plan_after_revocation(customer_ref)
        if fallback == ONE_TIME_PLAN:
            starter_paid_at = starter_paid_at_from_payment(customer_ref)
    user_ref = db.collection("users").document(uid)

    @_transactional
    def _run(transaction: Any) -> str:
        return _apply_in_transaction(
            transaction,
            user_ref,
            change,
            fallback_plan=fallback,
            starter_paid_at=starter_paid_at,
        )

    outcome = _run(db.transaction())
    logger.info(
        "%s uid=%s suscripción=%s estado=%s resultado=%s",
        event_type,
        uid,
        subscription_id,
        change.status,
        outcome,
    )
    return outcome


def dispatch_stripe_event(event: dict[str, Any]) -> str:
    """Enruta un evento ya verificado. Devuelve la etiqueta del resultado."""
    event_type = str(event.get("type") or "")
    if event_type == "checkout.session.completed":
        apply_checkout_session_completed(_as_dict((_as_dict(event.get("data"))).get("object")))
        return "checkout"
    return handle_subscription_event(event)


@router.post(
    "/api/v1/webhooks/stripe",
    summary="Webhook unificado de Stripe (checkout y ciclo de vida)",
    responses={
        400: {"description": "Firma o payload inválidos."},
        503: {"description": "Secreto no configurado o Firestore no disponible."},
    },
)
async def stripe_lifecycle_webhook(request: Request) -> dict[str, Any]:
    secret = os.getenv(WEBHOOK_SECRET_ENV, "").strip()
    if not secret:
        logger.error("%s no está configurada", WEBHOOK_SECRET_ENV)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Webhook de Stripe no configurado.",
        )

    payload = await request.body()
    signature = request.headers.get("stripe-signature")
    if not signature:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Falta stripe-signature.")
    try:
        stripe.Webhook.construct_event(payload, signature, secret)
        # Firma ya verificada: el cuerpo crudo da dicts planos a cualquier
        # profundidad (`StripeObject.to_dict()` es superficial y está obsoleto).
        event_dict = json.loads(payload)
    except stripe.SignatureVerificationError as exc:
        logger.warning("Webhook de Stripe con firma inválida")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Firma de Stripe inválida."
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Payload de Stripe inválido."
        ) from exc

    if not isinstance(event_dict, dict):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Payload de Stripe inválido.")
    if event_dict.get("type") not in HANDLED_EVENTS:
        return {"received": True, "handled": False}

    try:
        outcome = await asyncio.to_thread(dispatch_stripe_event, event_dict)
    except Exception as exc:
        logger.error("Webhook %s falló: %s", event_dict.get("id"), exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo procesar el evento. Stripe lo reintentará.",
        ) from exc
    return {"received": True, "handled": True, "result": outcome}
