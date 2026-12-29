"""
Pagos Stripe para el backend FastAPI.

La clave secreta y el secreto del webhook viven en variables de entorno:
`STRIPE_SECRET_KEY` y `STRIPE_WEBHOOK_SECRET`. Firestore se actualiza con
el Admin SDK (`FIREBASE_SERVICE_ACCOUNT_JSON` o credenciales por defecto).
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

import firebase_admin
import stripe
from firebase_admin import auth as firebase_auth
from firebase_admin import credentials, firestore
from google.auth.exceptions import GoogleAuthError

logger = logging.getLogger("zonguarn.stripe")

PLAN_BY_PRODUCT = {
    "prod_VtbGasPtzYhAcM": "starter",
    "prod_VtbHC03ofwbD4j": "business",
    "prod_VtbHbWFZpjhbQx": "agencia",
}

PLAN_RANK = {
    "free": 0,
    "starter": 1,
    "business": 2,
    "agencia": 3,
}

FREE_PLAN = "free"
"""Plan de toda cuenta sin pago confirmado. No desbloquea IA ni PDF."""

ONE_TIME_PLAN = "starter"
"""Plan de pago único: una vez pagado no caduca con ninguna suscripción."""

ACTIVE_SUBSCRIPTION_STATUSES = frozenset({"active", "trialing"})

PAID_PLANS = frozenset({"starter", "business", "agencia"})
"""Planes que desbloquean la traducción IA y el PDF. "free" queda fuera."""

SUBSCRIPTION_PLANS = frozenset({"business", "agencia"})
"""Planes recurrentes: exigen una suscripción vigente en Stripe."""


def plan_grants_access(profile: dict[str, Any] | None) -> bool:
    """Decide, solo con datos de Firestore, si el perfil tiene un plan de pago vigente.

    Criterio único que comparten la API y el worker de monitoreo:

    - business/agencia: la suscripción debe estar activa o en prueba.
    - starter: pago único. Lo asigna exclusivamente el webhook tras el cobro,
      así que basta con que el perfil conserve la evidencia de ese pago
      (`paidAt` o un `subscriptionStatus` activo). Un perfil con plan starter
      sin esa evidencia (p. ej. un alta antigua) no obtiene acceso.
    """
    data = profile or {}
    plan = str(data.get("plan") or "").strip().lower()
    subscription_status = str(data.get("subscriptionStatus") or "").strip().lower()
    if plan not in PAID_PLANS:
        return False
    if plan in SUBSCRIPTION_PLANS:
        return subscription_status in ACTIVE_SUBSCRIPTION_STATUSES
    return bool(data.get("paidAt")) or subscription_status in ACTIVE_SUBSCRIPTION_STATUSES


def configure_stripe() -> str:
    secret = os.getenv("STRIPE_SECRET_KEY", "").strip()
    if not secret:
        raise RuntimeError("STRIPE_SECRET_KEY no está configurada.")
    stripe.api_key = secret
    return secret


def init_firebase_admin() -> Any:
    """Inicializa Firebase Admin una sola vez (JSON en env o ADC)."""
    if firebase_admin._apps:
        return firestore.client()

    raw = os.getenv("FIREBASE_SERVICE_ACCOUNT_JSON", "").strip()
    cred_path = os.getenv("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    if raw:
        firebase_admin.initialize_app(credentials.Certificate(json.loads(raw)))
    elif cred_path and Path(cred_path).is_file():
        firebase_admin.initialize_app(credentials.Certificate(cred_path))
    else:
        firebase_admin.initialize_app()
    return firestore.client()


def _init_firebase() -> Any:
    return init_firebase_admin()


def _plan_from_price_id(price_id: str) -> str | None:
    if not price_id.startswith("price_"):
        return None
    try:
        configure_stripe()
        price = stripe.Price.retrieve(price_id)
        product = price.get("product") if isinstance(price, dict) else price.product
        product_id = product if isinstance(product, str) else getattr(product, "id", "")
        return PLAN_BY_PRODUCT.get(str(product_id))
    except Exception as exc:
        logger.info("No se pudo resolver el plan del price %s: %s", price_id, exc)
        return None


def _plan_from_session(session: dict[str, Any]) -> str | None:
    metadata = session.get("metadata") or {}
    candidates = [
        metadata.get("productId"),
        metadata.get("product_id"),
        metadata.get("catalogId"),
        metadata.get("priceId"),
        metadata.get("price_id"),
    ]
    for value in candidates:
        if not value:
            continue
        text = str(value)
        if text in PLAN_BY_PRODUCT:
            return PLAN_BY_PRODUCT[text]
        plan = _plan_from_price_id(text)
        if plan:
            return plan
    return None


def _uid_from_email(email: str | None) -> str | None:
    if not email:
        return None
    try:
        return firebase_auth.get_user_by_email(email).uid
    except Exception as exc:
        logger.info("No hay usuario de Auth para %s: %s", email, exc)
        return None


def _uid_from_users_collection(db: Any, email: str | None) -> str | None:
    if not email:
        return None
    matches = db.collection("users").where("email", "==", email).limit(1).get()
    if not matches:
        return None
    return matches[0].id


def _resolve_uid(db: Any, session: dict[str, Any]) -> str | None:
    metadata = session.get("metadata") or {}
    explicit_uid = (
        session.get("client_reference_id")
        or metadata.get("firebaseUID")
        or metadata.get("uid")
    )
    if explicit_uid:
        return str(explicit_uid)

    email = _customer_email(session)
    uid = _uid_from_email(email) or _uid_from_users_collection(db, email)
    return str(uid) if uid else None


def _uid_from_stripe_customer(db: Any, customer_id: str | None) -> str | None:
    if not customer_id:
        return None
    matches = (
        db.collection("customers")
        .where("stripeId", "==", str(customer_id))
        .limit(1)
        .get()
    )
    if not matches:
        return None
    return str(matches[0].id)


def _customer_email(session: dict[str, Any]) -> str | None:
    details = session.get("customer_details") or {}
    metadata = session.get("metadata") or {}
    email = (
        session.get("customer_email")
        or details.get("email")
        or metadata.get("customerEmail")
    )
    if not email:
        return None
    cleaned = str(email).strip()
    return cleaned or None


def _higher_plan(current: str | None, incoming: str | None) -> str | None:
    if not incoming:
        return current
    if not current:
        return incoming
    if PLAN_RANK.get(incoming, 0) >= PLAN_RANK.get(current, 0):
        return incoming
    return current


def apply_checkout_session_completed(session: dict[str, Any]) -> None:
    """Marca el pago o la suscripción en Firestore para el comprador."""
    from firebase_admin import firestore

    db = _init_firebase()
    uid = _resolve_uid(db, session)
    email = _customer_email(session)
    if not uid:
        logger.warning(
            "checkout.session.completed sin uid ni email reconocible (session=%s)",
            session.get("id"),
        )
        return

    plan = _plan_from_session(session)
    if not plan:
        logger.warning(
            "checkout.session.completed sin plan resoluble (session=%s catalog=%s)",
            session.get("id"),
            (session.get("metadata") or {}).get("catalogId"),
        )
        return

    now = firestore.SERVER_TIMESTAMP
    customer_ref = db.collection("customers").document(uid)
    customer_ref.set(
        {
            "email": email,
            "stripeId": session.get("customer"),
            "lastCheckoutStatus": session.get("payment_status") or "paid",
            "subscriptionStatus": "active",
            "updatedAt": now,
        },
        merge=True,
    )

    if session.get("mode") == "subscription" and session.get("subscription"):
        customer_ref.collection("subscriptions").document(str(session["subscription"])).set(
            {
                "status": "active",
                "stripeStatus": "active",
                "sessionId": session.get("id"),
                "email": email,
                "updatedAt": now,
            },
            merge=True,
        )
    else:
        customer_ref.collection("payments").document(str(session.get("id") or "unknown")).set(
            {
                "status": session.get("payment_status") or "paid",
                # Se guarda el plan comprado: es la evidencia que permite
                # conservar Starter si más tarde se cancela una suscripción.
                "plan": plan,
                "amountTotal": session.get("amount_total"),
                "currency": session.get("currency"),
                "email": email,
                "createdAt": now,
            },
            merge=True,
        )

    user_ref = db.collection("users").document(uid)
    user_snap = user_ref.get()
    current_plan = user_snap.to_dict().get("plan") if user_snap.exists else None
    user_update: dict[str, Any] = {
        "subscriptionStatus": "active",
        "paidAt": now,
        "updatedAt": now,
    }
    if email:
        user_update["email"] = email
    if session.get("customer"):
        # El webhook de ciclo de vida localiza al usuario por este campo,
        # sin caer al mapeo histórico `customers/{uid}.stripeId`.
        user_update["stripeCustomerId"] = str(session["customer"])
    if session.get("mode") == "subscription" and session.get("subscription"):
        user_update["stripeSubscriptionId"] = str(session["subscription"])
    next_plan = _higher_plan(current_plan, plan)
    if next_plan:
        user_update["plan"] = next_plan
    user_ref.set(user_update, merge=True)


def _subscription_price(subscription: dict[str, Any]) -> tuple[str, str]:
    items = subscription.get("items") or {}
    data = items.get("data") if isinstance(items, dict) else getattr(items, "data", [])
    if not data:
        return "", ""

    first = data[0]
    price = first.get("price") if isinstance(first, dict) else getattr(first, "price", {})
    if not price:
        return "", ""
    price_id = price.get("id") if isinstance(price, dict) else getattr(price, "id", "")
    product = (
        price.get("product")
        if isinstance(price, dict)
        else getattr(price, "product", "")
    )
    if isinstance(product, dict):
        product_id = product.get("id") or ""
    elif isinstance(product, str):
        product_id = product
    else:
        product_id = getattr(product, "id", "")
    return str(price_id or ""), str(product_id or "")


def _plan_from_subscription(subscription: dict[str, Any]) -> str | None:
    metadata = subscription.get("metadata") or {}
    _, item_product_id = _subscription_price(subscription)
    candidates = (
        metadata.get("productId"),
        metadata.get("product_id"),
        item_product_id,
    )
    for candidate in candidates:
        product_id = str(candidate or "")
        if product_id in PLAN_BY_PRODUCT:
            return PLAN_BY_PRODUCT[product_id]

    price_id, _ = _subscription_price(subscription)
    return _plan_from_price_id(price_id) if price_id else None


def _starter_payment_snapshot(customer_ref: Any) -> dict[str, Any] | None:
    """Pago único Starter cobrado, o None si no hay evidencia utilizable."""
    try:
        matches = (
            customer_ref.collection("payments")
            .where("plan", "==", ONE_TIME_PLAN)
            .where("status", "==", "paid")
            .limit(1)
            .get()
        )
    except Exception as exc:
        # Ante la duda no se regala acceso: se degrada a free y se registra.
        logger.warning(
            "No se pudo comprobar pagos Starter de %s: %s",
            getattr(customer_ref, "id", "?"),
            exc,
        )
        return None
    if not matches:
        return None
    return matches[0].to_dict() or {}


def _has_paid_one_time_plan(customer_ref: Any) -> bool:
    """True si el cliente tiene registrado un pago único Starter confirmado."""
    return _starter_payment_snapshot(customer_ref) is not None


def starter_paid_at_from_payment(customer_ref: Any) -> Any | None:
    """`createdAt` (o `paidAt`) del pago Starter, para restaurar `users.paidAt`."""
    data = _starter_payment_snapshot(customer_ref)
    if not data:
        return None
    return data.get("createdAt") or data.get("paidAt")


def _fallback_plan_after_revocation(customer_ref: Any) -> str:
    """Plan al perder una suscripción: Starter solo si se pagó; si no, free."""
    return ONE_TIME_PLAN if _has_paid_one_time_plan(customer_ref) else FREE_PLAN


def apply_subscription_changed(
    subscription: dict[str, Any], *, deleted: bool = False
) -> None:
    """Sincroniza el estado operativo de una suscripción y su acceso asociado."""
    from firebase_admin import firestore

    db = _init_firebase()
    uid = _resolve_uid(db, subscription) or _uid_from_stripe_customer(
        db, subscription.get("customer")
    )
    subscription_id = str(subscription.get("id") or "")
    if not uid or not subscription_id:
        logger.warning(
            "Evento de suscripción sin identidad (subscription=%s customer=%s)",
            subscription_id or None,
            subscription.get("customer"),
        )
        return

    stripe_status = "canceled" if deleted else str(
        subscription.get("status") or "unknown"
    )
    grants_access = not deleted and stripe_status in ACTIVE_SUBSCRIPTION_STATUSES
    plan = _plan_from_subscription(subscription) if grants_access else None
    price_id, product_id = _subscription_price(subscription)
    now = firestore.SERVER_TIMESTAMP

    customer_ref = db.collection("customers").document(uid)
    customer_ref.set(
        {
            "stripeId": subscription.get("customer"),
            "subscriptionStatus": stripe_status,
            "updatedAt": now,
        },
        merge=True,
    )
    customer_ref.collection("subscriptions").document(subscription_id).set(
        {
            "status": "active" if grants_access else stripe_status,
            "stripeStatus": stripe_status,
            "priceId": price_id or None,
            "productId": product_id or None,
            "cancelAtPeriodEnd": bool(subscription.get("cancel_at_period_end")),
            "currentPeriodEnd": subscription.get("current_period_end"),
            "updatedAt": now,
        },
        merge=True,
    )

    user_ref = db.collection("users").document(uid)
    user_snap = user_ref.get()
    current_user = (user_snap.to_dict() or {}) if user_snap.exists else {}

    user_update: dict[str, Any] = {
        "subscriptionStatus": stripe_status,
        "updatedAt": now,
    }
    if subscription.get("customer"):
        user_update["stripeCustomerId"] = str(subscription["customer"])
    if grants_access:
        user_update["stripeSubscriptionId"] = subscription_id
        if plan:
            user_update["plan"] = plan
    else:
        fallback = _fallback_plan_after_revocation(customer_ref)
        user_update["plan"] = fallback
        if fallback == FREE_PLAN:
            user_update["paidAt"] = firestore.DELETE_FIELD
        elif fallback == ONE_TIME_PLAN and not (current_user or {}).get("paidAt"):
            restored = starter_paid_at_from_payment(customer_ref)
            if restored is not None:
                user_update["paidAt"] = restored
    user_ref.set(user_update, merge=True)


def apply_stripe_event(event: dict[str, Any] | stripe.Event) -> None:
    event_type = event.get("type") if isinstance(event, dict) else event["type"]
    supported = {
        "checkout.session.completed",
        "customer.subscription.updated",
        "customer.subscription.deleted",
    }
    if event_type not in supported:
        return
    data = event.get("data") if isinstance(event, dict) else event["data"]
    resource = data.get("object") if isinstance(data, dict) else data["object"]
    if hasattr(resource, "to_dict"):
        resource = resource.to_dict()
    payload = dict(resource)
    if event_type == "checkout.session.completed":
        apply_checkout_session_completed(payload)
        return
    apply_subscription_changed(
        payload,
        deleted=event_type == "customer.subscription.deleted",
    )


def resolve_price_id(*, price_id: str = "", product_id: str = "") -> str:
    configure_stripe()
    if price_id.startswith("price_"):
        return price_id
    if not product_id.startswith("prod_"):
        raise ValueError("Falta un productId o priceId de Stripe válido.")

    product = stripe.Product.retrieve(product_id)
    default_price = product.get("default_price")
    if isinstance(default_price, str) and default_price.startswith("price_"):
        return default_price
    if isinstance(default_price, dict) and default_price.get("id"):
        return str(default_price["id"])

    listed = stripe.Price.list(product=product_id, active=True, limit=1)
    data = listed.get("data") if isinstance(listed, dict) else listed.data
    if data:
        first = data[0]
        first_id = first.get("id") if isinstance(first, dict) else first.id
        if first_id:
            return str(first_id)
    raise ValueError(
        "El producto de Stripe no tiene un precio activo. Asigne un Default price."
    )


def _verified_product_id(price: Any, *, requested_product_id: str = "") -> str:
    """Producto al que pertenece `price` según Stripe, validado contra el catálogo.

    Raises:
        ValueError: el precio no es de un plan de Zonguarn, o no corresponde al
            `requested_product_id` que pidió el cliente.
    """
    product = price.get("product") if isinstance(price, dict) else price.product
    if isinstance(product, dict):
        product_id = str(product.get("id") or "")
    elif isinstance(product, str):
        product_id = product
    else:
        product_id = str(getattr(product, "id", "") or "")

    if product_id not in PLAN_BY_PRODUCT:
        raise ValueError("El precio no corresponde a ningún plan de Zonguarn.")
    if requested_product_id and requested_product_id != product_id:
        logger.warning(
            "Checkout rechazado: el precio es de %s pero se pidió %s",
            product_id,
            requested_product_id,
        )
        raise ValueError("El priceId no pertenece al productId indicado.")
    return product_id


def create_checkout_session(
    *,
    uid: str,
    customer_email: str,
    product_id: str = "",
    price_id: str = "",
    success_url: str,
    cancel_url: str,
) -> dict[str, str]:
    configure_stripe()
    resolved = resolve_price_id(price_id=price_id, product_id=product_id)
    price = stripe.Price.retrieve(resolved)
    verified_product = _verified_product_id(price, requested_product_id=product_id)
    price_type = price.get("type") if isinstance(price, dict) else price.type
    mode = "subscription" if price_type == "recurring" else "payment"

    payload: dict[str, Any] = {
        "mode": mode,
        "line_items": [{"price": resolved, "quantity": 1}],
        "client_reference_id": uid,
        "metadata": {
            "firebaseUID": uid,
            "customerEmail": customer_email,
            # El webhook asigna el plan con este campo: siempre el producto que
            # Stripe asocia al precio cobrado, nunca el que envió el navegador.
            "productId": verified_product,
        },
        "success_url": success_url,
        "cancel_url": cancel_url,
        "allow_promotion_codes": True,
    }
    if customer_email:
        payload["customer_email"] = customer_email
    if mode == "subscription":
        payload["subscription_data"] = {"metadata": {"firebaseUID": uid}}
    session = stripe.checkout.Session.create(**payload)
    session_id = session.get("id") if isinstance(session, dict) else session.id
    session_url = session.get("url") if isinstance(session, dict) else session.url
    if not session_id:
        raise RuntimeError("Stripe no devolvió una sesión de Checkout.")
    return {"sessionId": str(session_id), "url": str(session_url or "")}


def _stripe_customer_id(db: Any, uid: str) -> str | None:
    """`customers/{uid}.stripeId`, que graba el webhook al confirmar un cobro."""
    snap = db.collection("customers").document(uid).get()
    if not snap.exists:
        return None
    stripe_id = str((snap.to_dict() or {}).get("stripeId") or "").strip()
    return stripe_id or None


def create_billing_portal_session(*, uid: str, return_url: str) -> dict[str, str]:
    """Abre el Customer Portal de Stripe para el cliente ligado a `uid`.

    El portal lo gestiona Stripe (cambiar tarjeta, cancelar, facturas); aquí
    solo se resuelve a qué cliente pertenece la sesión. Nunca se acepta un
    `customer` del cliente: se lee de Firestore con el Admin SDK.

    Raises:
        LookupError: la cuenta no tiene cliente de Stripe (nunca pagó o el
            webhook no llegó a grabarlo).
        RuntimeError: Stripe no está configurado o no devolvió URL.
    """
    uid = str(uid or "").strip()
    if not uid:
        raise ValueError("uid obligatorio")
    configure_stripe()
    db = init_firebase_admin()
    customer_id = _stripe_customer_id(db, uid)
    if not customer_id:
        raise LookupError("No hay facturación de Stripe asociada a esta cuenta.")

    session = stripe.billing_portal.Session.create(
        customer=customer_id,
        return_url=return_url,
    )
    url = session.get("url") if isinstance(session, dict) else getattr(session, "url", "")
    if not url:
        raise RuntimeError("Stripe no devolvió la URL del portal de facturación.")
    return {"url": str(url)}


class FirebaseUnavailable(RuntimeError):
    """El servidor no puede verificar sesiones: credenciales, proyecto o red."""


def verify_firebase_id_token(token: str) -> dict[str, Any]:
    """Verifica el ID token y separa los fallos del servidor de los del usuario.

    Raises:
        FirebaseUnavailable: Admin SDK sin inicializar, sin credenciales o sin
            proyecto, o certificados de Google inalcanzables. Corresponde a 503.
        ValueError: token vacío. Corresponde a 401.
        firebase_admin.auth.InvalidIdTokenError: token inválido, caducado o de
            otro proyecto. Corresponde a 401.
    """
    if not token:
        raise ValueError("Token vacío.")
    try:
        init_firebase_admin()
    except Exception as exc:
        raise FirebaseUnavailable(f"Firebase Admin no inicializado: {exc}") from exc
    try:
        return firebase_auth.verify_id_token(token)
    except firebase_auth.InvalidIdTokenError:
        raise
    except (ValueError, GoogleAuthError, firebase_auth.CertificateFetchError) as exc:
        # Con un token no vacío, el SDK solo lanza ValueError si no conoce el
        # project ID: es configuración del servidor, no un token inválido.
        raise FirebaseUnavailable(f"No se pudo verificar el token: {exc}") from exc


def _json_safe(value: Any) -> Any:
    """Convierte Timestamps de Firestore a JSON plano."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    iso = getattr(value, "isoformat", None)
    if callable(iso):
        try:
            return iso()
        except TypeError:
            pass
    return str(value)


def get_user_profile(uid: str) -> dict[str, Any] | None:
    """Lee `users/{uid}` con el Admin SDK. None si el documento no existe."""
    if not uid:
        return None
    try:
        db = init_firebase_admin()
        snap = db.collection("users").document(uid).get()
    except Exception as exc:
        logger.error(
            "Firestore falló al leer users/%s: %s",
            uid,
            exc,
            exc_info=True,
        )
        raise
    if not snap.exists:
        logger.info("users/%s no existe", uid)
        return None
    data = snap.to_dict() or {}
    logger.info("users/%s plan=%s", uid, data.get("plan"))
    return data


def public_user_payload(
    uid: str,
    data: dict[str, Any],
    email_fallback: str | None = None,
) -> dict[str, Any]:
    return {
        "uid": uid,
        "email": data.get("email") or email_fallback,
        "displayName": data.get("displayName"),
        "plan": data.get("plan"),
        "lastScan": _json_safe(data.get("lastScan")),
    }
