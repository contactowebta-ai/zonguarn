"""
Dependencias compartidas por los routers de `api/`.

Replican la semántica de los helpers de `main.py` (401 sin sesión, 503 si
Firestore no responde, 403 por plan) para que los routers no importen la app
y no se cree un import circular. El criterio de plan es el mismo:
`stripe_billing.plan_grants_access`.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from fastapi import HTTPException, Request, status

from stripe_billing import (
    FirebaseUnavailable,
    get_user_profile,
    plan_grants_access,
    verify_firebase_id_token,
)

logger = logging.getLogger("zonguarn.api")

AGENCY_PLAN = "agencia"


def plan_of(profile: dict[str, Any] | None) -> str:
    return str((profile or {}).get("plan") or "").strip().lower()


def agency_active(profile: dict[str, Any] | None) -> bool:
    return plan_of(profile) == AGENCY_PLAN and plan_grants_access(profile)


def _bearer_token(request: Request, detail: str) -> str:
    header = request.headers.get("authorization") or ""
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)
    return token.strip()


async def require_uid(request: Request, detail: str = "Inicie sesión para continuar.") -> str:
    """uid de la sesión de Firebase del Bearer; 401 si falta o no es válida y
    503 si el servidor no puede verificarla."""
    token = _bearer_token(request, detail)
    try:
        decoded = await asyncio.to_thread(verify_firebase_id_token, token)
    except FirebaseUnavailable as exc:
        logger.error("Firebase Admin no disponible en %s: %s", request.url.path, exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo verificar la sesión en el servidor.",
        ) from exc
    except Exception as exc:
        logger.info("Token de Firebase rechazado en %s: %s", request.url.path, exc)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Sesión inválida."
        ) from exc
    uid = str((decoded or {}).get("uid") or "")
    if not uid:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Sesión inválida.")
    return uid


async def load_profile(uid: str, *, context: str) -> dict[str, Any]:
    try:
        profile = await asyncio.to_thread(get_user_profile, uid)
    except Exception as exc:
        logger.error("%s: no se pudo leer el plan uid=%s: %s", context, uid, exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo verificar el plan.",
        ) from exc
    return profile or {}


async def require_paid_plan(request: Request, *, action: str) -> tuple[str, dict[str, Any]]:
    """Sesión con un plan de pago vigente (starter pagado, business o agencia)."""
    uid = await require_uid(request, f"Inicie sesión para {action}.")
    profile = await load_profile(uid, context=action)
    if not plan_grants_access(profile):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Se requiere un plan activo (Starter, Business o Agencia) para {action}.",
        )
    return uid, profile


async def require_agency(request: Request, *, action: str) -> tuple[str, dict[str, Any]]:
    """Sesión con plan Agencia y suscripción vigente."""
    uid = await require_uid(request, f"Inicie sesión para {action}.")
    profile = await load_profile(uid, context=action)
    if not agency_active(profile):
        logger.info("%s denegado uid=%s plan=%s", action, uid, plan_of(profile))
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Se requiere un plan Agencia activo para {action}.",
        )
    return uid, profile
