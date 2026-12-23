"""
Zonguarn V1.0 - ajustes de cuenta gestionados solo por el backend.

Agrupa dos capacidades exclusivas del plan Agencia:

* **API keys**: el token `zg_live_<64 hex>` se muestra una única vez. En
  `users/{uid}` solo persisten su SHA-256 (`apiKeyHash`), un prefijo para la UI
  (`apiKeyPrefix`) y la fecha de emisión (`apiKeyCreatedAt`). Una filtración de
  Firestore no expone credenciales utilizables.
* **Marca blanca**: `brand_name` y `brand_logo_url`, validados aquí antes de
  llegar al render PDF. El logo solo puede ser `data:image/` o HTTPS hacia un
  host público.

Las reglas de Firestore impiden que el cliente escriba estos campos: la única
vía es esta capa, invocada por endpoints que ya verificaron plan y sesión.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import logging
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from firebase_admin import firestore

from pdf_generator import assert_public_host
from stripe_billing import init_firebase_admin

__all__ = [
    "API_KEY_PREFIX",
    "BRAND_LOGO_MAX_LENGTH",
    "BRAND_NAME_MAX_LENGTH",
    "IssuedApiKey",
    "find_api_key_owner",
    "generate_api_key",
    "hash_api_key",
    "is_well_formed_api_key",
    "issue_api_key",
    "normalize_brand_name",
    "revoke_api_key",
    "save_branding",
    "validate_brand_logo_url",
]

logger = logging.getLogger("zonguarn.account")

API_KEY_PREFIX = "zg_live_"
API_KEY_DISPLAY_LENGTH = 12
_API_KEY_PATTERN = re.compile(r"^zg_live_[0-9a-f]{64}$")

BRAND_NAME_MAX_LENGTH = 80
# Un data URI vive dentro del documento del usuario (límite de 1 MiB en
# Firestore). 256 KB de texto equivalen a ~190 KB de imagen: sobra para un logo.
BRAND_LOGO_MAX_LENGTH = 256 * 1024
_HTTPS_LOGO_MAX_LENGTH = 2048
_DATA_IMAGE_PATTERN = re.compile(
    r"^data:image/(png|jpeg|gif|webp);base64,([A-Za-z0-9+/=]+)$", re.IGNORECASE
)
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


# ---------------------------------------------------------------------------
# API keys
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class IssuedApiKey:
    """Resultado de emitir una key. `token` no se persiste en ningún sitio."""

    token: str
    prefix: str
    created_at: datetime

    def to_dict(self) -> dict[str, str]:
        return {
            "api_key": self.token,
            "prefix": self.prefix,
            "created_at": self.created_at.isoformat(),
        }


def generate_api_key() -> str:
    """Token aleatorio de 256 bits con prefijo reconocible por escáneres de secretos."""
    return API_KEY_PREFIX + secrets.token_hex(32)


def hash_api_key(token: str) -> str:
    """SHA-256 hex del token.

    Un hash rápido sin sal es adecuado aquí, a diferencia de una contraseña: el
    token ya tiene 256 bits de entropía, así que no hay diccionario que probar.
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def is_well_formed_api_key(token: Any) -> bool:
    return isinstance(token, str) and bool(_API_KEY_PATTERN.fullmatch(token))


def issue_api_key(uid: str) -> IssuedApiKey:
    """Emite una key nueva para `uid`, invalidando la anterior (rotación).

    Al sobrescribir `apiKeyHash`, la key previa deja de resolver a ningún
    usuario en ese mismo instante.
    """
    token = generate_api_key()
    issued = IssuedApiKey(
        token=token,
        prefix=token[:API_KEY_DISPLAY_LENGTH],
        created_at=datetime.now(timezone.utc),
    )
    db = init_firebase_admin()
    db.collection("users").document(uid).set(
        {
            "apiKeyHash": hash_api_key(token),
            "apiKeyPrefix": issued.prefix,
            "apiKeyCreatedAt": issued.created_at,
        },
        merge=True,
    )
    return issued


def revoke_api_key(uid: str) -> bool:
    """Elimina la key de `uid`. Devuelve si existía alguna."""
    db = init_firebase_admin()
    ref = db.collection("users").document(uid)
    snapshot = ref.get()
    if not snapshot.exists or not (snapshot.to_dict() or {}).get("apiKeyHash"):
        return False
    ref.update(
        {
            "apiKeyHash": firestore.DELETE_FIELD,
            "apiKeyPrefix": firestore.DELETE_FIELD,
            "apiKeyCreatedAt": firestore.DELETE_FIELD,
        }
    )
    return True


def find_api_key_owner(token: str) -> tuple[str, dict[str, Any]] | None:
    """Resuelve el titular de una key, o None si no corresponde a nadie.

    La consulta por igualdad de hash no filtra información por tiempos: el
    atacante no controla el hash que se compara. La comparación final en tiempo
    constante es defensa en profundidad frente a un backend que devolviera
    coincidencias aproximadas.
    """
    if not is_well_formed_api_key(token):
        return None
    digest = hash_api_key(token)
    db = init_firebase_admin()
    matches = list(
        db.collection("users").where("apiKeyHash", "==", digest).limit(2).get()
    )
    if len(matches) != 1:
        if matches:
            logger.error("Colisión de apiKeyHash entre %d usuarios", len(matches))
        return None
    snapshot = matches[0]
    profile = snapshot.to_dict() or {}
    if not hmac.compare_digest(str(profile.get("apiKeyHash") or ""), digest):
        return None
    return str(snapshot.id), profile


# ---------------------------------------------------------------------------
# Marca blanca
# ---------------------------------------------------------------------------


def normalize_brand_name(raw: Any) -> str:
    """Nombre comercial sin caracteres de control y con espacios colapsados.

    Raises:
        ValueError: si excede `BRAND_NAME_MAX_LENGTH` o contiene control chars.
    """
    text = str(raw or "")
    if _CONTROL_CHARS.search(text.replace("\t", " ").replace("\n", " ")):
        raise ValueError("El nombre comercial contiene caracteres no válidos.")
    text = " ".join(text.split())
    if len(text) > BRAND_NAME_MAX_LENGTH:
        raise ValueError(
            f"El nombre comercial admite como máximo {BRAND_NAME_MAX_LENGTH} caracteres."
        )
    return text


def _validate_data_image(text: str) -> str:
    if len(text) > BRAND_LOGO_MAX_LENGTH:
        raise ValueError("El logo embebido excede el tamaño máximo (256 KB).")
    match = _DATA_IMAGE_PATTERN.fullmatch(text)
    if match is None:
        raise ValueError(
            "El logo embebido debe ser data:image/(png|jpeg|gif|webp);base64,..."
        )
    try:
        base64.b64decode(match.group(2), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("El logo embebido no es base64 válido.") from exc
    return text


def _validate_https_logo(text: str, *, resolve: bool) -> str:
    if len(text) > _HTTPS_LOGO_MAX_LENGTH:
        raise ValueError("La URL del logo es demasiado larga.")
    if _CONTROL_CHARS.search(text) or " " in text:
        raise ValueError("La URL del logo contiene caracteres no válidos.")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise ValueError("La URL del logo no es válida.") from exc
    if parts.scheme.lower() != "https":
        raise ValueError("La URL del logo debe usar HTTPS o ser data:image/.")
    if not parts.hostname:
        raise ValueError("La URL del logo no contiene un host.")
    if parts.username or parts.password:
        raise ValueError("La URL del logo no puede incluir credenciales.")
    if port not in (None, 443):
        raise ValueError("La URL del logo debe usar el puerto HTTPS estándar.")
    if resolve:
        assert_public_host(parts.hostname, 443)
    return text


def validate_brand_logo_url(raw: Any, *, resolve: bool = True) -> str:
    """Valida el logo de marca blanca. Cadena vacía significa "sin logo".

    Args:
        resolve: si es True, exige además que el host HTTPS resuelva solo a IPs
            públicas (DNS con timeout de 3 s). La validación sintáctica sola se
            usa en el modelo Pydantic; el endpoint ejecuta la completa.

    Raises:
        ValueError: con un mensaje apto para mostrar al usuario.
    """
    text = str(raw or "").strip()
    if not text:
        return ""
    if text[:11].lower() == "data:image/":
        return _validate_data_image(text)
    return _validate_https_logo(text, resolve=resolve)


def save_branding(uid: str, brand_name: str, brand_logo_url: str) -> dict[str, str]:
    """Persiste la marca blanca ya validada en `users/{uid}`."""
    db = init_firebase_admin()
    db.collection("users").document(uid).set(
        {
            "brand_name": brand_name,
            "brand_logo_url": brand_logo_url,
            "brandingUpdatedAt": firestore.SERVER_TIMESTAMP,
        },
        merge=True,
    )
    return {"brand_name": brand_name, "brand_logo_url": brand_logo_url}
