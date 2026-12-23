"""Pruebas de `account_settings`: API keys y marca blanca.

Firestore se sustituye por un doble en memoria que respeta `merge`,
`DELETE_FIELD` y las consultas por igualdad, así que nada sale de la máquina.
La resolución DNS del logo se sustituye en cada prueba que la necesita.

Ejecutar: python -m unittest test_account_settings -v
"""

from __future__ import annotations

import hashlib
import re
import unittest
from unittest import mock

from firebase_admin import firestore

import account_settings
from account_settings import (
    BRAND_LOGO_MAX_LENGTH,
    find_api_key_owner,
    generate_api_key,
    hash_api_key,
    is_well_formed_api_key,
    issue_api_key,
    normalize_brand_name,
    revoke_api_key,
    save_branding,
    validate_brand_logo_url,
)

PNG_DATA_URI = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="


class _Snap:
    def __init__(self, doc_id: str, data: dict | None) -> None:
        self.id = doc_id
        self._data = data
        self.exists = data is not None

    def to_dict(self) -> dict | None:
        return dict(self._data) if self._data is not None else None


class _UserRef:
    def __init__(self, store: dict, doc_id: str) -> None:
        self._store = store
        self._id = doc_id

    def set(self, data: dict, merge: bool = False) -> None:
        current = dict(self._store.get(self._id) or {}) if merge else {}
        current.update(data)
        self._store[self._id] = current

    def get(self) -> _Snap:
        return _Snap(self._id, self._store.get(self._id))

    def update(self, data: dict) -> None:
        current = self._store[self._id]
        for key, value in data.items():
            if value is firestore.DELETE_FIELD:
                current.pop(key, None)
            else:
                current[key] = value


class _Query:
    def __init__(self, store: dict, field: str, value) -> None:
        self._store = store
        self._field = field
        self._value = value
        self._limit: int | None = None
        self.queried = False

    def limit(self, count: int) -> "_Query":
        self._limit = count
        return self

    def get(self) -> list[_Snap]:
        matches = [
            _Snap(doc_id, data)
            for doc_id, data in self._store.items()
            if data.get(self._field) == self._value
        ]
        return matches[: self._limit] if self._limit is not None else matches


class _Users:
    def __init__(self, store: dict) -> None:
        self._store = store
        self.queries: list[tuple[str, str, str]] = []

    def document(self, doc_id: str) -> _UserRef:
        return _UserRef(self._store, doc_id)

    def where(self, field: str, op: str, value) -> _Query:
        assert op == "=="
        self.queries.append((field, op, value))
        return _Query(self._store, field, value)


class FakeDb:
    """Colección `users` en memoria; `store` expone los documentos crudos."""

    def __init__(self, store: dict | None = None) -> None:
        self.store: dict = store if store is not None else {}
        self.users = _Users(self.store)

    def collection(self, name: str) -> _Users:
        assert name == "users"
        return self.users


class _WithFakeDb(unittest.TestCase):
    def setUp(self) -> None:
        self.db = FakeDb({"uid-1": {"plan": "agencia", "subscriptionStatus": "active"}})
        patcher = mock.patch.object(account_settings, "init_firebase_admin", return_value=self.db)
        patcher.start()
        self.addCleanup(patcher.stop)


class TestApiKeyFormat(unittest.TestCase):
    def test_formato_zg_live_mas_64_hex(self):
        token = generate_api_key()
        self.assertRegex(token, r"^zg_live_[0-9a-f]{64}$")
        self.assertTrue(is_well_formed_api_key(token))

    def test_cada_key_es_distinta(self):
        self.assertEqual(len({generate_api_key() for _ in range(50)}), 50)

    def test_hash_es_sha256_hex(self):
        token = generate_api_key()
        self.assertEqual(hash_api_key(token), hashlib.sha256(token.encode()).hexdigest())

    def test_formatos_invalidos(self):
        for token in (
            "",
            None,
            "zg_live_" + "a" * 63,
            "zg_live_" + "A" * 64,
            "zg_test_" + "a" * 64,
            " zg_live_" + "a" * 64,
            "zg_live_" + "a" * 64 + "\n",
        ):
            with self.subTest(token=token):
                self.assertFalse(is_well_formed_api_key(token))


class TestIssueApiKey(_WithFakeDb):
    def test_solo_persiste_hash_prefijo_y_fecha(self):
        issued = issue_api_key("uid-1")
        stored = self.db.store["uid-1"]

        self.assertEqual(stored["apiKeyHash"], hash_api_key(issued.token))
        self.assertEqual(stored["apiKeyPrefix"], issued.token[:12])
        self.assertEqual(len(stored["apiKeyPrefix"]), 12)
        self.assertEqual(stored["apiKeyCreatedAt"], issued.created_at)
        # El resto del perfil se conserva (merge) y la key en claro no aparece.
        self.assertEqual(stored["plan"], "agencia")
        self.assertNotIn(issued.token, [str(value) for value in stored.values()])
        self.assertEqual(
            set(stored) - {"plan", "subscriptionStatus"},
            {"apiKeyHash", "apiKeyPrefix", "apiKeyCreatedAt"},
        )

    def test_to_dict_expone_el_token_una_vez(self):
        payload = issue_api_key("uid-1").to_dict()
        self.assertEqual(set(payload), {"api_key", "prefix", "created_at"})
        self.assertTrue(payload["api_key"].startswith(payload["prefix"]))

    def test_rotar_invalida_la_key_anterior(self):
        first = issue_api_key("uid-1")
        second = issue_api_key("uid-1")
        self.assertIsNone(find_api_key_owner(first.token))
        self.assertEqual(find_api_key_owner(second.token)[0], "uid-1")


class TestFindApiKeyOwner(_WithFakeDb):
    def test_resuelve_al_titular(self):
        issued = issue_api_key("uid-1")
        uid, profile = find_api_key_owner(issued.token)
        self.assertEqual(uid, "uid-1")
        self.assertEqual(profile["plan"], "agencia")
        # La consulta va por hash, nunca por el token en claro.
        self.assertEqual(self.db.users.queries[-1], ("apiKeyHash", "==", hash_api_key(issued.token)))

    def test_key_desconocida_es_none(self):
        issue_api_key("uid-1")
        self.assertIsNone(find_api_key_owner(generate_api_key()))

    def test_key_mal_formada_no_consulta_firestore(self):
        self.assertIsNone(find_api_key_owner("zg_live_corta"))
        self.assertEqual(self.db.users.queries, [])

    def test_colision_de_hash_no_autentica_a_nadie(self):
        token = generate_api_key()
        digest = hash_api_key(token)
        self.db.store["uid-a"] = {"apiKeyHash": digest}
        self.db.store["uid-b"] = {"apiKeyHash": digest}
        with self.assertLogs("zonguarn.account", level="ERROR"):
            self.assertIsNone(find_api_key_owner(token))


class TestRevokeApiKey(_WithFakeDb):
    def test_revoca_y_borra_los_tres_campos(self):
        issued = issue_api_key("uid-1")
        self.assertTrue(revoke_api_key("uid-1"))
        stored = self.db.store["uid-1"]
        for field in ("apiKeyHash", "apiKeyPrefix", "apiKeyCreatedAt"):
            self.assertNotIn(field, stored)
        self.assertIsNone(find_api_key_owner(issued.token))

    def test_sin_key_devuelve_false(self):
        self.assertFalse(revoke_api_key("uid-1"))
        self.assertFalse(revoke_api_key("uid-inexistente"))


class TestBrandName(unittest.TestCase):
    def test_colapsa_espacios(self):
        self.assertEqual(normalize_brand_name("  Acme \t Seguridad  "), "Acme Seguridad")

    def test_vacio_es_vacio(self):
        self.assertEqual(normalize_brand_name(None), "")

    def test_limite_de_80(self):
        self.assertEqual(len(normalize_brand_name("a" * 80)), 80)
        with self.assertRaisesRegex(ValueError, "80"):
            normalize_brand_name("a" * 81)

    def test_caracteres_de_control(self):
        with self.assertRaises(ValueError):
            normalize_brand_name("Acme\x00MSP")


class TestBrandLogo(unittest.TestCase):
    def test_vacio_significa_sin_logo(self):
        self.assertEqual(validate_brand_logo_url("   "), "")

    def test_https_publico(self):
        with mock.patch.object(account_settings, "assert_public_host") as dns:
            url = "https://cdn.acme.com/logo.png"
            self.assertEqual(validate_brand_logo_url(url), url)
        dns.assert_called_once_with("cdn.acme.com", 443)

    def test_https_hacia_ip_privada_se_rechaza(self):
        with mock.patch.object(
            account_settings,
            "assert_public_host",
            side_effect=ValueError("resolvió a una dirección no pública"),
        ):
            with self.assertRaisesRegex(ValueError, "no pública"):
                validate_brand_logo_url("https://intranet.acme.com/logo.png")

    def test_sin_resolve_no_consulta_dns(self):
        with mock.patch.object(account_settings, "assert_public_host") as dns:
            validate_brand_logo_url("https://cdn.acme.com/logo.png", resolve=False)
        dns.assert_not_called()

    def test_urls_rechazadas_sin_consultar_dns(self):
        casos = (
            "http://cdn.acme.com/logo.png",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ftp://cdn.acme.com/logo.png",
            "https://user:pass@cdn.acme.com/logo.png",
            "https://cdn.acme.com:8443/logo.png",
            "https:///logo.png",
            "https://cdn.acme.com/lo go.png",
            "https://cdn.acme.com/" + "a" * 2100,
        )
        with mock.patch.object(account_settings, "assert_public_host") as dns:
            for url in casos:
                with self.subTest(url=url[:60]):
                    with self.assertRaises(ValueError):
                        validate_brand_logo_url(url)
        dns.assert_not_called()

    def test_data_image_valido(self):
        self.assertEqual(validate_brand_logo_url(PNG_DATA_URI), PNG_DATA_URI)

    def test_data_image_no_permitido(self):
        casos = (
            "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=",
            "data:text/html;base64,PGgxPmhpPC9oMT4=",
            "data:image/png,sin-base64",
            "data:image/png;base64,@@@",
            "data:image/png;base64,abc",
        )
        for url in casos:
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    validate_brand_logo_url(url)

    def test_data_image_demasiado_grande(self):
        enorme = "data:image/png;base64," + "A" * BRAND_LOGO_MAX_LENGTH
        with self.assertRaisesRegex(ValueError, "tamaño"):
            validate_brand_logo_url(enorme)


class TestSaveBranding(_WithFakeDb):
    def test_guarda_con_merge(self):
        result = save_branding("uid-1", "Acme MSP", "https://cdn.acme.com/logo.png")
        stored = self.db.store["uid-1"]
        self.assertEqual(result, {"brand_name": "Acme MSP", "brand_logo_url": "https://cdn.acme.com/logo.png"})
        self.assertEqual(stored["brand_name"], "Acme MSP")
        self.assertEqual(stored["brand_logo_url"], "https://cdn.acme.com/logo.png")
        self.assertIn("brandingUpdatedAt", stored)
        self.assertEqual(stored["plan"], "agencia")


class TestFirestoreRules(unittest.TestCase):
    """Los campos que escribe el backend no pueden escribirse desde el cliente."""

    def test_campos_de_servidor_bloqueados_en_reglas(self):
        with open("firestore.rules", encoding="utf-8") as handle:
            rules = handle.read()
        block = re.search(r"function serverManagedUserFields\(\) \{(.*?)\}", rules, re.S)
        self.assertIsNotNone(block)
        for field in (
            "apiKeyHash",
            "apiKeyPrefix",
            "apiKeyCreatedAt",
            "brand_name",
            "brand_logo_url",
            "paidAt",
            "subscriptionStatus",
            "stripeCustomerId",
            "stripeSubscriptionId",
            "stripeEventCreated",
        ):
            with self.subTest(field=field):
                self.assertIn(f"'{field}'", block.group(1))
        self.assertIn("affectedKeys()", rules)
        self.assertIn("match /clients/{clientId}", rules)
        self.assertRegex(
            rules,
            r"match /clients/\{clientId\} \{[^}]*allow write: if false;",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
