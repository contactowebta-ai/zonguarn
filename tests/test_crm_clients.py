"""Pruebas del CRM Agencia (`api/crm_clients.py`) y su frontera HTTP.

Firestore se sustituye por un doble en memoria. Las rutas exigen plan
Agencia activo; un Business o un Bearer inválido no tocan la colección.

Ejecutar: python -m unittest tests.test_crm_clients -v
"""

from __future__ import annotations

import logging
import unittest
from unittest import mock

from fastapi.testclient import TestClient
from firebase_admin.auth import InvalidIdTokenError
from pydantic import ValidationError

import main
from api import crm_clients, deps
from api.crm_clients import ClientIn

logging.getLogger("zonguarn.crm").setLevel(logging.CRITICAL)
logging.getLogger("zonguarn.api").setLevel(logging.CRITICAL)

CLIENTS_URL = "/api/v1/clients"
BEARER = {"Authorization": "Bearer firebase-token"}
AGENCIA = {"plan": "agencia", "subscriptionStatus": "active"}
BUSINESS = {"plan": "business", "subscriptionStatus": "active"}


# ---------------------------------------------------------------------------
# Firestore falso
# ---------------------------------------------------------------------------


class _Snap:
    def __init__(self, doc_id: str, data: dict | None, ref=None) -> None:
        self.id = doc_id
        self.exists = data is not None
        self._data = data
        self.reference = ref

    def to_dict(self) -> dict:
        return dict(self._data or {})


class _Doc:
    def __init__(self, store: dict, path: str) -> None:
        self.store = store
        self.path = path
        self.id = path.rsplit("/", 1)[-1]

    def get(self):
        return _Snap(self.id, self.store.get(self.path), ref=self)

    def set(self, data, merge=False):
        current = dict(self.store.get(self.path) or {}) if merge else {}
        current.update(data)
        self.store[self.path] = current

    def update(self, data):
        current = dict(self.store[self.path])
        for key, value in data.items():
            if value is crm_clients.firestore.DELETE_FIELD:
                current.pop(key, None)
            else:
                current[key] = value
        self.store[self.path] = current

    def collection(self, name: str):
        return _Col(self.store, f"{self.path}/{name}")


class _Col:
    def __init__(self, store: dict, prefix: str, filters=()) -> None:
        self.store = store
        self.prefix = prefix
        self.filters = tuple(filters)
        self._auto = 0

    def document(self, doc_id: str | None = None) -> _Doc:
        if doc_id is None:
            self._auto += 1
            doc_id = f"cli-{self._auto}"
        return _Doc(self.store, f"{self.prefix}/{doc_id}")

    def stream(self):
        for path, data in list(self.store.items()):
            parent, _, doc_id = path.rpartition("/")
            if parent != self.prefix:
                continue
            if all(data.get(field) == value for field, value in self.filters):
                yield _Snap(doc_id, data, ref=_Doc(self.store, path))

    def where(self, field: str, op: str, value):
        assert op == "=="
        return _Col(self.store, self.prefix, self.filters + ((field, value),))


class _Batch:
    def __init__(self, store: dict) -> None:
        self.store = store
        self.ops: list = []

    def update(self, ref, data):
        self.ops.append(("update", ref, data))

    def delete(self, ref):
        self.ops.append(("delete", ref, None))

    def commit(self):
        for kind, ref, data in self.ops:
            if kind == "delete":
                self.store.pop(ref.path, None)
            else:
                ref.update(data)


class FakeDb:
    def __init__(self, store: dict | None = None) -> None:
        self.store = store if store is not None else {}

    def collection(self, name: str) -> _Col:
        return _Col(self.store, name)

    def batch(self) -> _Batch:
        return _Batch(self.store)


# ---------------------------------------------------------------------------
# Modelo y persistencia
# ---------------------------------------------------------------------------


class TestClientIn(unittest.TestCase):
    def test_normaliza(self):
        client = ClientIn(name="  Ferretería   López ", email="IT@Ferreteria.MX", company="  S.A. ")
        self.assertEqual(client.name, "Ferretería López")
        self.assertEqual(client.email, "it@ferreteria.mx")
        self.assertEqual(client.company, "S.A.")

    def test_name_obligatorio(self):
        with self.assertRaises(ValidationError):
            ClientIn(name="   ")

    def test_email_invalido(self):
        with self.assertRaises(ValidationError):
            ClientIn(name="Acme", email="sin-arroba")


class TestCrmStore(unittest.TestCase):
    def setUp(self) -> None:
        self.db = FakeDb()
        patcher = mock.patch.object(crm_clients, "init_firebase_admin", return_value=self.db)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_crud(self):
        created = crm_clients.create_client("uid-1", ClientIn(name="Acme", email="a@acme.com"))
        self.assertTrue(created["id"].startswith("cli-"))
        self.assertEqual(created["name"], "Acme")
        self.assertIsNotNone(created["createdAt"])

        listed = crm_clients.list_clients("uid-1")
        self.assertEqual(len(listed), 1)
        self.assertEqual(crm_clients.get_client("uid-1", created["id"])["email"], "a@acme.com")

        updated = crm_clients.update_client(
            "uid-1", created["id"], ClientIn(name="Acme MSP", company="Grupo")
        )
        self.assertEqual(updated["name"], "Acme MSP")
        self.assertEqual(updated["company"], "Grupo")

        self.assertIsNone(crm_clients.update_client("uid-1", "nope", ClientIn(name="X")))
        self.assertIsNone(crm_clients.delete_client("uid-1", "nope"))
        self.assertEqual(crm_clients.delete_client("uid-1", created["id"]), 0)
        self.assertIsNone(crm_clients.get_client("uid-1", created["id"]))

    def test_borrar_desasocia_dominios(self):
        self.db.store = {
            "users/uid-1/clients/cli-1": {"name": "Acme"},
            "users/uid-1/domains/a.com": {"domain": "a.com", "clientId": "cli-1"},
            "users/uid-1/domains/b.com": {"domain": "b.com", "clientId": "otro"},
        }
        unlinked = crm_clients.delete_client("uid-1", "cli-1")
        self.assertEqual(unlinked, 1)
        self.assertNotIn("clientId", self.db.store["users/uid-1/domains/a.com"])
        self.assertEqual(self.db.store["users/uid-1/domains/b.com"]["clientId"], "otro")
        self.assertNotIn("users/uid-1/clients/cli-1", self.db.store)

    def test_tope(self):
        with mock.patch.object(crm_clients, "MAX_CLIENTS", 1):
            crm_clients.create_client("uid-1", ClientIn(name="Uno"))
            with self.assertRaises(crm_clients.ClientLimitReached):
                crm_clients.create_client("uid-1", ClientIn(name="Dos"))


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------


class _HttpCase(unittest.TestCase):
    profile = AGENCIA

    def setUp(self) -> None:
        self.db = FakeDb()
        self.token_mock = self._patch(
            deps, "verify_firebase_id_token", return_value={"uid": "uid-1"}
        )
        self.profile_mock = self._patch(deps, "get_user_profile", return_value=dict(self.profile))
        self._patch(crm_clients, "init_firebase_admin", return_value=self.db)
        self.client = TestClient(main.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)

    def _patch(self, target, name, **kwargs):
        patcher = mock.patch.object(target, name, **kwargs)
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked


class TestCrmHttp(_HttpCase):
    def test_lista_vacia(self):
        respuesta = self.client.get(CLIENTS_URL, headers=BEARER)
        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(respuesta.json()["clients"], [])
        self.assertEqual(respuesta.json()["count"], 0)

    def test_ciclo_completo(self):
        created = self.client.post(
            CLIENTS_URL, json={"name": "Ferretería López", "email": "it@ferre.mx"}, headers=BEARER
        )
        self.assertEqual(created.status_code, 201)
        client_id = created.json()["id"]
        self.assertEqual(created.json()["name"], "Ferretería López")
        self.assertEqual(created.json()["email"], "it@ferre.mx")
        self.assertIn("createdAt", created.json())

        listed = self.client.get(CLIENTS_URL, headers=BEARER)
        self.assertEqual(listed.json()["count"], 1)

        detail = self.client.get(f"{CLIENTS_URL}/{client_id}", headers=BEARER)
        self.assertEqual(detail.json()["id"], client_id)

        updated = self.client.put(
            f"{CLIENTS_URL}/{client_id}",
            json={"name": "Ferretería López SA", "company": "Grupo"},
            headers=BEARER,
        )
        self.assertEqual(updated.status_code, 200)
        self.assertEqual(updated.json()["company"], "Grupo")

        deleted = self.client.delete(f"{CLIENTS_URL}/{client_id}", headers=BEARER)
        self.assertEqual(deleted.status_code, 204)
        self.assertEqual(self.client.get(f"{CLIENTS_URL}/{client_id}", headers=BEARER).status_code, 404)

    def test_inexistente_es_404(self):
        self.assertEqual(
            self.client.get(f"{CLIENTS_URL}/cli-404", headers=BEARER).status_code, 404
        )
        self.assertEqual(
            self.client.delete(f"{CLIENTS_URL}/cli-404", headers=BEARER).status_code, 404
        )

    def test_id_invalido_es_404(self):
        self.assertEqual(
            self.client.get(f"{CLIENTS_URL}/../users", headers=BEARER).status_code, 404
        )

    def test_sin_sesion_es_401(self):
        self.assertEqual(self.client.get(CLIENTS_URL).status_code, 401)

    def test_distingue_fallo_de_firebase_de_token_invalido(self):
        for exc, esperado in (
            (deps.FirebaseUnavailable("ADC missing"), 503),
            (InvalidIdTokenError("caducado"), 401),
        ):
            with self.subTest(esperado=esperado):
                self.token_mock.side_effect = exc
                respuesta = self.client.get(CLIENTS_URL, headers=BEARER)
                self.assertEqual(respuesta.status_code, esperado)
                self.assertNotIn("ADC", respuesta.text)
        self.profile_mock.assert_not_called()

    def test_business_es_403(self):
        self.profile_mock.return_value = BUSINESS
        respuesta = self.client.post(CLIENTS_URL, json={"name": "X"}, headers=BEARER)
        self.assertEqual(respuesta.status_code, 403)
        self.assertEqual(self.db.store, {})

    def test_nombre_vacio_es_400(self):
        respuesta = self.client.post(CLIENTS_URL, json={"name": "  "}, headers=BEARER)
        self.assertEqual(respuesta.status_code, 400)


if __name__ == "__main__":
    unittest.main(verbosity=2)
