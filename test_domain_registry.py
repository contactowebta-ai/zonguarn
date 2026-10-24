"""Pruebas de `domain_registry.py`: cuota de dominios aplicada en el servidor."""

from __future__ import annotations

import unittest
from unittest import mock

import domain_registry
from domain_registry import (
    DomainQuotaExceeded,
    _register_in_transaction,
    domain_limit_for,
    quota_message,
    register_domain,
)


# --- Dobles de Firestore (solo lo que usa el modulo) --------------------------


class _Snap:
    def __init__(self, doc_id, data=None):
        self.id = doc_id
        self.exists = data is not None
        self._data = data

    def to_dict(self):
        return dict(self._data or {})


class _DocRef:
    def __init__(self, store, path):
        self.store, self.path = store, path
        self.id = path.rsplit("/", 1)[-1]

    def get(self, transaction=None):
        transaction.reads.append(self.path)
        return _Snap(self.id, self.store.get(self.path))

    def collection(self, name):
        return _CollectionRef(self.store, f"{self.path}/{name}")


class _CollectionRef:
    def __init__(self, store, prefix):
        self.store, self.prefix = store, prefix

    def document(self, doc_id):
        return _DocRef(self.store, f"{self.prefix}/{doc_id}")

    def get(self, transaction=None):
        transaction.reads.append(self.prefix + "/*")
        return [
            _Snap(path.rsplit("/", 1)[-1], data)
            for path, data in self.store.items()
            if path.rpartition("/")[0] == self.prefix
        ]


class _Transaction:
    def __init__(self, store):
        self.store = store
        self.reads = []
        self.writes = []

    def set(self, ref, data):
        # Regla de Firestore: en una transaccion, lecturas antes que escrituras.
        assert self.reads, "set() antes de leer rompe el contrato transaccional"
        self.writes.append(ref.path)
        self.store[ref.path] = dict(data)


class _Db:
    def __init__(self, store):
        self.store = store

    def collection(self, name):
        return _CollectionRef(self.store, name)

    def transaction(self):
        return _Transaction(self.store)


def _domains(uid, *names):
    return {f"users/{uid}/domains/{d}": {"domain": d, "scanCount": 1} for d in names}


# --- Limites --------------------------------------------------------------------


class TestLimits(unittest.TestCase):
    def test_tabla_de_limites(self):
        self.assertEqual(domain_limit_for("free"), 1)
        self.assertEqual(domain_limit_for("starter"), 1)
        self.assertEqual(domain_limit_for("business"), 1)
        self.assertEqual(domain_limit_for("agencia"), 25)

    def test_plan_desconocido_o_vacio_es_free(self):
        for plan in ("", None, "enterprise", "  AGENCIA  "):
            with self.subTest(plan=plan):
                esperado = 25 if str(plan or "").strip().lower() == "agencia" else 1
                self.assertEqual(domain_limit_for(plan), esperado)

    def test_coincide_con_permissions_js(self):
        import re
        from pathlib import Path

        js = Path(__file__).with_name("permissions.js").read_text(encoding="utf-8")
        bloque = re.search(r"PLAN_DOMAIN_LIMIT = Object\.freeze\(\{(.*?)\}\)", js, re.S)
        self.assertIsNotNone(bloque, "PLAN_DOMAIN_LIMIT no encontrado en permissions.js")
        en_js = dict(re.findall(r"(\w+):\s*(\d+)", bloque.group(1)))
        self.assertEqual(
            {k: int(v) for k, v in en_js.items()},
            domain_registry.PLAN_DOMAIN_LIMIT,
            "permissions.js y domain_registry.py deben declarar los mismos limites",
        )

    def test_mensaje_de_cuota(self):
        self.assertIn("Starter", quota_message("starter", 1))
        self.assertIn("Agencia", quota_message("starter", 1))
        self.assertIn("25", quota_message("agencia", 25))


# --- Cuerpo transaccional --------------------------------------------------------


class TestRegisterInTransaction(unittest.TestCase):
    def _run(self, store, uid, domain, plan):
        db = _Db(store)
        tx = db.transaction()
        domains_ref = db.collection("users").document(uid).collection("domains")
        return tx, _register_in_transaction(
            tx, domains_ref, domains_ref.document(domain),
            domain=domain, plan=plan, limit=domain_limit_for(plan),
        )

    def test_primer_dominio_se_crea(self):
        store = {}
        tx, result = self._run(store, "u1", "empresa.com", "free")
        self.assertTrue(result.created)
        self.assertEqual((result.count, result.limit), (1, 1))
        doc = store["users/u1/domains/empresa.com"]
        self.assertEqual(doc["domain"], "empresa.com")
        self.assertEqual(doc["scanCount"], 0)
        self.assertEqual(doc["createdBy"], "api")
        # lastScanAt se fija para que el cliente, que ordena por el, lo vea.
        self.assertIn("lastScanAt", doc)
        self.assertEqual(tx.writes, ["users/u1/domains/empresa.com"])

    def test_segundo_dominio_en_starter_es_rechazado(self):
        store = _domains("u1", "empresa.com")
        with self.assertRaises(DomainQuotaExceeded) as ctx:
            self._run(store, "u1", "otra.com", "starter")
        self.assertEqual((ctx.exception.count, ctx.exception.limit), (1, 1))
        self.assertNotIn("users/u1/domains/otra.com", store)

    def test_dominio_existente_es_idempotente_y_no_consume_cuota(self):
        store = _domains("u1", "empresa.com")
        tx, result = self._run(store, "u1", "empresa.com", "starter")
        self.assertFalse(result.created)
        self.assertEqual(result.count, 1)
        self.assertEqual(tx.writes, [])
        # No se pisa el documento existente (scanCount se conserva).
        self.assertEqual(store["users/u1/domains/empresa.com"]["scanCount"], 1)

    def test_agencia_admite_25_y_rechaza_el_26(self):
        store = _domains("msp", *(f"d{i}.com" for i in range(24)))
        _, result = self._run(store, "msp", "d24.com", "agencia")
        self.assertTrue(result.created)
        self.assertEqual(result.count, 25)
        with self.assertRaises(DomainQuotaExceeded):
            self._run(store, "msp", "d25.com", "agencia")

    def test_la_cuota_es_por_usuario(self):
        store = {**_domains("u1", "a.com"), **_domains("u2", "b.com")}
        _, result = self._run(store, "u3", "c.com", "free")
        self.assertTrue(result.created)

    def test_las_lecturas_preceden_a_la_escritura(self):
        tx, _ = self._run({}, "u1", "empresa.com", "free")
        self.assertEqual(tx.reads[-1], "users/u1/domains/*")


# --- Envoltura publica -----------------------------------------------------------


class TestRegisterDomain(unittest.TestCase):
    def _patched(self, store):
        return (
            mock.patch.object(domain_registry, "init_firebase_admin", return_value=_Db(store)),
            # El decorador real necesita un cliente de Firestore; aqui basta
            # con ejecutar la funcion con la transaccion falsa.
            mock.patch.object(domain_registry, "_transactional", lambda fn: fn),
        )

    def test_normaliza_y_registra(self):
        store = {}
        p1, p2 = self._patched(store)
        with p1, p2:
            result = register_domain("u1", "  Empresa.COM ", "starter")
        self.assertEqual(result.domain, "empresa.com")
        self.assertTrue(result.created)
        self.assertEqual(result.plan, "starter")

    def test_plan_desconocido_cuenta_como_free(self):
        store = _domains("u1", "a.com")
        p1, p2 = self._patched(store)
        with p1, p2, self.assertRaises(DomainQuotaExceeded) as ctx:
            register_domain("u1", "b.com", "gold")
        self.assertEqual(ctx.exception.plan, "free")

    def test_uid_o_dominio_vacios(self):
        for uid, domain in (("", "a.com"), ("u1", ""), ("u1", "   ")):
            with self.subTest(uid=uid, domain=domain):
                with self.assertRaises(ValueError):
                    register_domain(uid, domain, "free")

    def test_un_fallo_de_firestore_se_propaga(self):
        with mock.patch.object(
            domain_registry, "init_firebase_admin", side_effect=RuntimeError("ADC missing")
        ):
            with self.assertRaises(RuntimeError):
                register_domain("u1", "a.com", "free")

    def test_usa_el_decorador_transaccional(self):
        # Garantia de que la cuota se evalua dentro de una transaccion y no
        # con un conteo suelto que una carrera podria sortear.
        usado = {"decorado": False}

        def fake_transactional(fn):
            usado["decorado"] = True
            return fn

        with mock.patch.object(domain_registry, "init_firebase_admin", return_value=_Db({})), \
             mock.patch.object(domain_registry, "_transactional", fake_transactional):
            register_domain("u1", "a.com", "free")
        self.assertTrue(usado["decorado"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
