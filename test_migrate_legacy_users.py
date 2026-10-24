"""Pruebas de `scripts/migrate_legacy_users.py` con un Firestore falso."""

from __future__ import annotations

import importlib.util
import io
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

# El script no es un paquete importable: se carga por ruta. Debe registrarse en
# sys.modules antes de ejecutarlo o `dataclass` no resuelve sus anotaciones.
_SCRIPT = Path(__file__).resolve().parent / "scripts" / "migrate_legacy_users.py"
_spec = importlib.util.spec_from_file_location("migrate_legacy_users", _SCRIPT)
migrate = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
sys.modules[_spec.name] = migrate
_spec.loader.exec_module(migrate)


# --- Firestore falso: solo lo que usa el script ------------------------------


class _Snap:
    def __init__(self, doc_id, data):
        self.id = doc_id
        self._data = data

    def to_dict(self):
        return dict(self._data)


class _Query:
    def __init__(self, store, prefix, filters=()):
        self.store, self.prefix, self.filters = store, prefix, tuple(filters)

    def where(self, field, op, value):
        assert op == "=="
        return _Query(self.store, self.prefix, self.filters + ((field, value),))

    def limit(self, _n):
        return self

    def _matches(self):
        out = []
        for path, data in self.store.items():
            parent, _, doc_id = path.rpartition("/")
            if parent != self.prefix:
                continue
            if all(data.get(f) == v for f, v in self.filters):
                out.append(_Snap(doc_id, data))
        return out

    def get(self):
        return self._matches()

    def stream(self):
        yield from self._matches()


class _Doc:
    def __init__(self, store, path):
        self.store, self.path = store, path

    def collection(self, name):
        return _Collection(self.store, f"{self.path}/{name}")


class _Collection(_Query):
    def document(self, doc_id):
        return _Doc(self.store, f"{self.prefix}/{doc_id}")


class _Batch:
    def __init__(self, store):
        self.store = store
        self.pending = []
        self.commits = 0

    def update(self, ref, data):
        self.pending.append((ref.path, data))

    def commit(self):
        for path, data in self.pending:
            self.store[path].update(data)
        self.pending = []
        self.commits += 1


class _Db:
    def __init__(self, store):
        self.store = store
        self.batches = []

    def collection(self, name):
        return _Collection(self.store, name)

    def batch(self):
        batch = _Batch(self.store)
        self.batches.append(batch)
        return batch


def _store(**users):
    """Atajo: `_store(uid=dict(...))` crea `users/uid`."""
    return {f"users/{uid}": data for uid, data in users.items()}


# --- Criterio puro ------------------------------------------------------------


class TestDecide(unittest.TestCase):
    def _decide(self, data, paid=False):
        return migrate.decide("uid", data, lambda _uid: paid)

    def test_starter_sin_nada_se_migra(self):
        d = self._decide({"plan": "starter", "email": "a@b.com"})
        self.assertTrue(d.migrate)

    def test_paid_at_conserva(self):
        d = self._decide({"plan": "starter", "paidAt": "2026-10-01"})
        self.assertFalse(d.migrate)
        self.assertIn("paidAt", d.reason)

    def test_suscripcion_activa_conserva(self):
        for status in ("active", "trialing", "ACTIVE"):
            with self.subTest(status=status):
                d = self._decide({"plan": "starter", "subscriptionStatus": status})
                self.assertFalse(d.migrate)

    def test_suscripcion_cancelada_no_basta(self):
        d = self._decide({"plan": "starter", "subscriptionStatus": "canceled"})
        self.assertTrue(d.migrate)

    def test_pago_confirmado_en_customers_conserva(self):
        d = self._decide({"plan": "starter"}, paid=True)
        self.assertFalse(d.migrate)

    def test_no_consulta_pagos_si_el_documento_ya_basta(self):
        pagos = mock.Mock(return_value=False)
        migrate.decide("uid", {"plan": "starter", "paidAt": "x"}, pagos)
        pagos.assert_not_called()

    def test_otros_planes_nunca_se_tocan(self):
        for plan in ("free", "business", "agencia", ""):
            with self.subTest(plan=plan):
                d = self._decide({"plan": plan})
                self.assertFalse(d.migrate)


class TestPaymentLookup(unittest.TestCase):
    def test_detecta_pago_starter_cobrado(self):
        db = _Db({"customers/u1/payments/cs": {"plan": "starter", "status": "paid"}})
        self.assertTrue(migrate.has_confirmed_starter_payment(db, "u1"))

    def test_pago_no_cobrado_no_cuenta(self):
        db = _Db({"customers/u1/payments/cs": {"plan": "starter", "status": "unpaid"}})
        self.assertFalse(migrate.has_confirmed_starter_payment(db, "u1"))

    def test_error_de_lectura_conserva_el_plan(self):
        db = mock.Mock()
        db.collection.side_effect = RuntimeError("firestore caído")
        # Ante la duda, True = "tiene pago" = no migrar.
        self.assertTrue(migrate.has_confirmed_starter_payment(db, "u1"))


# --- Flujo completo -----------------------------------------------------------


class TestRun(unittest.TestCase):
    def setUp(self):
        self.store = _store(
            legacy={"plan": "starter", "email": "viejo@empresa.com"},
            pagado={"plan": "starter", "paidAt": "2026-10-01", "email": "p@e.com"},
            biz={"plan": "business", "subscriptionStatus": "active"},
            nuevo={"plan": "free"},
        )
        self.store["customers/con_pago/payments/cs_1"] = {"plan": "starter", "status": "paid"}
        self.store["users/con_pago"] = {"plan": "starter"}
        self.db = _Db(self.store)

    def _run(self, *argv):
        out = io.StringIO()
        with mock.patch.object(migrate, "init_firebase_admin", return_value=self.db), \
             mock.patch("firebase_admin.firestore.SERVER_TIMESTAMP", "TS"), \
             redirect_stdout(out):
            code = migrate.main(list(argv))
        return code, out.getvalue()

    def test_dry_run_no_escribe(self):
        code, out = self._run("--dry-run")
        self.assertEqual(code, 0)
        self.assertEqual(self.store["users/legacy"]["plan"], "starter")
        self.assertEqual(self.db.batches, [])
        self.assertIn("[DRY-RUN]", out)
        self.assertIn("legacy", out)
        self.assertIn("migrar a 'free': 1", out)

    def test_aplica_solo_a_los_que_corresponde(self):
        code, _ = self._run()
        self.assertEqual(code, 0)
        self.assertEqual(self.store["users/legacy"]["plan"], "free")
        self.assertEqual(self.store["users/legacy"]["legacyPlan"], "starter")
        self.assertEqual(self.store["users/legacy"]["migratedAt"], "TS")
        # Los demás quedan intactos.
        self.assertEqual(self.store["users/pagado"]["plan"], "starter")
        self.assertEqual(self.store["users/con_pago"]["plan"], "starter")
        self.assertEqual(self.store["users/biz"]["plan"], "business")
        self.assertEqual(self.store["users/nuevo"]["plan"], "free")

    def test_es_idempotente(self):
        self._run()
        code, out = self._run()
        self.assertEqual(code, 0)
        self.assertIn("migrar a 'free': 0", out)

    def test_divide_en_lotes(self):
        store = _store(**{f"u{i}": {"plan": "starter"} for i in range(5)})
        db = _Db(store)
        decisions = migrate.plan_migration(db)
        with mock.patch.object(migrate, "BATCH_SIZE", 2), \
             mock.patch("firebase_admin.firestore.SERVER_TIMESTAMP", "TS"):
            written = migrate.apply_migration(db, decisions)
        self.assertEqual(written, 5)
        self.assertEqual(len(db.batches), 3)
        self.assertTrue(all(v["plan"] == "free" for v in store.values()))

    def test_sin_credenciales_devuelve_2(self):
        with mock.patch.object(
            migrate, "init_firebase_admin", side_effect=RuntimeError("sin ADC")
        ), redirect_stdout(io.StringIO()):
            self.assertEqual(migrate.main(["--dry-run"]), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
