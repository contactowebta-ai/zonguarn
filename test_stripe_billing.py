"""Pruebas del marcado de pago en Firestore (`stripe_billing.py`)."""

from __future__ import annotations

import unittest
from unittest import mock

import stripe_billing


class _FakeSnapshot:
    def __init__(self, data=None, exists=True):
        self._data = data or {}
        self.exists = exists

    def to_dict(self):
        return dict(self._data)


class _FakeDocument:
    def __init__(self, store, path):
        self.store = store
        self.path = path

    def set(self, data, merge=False):
        current = self.store.get(self.path, {})
        current.update(data)
        self.store[self.path] = current

    def get(self):
        if self.path not in self.store:
            return _FakeSnapshot(exists=False)
        return _FakeSnapshot(self.store[self.path])

    def collection(self, name):
        return _FakeCollection(self.store, f"{self.path}/{name}")


class _FakeCollection:
    def __init__(self, store, prefix):
        self.store = store
        self.prefix = prefix

    def document(self, doc_id):
        return _FakeDocument(self.store, f"{self.prefix}/{doc_id}")

    def where(self, *args, **kwargs):
        return self

    def limit(self, _n):
        return self

    def get(self):
        return []


class _FakeClient:
    def __init__(self, store):
        self.store = store

    def collection(self, name):
        return _FakeCollection(self.store, name)


class TestApplyCheckoutCompleted(unittest.TestCase):
    def test_actualiza_usuario_y_pago_por_email_e_uid(self):
        store = {"users/uid-1": {"plan": "starter", "email": "pago@empresa.com"}}
        db = _FakeClient(store)

        session = {
            "id": "cs_test",
            "client_reference_id": "uid-1",
            "customer_email": "pago@empresa.com",
            "customer": "cus_1",
            "mode": "payment",
            "payment_status": "paid",
            "amount_total": 1900,
            "currency": "usd",
            "metadata": {"productId": "prod_VAH61vnYjVVezY"},
        }

        with mock.patch.object(stripe_billing, "_init_firebase", return_value=db):
            stripe_billing.apply_checkout_session_completed(session)

        self.assertEqual(store["customers/uid-1"]["subscriptionStatus"], "active")
        self.assertEqual(store["customers/uid-1"]["email"], "pago@empresa.com")
        self.assertEqual(store["customers/uid-1/payments/cs_test"]["status"], "paid")
        self.assertEqual(store["users/uid-1"]["subscriptionStatus"], "active")
        self.assertEqual(store["users/uid-1"]["plan"], "starter")

    def test_suscripcion_business_sube_el_plan(self):
        store = {"users/uid-2": {"plan": "starter"}}
        db = _FakeClient(store)

        session = {
            "id": "cs_sub",
            "client_reference_id": "uid-2",
            "customer_details": {"email": "msp@empresa.com"},
            "mode": "subscription",
            "subscription": "sub_99",
            "metadata": {"productId": "prod_VAH72CuOqvoCPh"},
        }

        with mock.patch.object(stripe_billing, "_init_firebase", return_value=db):
            stripe_billing.apply_checkout_session_completed(session)

        self.assertEqual(store["users/uid-2"]["plan"], "business")
        self.assertEqual(store["customers/uid-2/subscriptions/sub_99"]["status"], "active")

    def test_sin_uid_ni_email_no_escribe(self):
        store = {}
        db = _FakeClient(store)

        with mock.patch.object(stripe_billing, "_init_firebase", return_value=db):
            stripe_billing.apply_checkout_session_completed({"id": "cs_x"})

        self.assertEqual(store, {})

    def test_asigna_plan_buscando_por_email(self):
        store = {}
        db = _FakeClient(store)
        session = {
            "id": "cs_mail",
            "customer_email": "pago@empresa.com",
            "mode": "subscription",
            "subscription": "sub_biz",
            "metadata": {"catalogId": "prod_VAH72CuOqvoCPh"},
        }

        with mock.patch.object(stripe_billing, "_init_firebase", return_value=db), \
             mock.patch.object(stripe_billing, "_uid_from_email", return_value="uid-mail"):
            stripe_billing.apply_checkout_session_completed(session)

        self.assertEqual(store["users/uid-mail"]["plan"], "business")
        self.assertEqual(store["users/uid-mail"]["email"], "pago@empresa.com")


class TestGetUserProfile(unittest.TestCase):
    def test_devuelve_el_documento(self):
        store = {"users/uid-1": {"plan": "agencia", "email": "msp@empresa.com"}}
        db = _FakeClient(store)
        with mock.patch.object(stripe_billing, "init_firebase_admin", return_value=db):
            data = stripe_billing.get_user_profile("uid-1")
        self.assertEqual(data["plan"], "agencia")

    def test_none_si_no_existe(self):
        db = _FakeClient({})
        with mock.patch.object(stripe_billing, "init_firebase_admin", return_value=db):
            self.assertIsNone(stripe_billing.get_user_profile("uid-x"))

    def test_propaga_el_error_de_firestore(self):
        with mock.patch.object(
            stripe_billing,
            "init_firebase_admin",
            side_effect=RuntimeError("ADC missing"),
        ):
            with self.assertRaises(RuntimeError):
                stripe_billing.get_user_profile("uid-1")


if __name__ == "__main__":
    unittest.main(verbosity=2)
