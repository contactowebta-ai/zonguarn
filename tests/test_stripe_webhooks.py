"""Pruebas de `api/stripe_webhooks.py`.

Stripe y Firestore se aislan con `unittest.mock`. El requisito explícito:
una firma inválida (o ausente) nunca llega al handler y responde 400.

Ejecutar: python -m unittest tests.test_stripe_webhooks -v
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
import unittest
from datetime import datetime, timezone
from unittest import mock

import stripe
from fastapi.testclient import TestClient

import main
import stripe_billing
from api import stripe_webhooks
from stripe_billing import FREE_PLAN, plan_grants_access

logging.getLogger("zonguarn.stripe.webhooks").setLevel(logging.CRITICAL)
logging.getLogger("zonguarn.api").setLevel(logging.CRITICAL)

WEBHOOK_URL = "/api/v1/webhooks/stripe"
SECRET = "whsec_test_bloque_c"
ENV = {"STRIPE_WEBHOOK_SECRET": SECRET}


class _Snap:
    def __init__(self, doc_id: str, data: dict | None) -> None:
        self.id = doc_id
        self.exists = data is not None
        self._data = data

    def to_dict(self) -> dict:
        return dict(self._data or {})


class _Doc:
    def __init__(self, store: dict, path: str) -> None:
        self.store = store
        self.path = path
        self.id = path.rsplit("/", 1)[-1]

    def get(self, transaction=None):
        if transaction is not None:
            transaction.reads.append(self.path)
        return _Snap(self.id, self.store.get(self.path))

    def set(self, data, merge=False):
        _Tx(self.store).set(self, data, merge=merge)

    def collection(self, name: str):
        return _Col(self.store, f"{self.path}/{name}")


class _Col:
    def __init__(self, store: dict, prefix: str, filters=()) -> None:
        self.store = store
        self.prefix = prefix
        self.filters = tuple(filters)

    def document(self, doc_id: str) -> _Doc:
        return _Doc(self.store, f"{self.prefix}/{doc_id}")

    def where(self, field: str, op: str, value):
        assert op == "=="
        return _Col(self.store, self.prefix, self.filters + ((field, value),))

    def limit(self, _n):
        return self

    def get(self):
        matches = []
        for path, data in self.store.items():
            parent, _, doc_id = path.rpartition("/")
            if parent != self.prefix:
                continue
            if all(data.get(field) == value for field, value in self.filters):
                matches.append(_Snap(doc_id, data))
        return matches


class _Tx:
    def __init__(self, store: dict) -> None:
        self.store = store
        self.reads: list[str] = []
        self.writes: list[tuple[str, dict]] = []

    def set(self, ref, data, merge=False):
        self.writes.append((ref.path, dict(data)))
        current = dict(self.store.get(ref.path) or {}) if merge else {}
        for key, value in data.items():
            if value is stripe_webhooks.firestore.DELETE_FIELD:
                current.pop(key, None)
            else:
                current[key] = value
        self.store[ref.path] = current


class FakeDb:
    def __init__(self, store: dict) -> None:
        self.store = store

    def collection(self, name: str) -> _Col:
        return _Col(self.store, name)

    def transaction(self) -> _Tx:
        return _Tx(self.store)


def _event(event_type, *, customer="cus_1", status="active", created=1_700_000_000, **extra):
    subscription = {
        "id": extra.pop("subscription_id", "sub_1"),
        "customer": customer,
        "status": status,
        "current_period_start": 1_700_000_100,
        "metadata": extra.pop("metadata", {"productId": "prod_VtbHC03ofwbD4j"}),
        **extra,
    }
    return {
        "id": "evt_1",
        "type": event_type,
        "created": created,
        "data": {"object": subscription},
    }


class TestFindUserByCustomer(unittest.TestCase):
    def test_resuelve_por_stripe_customer_id(self):
        db = FakeDb({"users/uid-1": {"stripeCustomerId": "cus_1", "plan": "business"}})
        self.assertEqual(stripe_webhooks.find_user_by_customer(db, "cus_1"), "uid-1")

    def test_colision_no_autentica(self):
        db = FakeDb(
            {
                "users/a": {"stripeCustomerId": "cus_1"},
                "users/b": {"stripeCustomerId": "cus_1"},
            }
        )
        with self.assertLogs("zonguarn.stripe.webhooks", level="ERROR"):
            self.assertIsNone(stripe_webhooks.find_user_by_customer(db, "cus_1"))

    def test_sin_stripe_customer_id_no_resuelve(self):
        db = FakeDb({"customers/uid-legacy": {"stripeId": "cus_old"}})
        self.assertIsNone(stripe_webhooks.find_user_by_customer(db, "cus_old"))


class TestHandleSubscriptionEvent(unittest.TestCase):
    def setUp(self) -> None:
        self.store = {
            "users/uid-1": {
                "plan": "business",
                "subscriptionStatus": "active",
                "stripeCustomerId": "cus_1",
            }
        }
        self.db = FakeDb(self.store)
        patcher = mock.patch.object(stripe_webhooks, "init_firebase_admin", return_value=self.db)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(stripe_webhooks, "_transactional", lambda fn: fn)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(
            stripe_webhooks, "_fallback_plan_after_revocation", return_value=FREE_PLAN
        )
        self.fallback = patcher.start()
        self.addCleanup(patcher.stop)

    def test_updated_activa_escribe_plan_estado_y_paid_at(self):
        outcome = stripe_webhooks.handle_subscription_event(
            _event("customer.subscription.updated")
        )
        self.assertEqual(outcome, "updated")
        user = self.store["users/uid-1"]
        self.assertEqual(user["plan"], "business")
        self.assertEqual(user["subscriptionStatus"], "active")
        self.assertEqual(user["stripeCustomerId"], "cus_1")
        self.assertEqual(user["stripeSubscriptionId"], "sub_1")
        self.assertIsInstance(user["paidAt"], datetime)
        self.assertEqual(user["paidAt"].tzinfo, timezone.utc)

    def test_deleted_revierte_a_free_y_borra_paid_at(self):
        self.store["users/uid-1"]["paidAt"] = datetime.now(timezone.utc)
        outcome = stripe_webhooks.handle_subscription_event(
            _event("customer.subscription.deleted", status="canceled")
        )
        self.assertEqual(outcome, "updated")
        user = self.store["users/uid-1"]
        self.assertEqual(user["plan"], "free")
        self.assertEqual(user["subscriptionStatus"], "canceled")
        self.assertNotIn("paidAt", user)
        self.fallback.assert_called_once()

    def test_deleted_conserva_paid_at_si_cae_a_starter(self):
        paid = datetime(2026, 1, 15, tzinfo=timezone.utc)
        self.store["users/uid-1"]["paidAt"] = paid
        self.fallback.return_value = "starter"
        outcome = stripe_webhooks.handle_subscription_event(
            _event("customer.subscription.deleted", status="canceled")
        )
        self.assertEqual(outcome, "updated")
        user = self.store["users/uid-1"]
        self.assertEqual(user["plan"], "starter")
        self.assertEqual(user["paidAt"], paid)

    def test_deleted_restaura_paid_at_desde_pago_starter(self):
        restored = datetime(2026, 2, 1, tzinfo=timezone.utc)
        self.fallback.return_value = "starter"
        with mock.patch.object(
            stripe_webhooks, "starter_paid_at_from_payment", return_value=restored
        ):
            outcome = stripe_webhooks.handle_subscription_event(
                _event("customer.subscription.deleted", status="canceled")
            )
        self.assertEqual(outcome, "updated")
        user = self.store["users/uid-1"]
        self.assertEqual(user["plan"], "starter")
        self.assertEqual(user["paidAt"], restored)

    def test_customer_desconocido_se_registra_y_no_escribe(self):
        self.store.clear()
        with self.assertLogs("zonguarn.stripe.webhooks", level="WARNING") as logs:
            outcome = stripe_webhooks.handle_subscription_event(
                _event("customer.subscription.updated", customer="cus_ghost")
            )
        self.assertEqual(outcome, "unknown_customer")
        self.assertTrue(any("cus_ghost" in line for line in logs.output))
        self.assertEqual(self.store, {})

    def test_evento_viejo_se_descarta(self):
        self.store["users/uid-1"]["stripeEventCreated"] = 9_999_999_999
        outcome = stripe_webhooks.handle_subscription_event(
            _event("customer.subscription.updated", created=1)
        )
        self.assertEqual(outcome, "stale_event")
        self.assertEqual(self.store["users/uid-1"]["plan"], "business")

    def test_cancelar_otra_suscripcion_no_toca_el_plan(self):
        self.store["users/uid-1"]["stripeSubscriptionId"] = "sub_vigente"
        outcome = stripe_webhooks.handle_subscription_event(
            _event("customer.subscription.deleted", subscription_id="sub_vieja")
        )
        self.assertEqual(outcome, "other_subscription")
        self.assertEqual(self.store["users/uid-1"]["plan"], "business")


class TestAccesoTrasDowngrade(unittest.TestCase):
    """Del evento de Stripe a `plan_grants_access()`, sin simular el fallback:
    el plan de respaldo sale de los pagos guardados en `customers/{uid}`."""

    PAGO = datetime(2026, 1, 15, tzinfo=timezone.utc)
    TERMINALES = (
        ("customer.subscription.deleted", "canceled"),
        ("customer.subscription.updated", "canceled"),
        ("customer.subscription.updated", "incomplete_expired"),
    )

    def _degradar(self, event_type, status, *, paid_at, starter):
        user = {
            "plan": "business",
            "subscriptionStatus": "active",
            "stripeCustomerId": "cus_1",
            "stripeSubscriptionId": "sub_1",
        }
        if paid_at is not None:
            user["paidAt"] = paid_at
        store = {"users/uid-1": user}
        if starter:
            store["customers/uid-1/payments/cs_1"] = {
                "plan": "starter",
                "status": "paid",
                "createdAt": self.PAGO,
            }
        with mock.patch.object(
            stripe_webhooks, "init_firebase_admin", return_value=FakeDb(store)
        ), mock.patch.object(stripe_webhooks, "_transactional", lambda fn: fn):
            outcome = stripe_webhooks.handle_subscription_event(_event(event_type, status=status))
        self.assertEqual(outcome, "updated")
        return store["users/uid-1"]

    def test_starter_previo_conserva_paid_at_y_acceso(self):
        vigente = datetime(2026, 6, 1, tzinfo=timezone.utc)
        for event_type, status in self.TERMINALES:
            with self.subTest(event_type=event_type, status=status):
                user = self._degradar(event_type, status, paid_at=vigente, starter=True)
                self.assertEqual(user["plan"], "starter")
                self.assertEqual(user["subscriptionStatus"], status)
                self.assertEqual(user["paidAt"], vigente)
                self.assertTrue(plan_grants_access(user))

    def test_starter_previo_sin_paid_at_lo_restaura_y_da_acceso(self):
        for event_type, status in self.TERMINALES:
            with self.subTest(event_type=event_type, status=status):
                user = self._degradar(event_type, status, paid_at=None, starter=True)
                self.assertEqual(user["paidAt"], self.PAGO)
                self.assertTrue(plan_grants_access(user))

    def test_sin_starter_baja_a_free_y_pierde_acceso(self):
        for event_type, status in self.TERMINALES:
            with self.subTest(event_type=event_type, status=status):
                user = self._degradar(event_type, status, paid_at=self.PAGO, starter=False)
                self.assertEqual(user["plan"], "free")
                self.assertNotIn("paidAt", user)
                self.assertFalse(plan_grants_access(user))


class TestDispatchStripeEvent(unittest.TestCase):
    def test_checkout_delega_al_marcado_de_pago(self):
        event = {
            "type": "checkout.session.completed",
            "data": {"object": {"id": "cs_1", "customer": "cus_1"}},
        }
        with mock.patch.object(stripe_webhooks, "apply_checkout_session_completed") as apply:
            outcome = stripe_webhooks.dispatch_stripe_event(event)
        self.assertEqual(outcome, "checkout")
        apply.assert_called_once_with({"id": "cs_1", "customer": "cus_1"})

    def test_suscripcion_delega_al_ciclo_de_vida(self):
        event = _event("customer.subscription.updated")
        with mock.patch.object(
            stripe_webhooks, "handle_subscription_event", return_value="updated"
        ) as handle:
            outcome = stripe_webhooks.dispatch_stripe_event(event)
        self.assertEqual(outcome, "updated")
        handle.assert_called_once_with(event)


class TestWebhookHttp(unittest.TestCase):
    def setUp(self) -> None:
        self.handle = mock.patch.object(
            stripe_webhooks, "dispatch_stripe_event", return_value="updated"
        ).start()
        self.addCleanup(mock.patch.stopall)
        self.client = TestClient(main.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)

    def _post(self, body=None, *, signature="t=1,v1=abc", env=None):
        payload = json.dumps(body or _event("customer.subscription.updated")).encode()
        headers = {"Stripe-Signature": signature} if signature is not None else {}
        with mock.patch.dict("os.environ", env if env is not None else ENV, clear=False):
            return self.client.post(WEBHOOK_URL, content=payload, headers=headers)

    def test_firma_invalida_es_400_y_no_procesa(self):
        with mock.patch.object(
            stripe.Webhook,
            "construct_event",
            side_effect=stripe.SignatureVerificationError("bad", "sig"),
        ):
            respuesta = self._post()
        self.assertEqual(respuesta.status_code, 400)
        self.assertIn("inválida", respuesta.json()["detail"])
        self.handle.assert_not_called()

    def test_firma_inventada_la_rechaza_el_sdk(self):
        """El SDK de Stripe verifica HMAC; un v1 inventado no pasa."""
        respuesta = self._post(signature="t=1,v1=deadbeef")
        self.assertEqual(respuesta.status_code, 400)
        self.handle.assert_not_called()

    def test_sin_firma_es_400(self):
        respuesta = self._post(signature=None)
        self.assertEqual(respuesta.status_code, 400)
        self.handle.assert_not_called()

    def test_sin_secreto_es_503(self):
        with mock.patch.dict("os.environ", {"STRIPE_WEBHOOK_SECRET": ""}, clear=False):
            respuesta = self.client.post(
                WEBHOOK_URL, content=b"{}", headers={"Stripe-Signature": "t=1,v1=x"}
            )
        self.assertEqual(respuesta.status_code, 503)
        self.handle.assert_not_called()

    def test_payload_invalido_es_400(self):
        with mock.patch.object(
            stripe.Webhook, "construct_event", side_effect=ValueError("json")
        ):
            respuesta = self._post()
        self.assertEqual(respuesta.status_code, 400)
        self.handle.assert_not_called()

    def test_firma_valida_procesa_updated(self):
        event = _event("customer.subscription.updated")
        with mock.patch.object(stripe.Webhook, "construct_event", return_value=event):
            respuesta = self._post(event)
        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(respuesta.json(), {"received": True, "handled": True, "result": "updated"})
        self.handle.assert_called_once()
        self.assertEqual(self.handle.call_args.args[0]["type"], "customer.subscription.updated")

    def test_firma_valida_procesa_deleted(self):
        event = _event("customer.subscription.deleted", status="canceled")
        with mock.patch.object(stripe.Webhook, "construct_event", return_value=event):
            respuesta = self._post(event)
        self.assertEqual(respuesta.status_code, 200)
        self.handle.assert_called_once()

    def test_evento_ajeno_no_se_procesa(self):
        event = {"id": "evt_ping", "type": "ping", "data": {"object": {}}}
        with mock.patch.object(stripe.Webhook, "construct_event", return_value=event):
            respuesta = self._post(event)
        self.assertEqual(respuesta.json(), {"received": True, "handled": False})
        self.handle.assert_not_called()

    def test_checkout_completed_se_procesa(self):
        event = {
            "id": "evt_cs",
            "type": "checkout.session.completed",
            "data": {"object": {"id": "cs_1", "client_reference_id": "uid-1"}},
        }
        self.handle.return_value = "checkout"
        with mock.patch.object(stripe.Webhook, "construct_event", return_value=event):
            respuesta = self._post(event)
        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(
            respuesta.json(),
            {"received": True, "handled": True, "result": "checkout"},
        )
        self.handle.assert_called_once()
        self.assertEqual(self.handle.call_args.args[0]["type"], "checkout.session.completed")

    def test_firestore_caido_es_503(self):
        self.handle.side_effect = RuntimeError("deadline")
        with mock.patch.object(
            stripe.Webhook, "construct_event", return_value=_event("customer.subscription.updated")
        ):
            respuesta = self._post()
        self.assertEqual(respuesta.status_code, 503)


class TestWebhookCheckoutExtremoAExtremo(unittest.TestCase):
    """Petición firmada con HMAC real hasta el documento `users/{uid}`."""

    def test_checkout_guarda_customer_y_subscription(self):
        store: dict = {"users/uid-1": {"plan": "free"}}
        event = {
            "id": "evt_cs",
            "type": "checkout.session.completed",
            "created": 1_700_000_000,
            "data": {
                "object": {
                    "id": "cs_1",
                    "mode": "subscription",
                    "customer": "cus_9",
                    "subscription": "sub_9",
                    "client_reference_id": "uid-1",
                    "payment_status": "paid",
                    "metadata": {"productId": "prod_VtbHbWFZpjhbQx"},
                }
            },
        }
        payload = json.dumps(event)
        timestamp = int(time.time())
        digest = hmac.new(
            SECRET.encode(), f"{timestamp}.{payload}".encode(), hashlib.sha256
        ).hexdigest()
        with mock.patch.object(
            stripe_billing, "init_firebase_admin", return_value=FakeDb(store)
        ), mock.patch.dict("os.environ", ENV), TestClient(main.app) as client:
            respuesta = client.post(
                WEBHOOK_URL,
                content=payload.encode(),
                headers={"Stripe-Signature": f"t={timestamp},v1={digest}"},
            )
        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(respuesta.json()["result"], "checkout")
        user = store["users/uid-1"]
        self.assertEqual(user["stripeCustomerId"], "cus_9")
        self.assertEqual(user["stripeSubscriptionId"], "sub_9")
        self.assertEqual(user["plan"], "agencia")
        self.assertTrue(plan_grants_access(user))

    def test_solo_hay_una_ruta_de_webhook(self):
        rutas = [path for path in main.app.openapi()["paths"] if "webhook" in path]
        self.assertEqual(rutas, [WEBHOOK_URL])


if __name__ == "__main__":
    unittest.main(verbosity=2)
