"""Pruebas del marcado de pago en Firestore (`stripe_billing.py`)."""

from __future__ import annotations

import base64
import json
import os
import unittest
from functools import partial
from types import SimpleNamespace
from unittest import mock

import firebase_admin
from firebase_admin import auth as firebase_auth
from firebase_admin import credentials
from google.auth.exceptions import DefaultCredentialsError

import stripe_billing


class _FakeSnapshot:
    def __init__(self, data=None, exists=True, doc_id=None):
        self._data = data or {}
        self.exists = exists
        self.id = doc_id

    def to_dict(self):
        return dict(self._data)


class _FakeDocument:
    def __init__(self, store, path):
        self.store = store
        self.path = path

    def set(self, data, merge=False):
        from firebase_admin import firestore as fb_firestore

        current = self.store.get(self.path, {})
        for key, value in data.items():
            if value is fb_firestore.DELETE_FIELD:
                current.pop(key, None)
            else:
                current[key] = value
        self.store[self.path] = current

    def get(self):
        if self.path not in self.store:
            return _FakeSnapshot(exists=False)
        return _FakeSnapshot(self.store[self.path])

    def collection(self, name):
        return _FakeCollection(self.store, f"{self.path}/{name}")


class _FakeCollection:
    """Coleccion minima: `where(campo, "==", valor)` filtra los hijos directos."""

    def __init__(self, store, prefix, filters=()):
        self.store = store
        self.prefix = prefix
        self.filters = tuple(filters)

    def document(self, doc_id):
        return _FakeDocument(self.store, f"{self.prefix}/{doc_id}")

    def where(self, field, op, value):
        assert op == "=="
        return _FakeCollection(self.store, self.prefix, self.filters + ((field, value),))

    def limit(self, _n):
        return self

    def get(self):
        if not self.filters:
            return []
        matches = []
        for path, data in self.store.items():
            parent, _, doc_id = path.rpartition("/")
            if parent != self.prefix:
                continue
            if all(data.get(field) == value for field, value in self.filters):
                matches.append(_FakeSnapshot(data, doc_id=doc_id))
        return matches


class _FakeClient:
    def __init__(self, store):
        self.store = store

    def collection(self, name):
        return _FakeCollection(self.store, name)


class TestResolveUid(unittest.TestCase):
    def test_client_reference_id_gana_sobre_email(self):
        session = {
            "client_reference_id": "uid-explicito",
            "customer_email": "otro@empresa.com",
            "metadata": {"firebaseUID": "uid-metadata"},
        }
        with mock.patch.object(stripe_billing, "_uid_from_email") as by_email:
            uid = stripe_billing._resolve_uid(_FakeClient({}), session)
        self.assertEqual(uid, "uid-explicito")
        by_email.assert_not_called()

    def test_firebase_uid_gana_sobre_email(self):
        session = {
            "customer_email": "otro@empresa.com",
            "metadata": {"firebaseUID": "uid-metadata"},
        }
        with mock.patch.object(stripe_billing, "_uid_from_email") as by_email:
            uid = stripe_billing._resolve_uid(_FakeClient({}), session)
        self.assertEqual(uid, "uid-metadata")
        by_email.assert_not_called()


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
            "metadata": {"productId": "prod_VtbGasPtzYhAcM"},
        }

        with mock.patch.object(stripe_billing, "_init_firebase", return_value=db):
            stripe_billing.apply_checkout_session_completed(session)

        self.assertEqual(store["customers/uid-1"]["subscriptionStatus"], "active")
        self.assertEqual(store["customers/uid-1"]["email"], "pago@empresa.com")
        self.assertEqual(store["customers/uid-1/payments/cs_test"]["status"], "paid")
        # El plan comprado queda en el pago: es la evidencia para conservar Starter.
        self.assertEqual(store["customers/uid-1/payments/cs_test"]["plan"], "starter")
        self.assertEqual(store["users/uid-1"]["subscriptionStatus"], "active")
        self.assertEqual(store["users/uid-1"]["plan"], "starter")
        self.assertEqual(store["users/uid-1"]["stripeCustomerId"], "cus_1")
        self.assertNotIn("stripeSubscriptionId", store["users/uid-1"])

    def test_pago_unico_sube_de_free_a_starter(self):
        # Alta nueva (free) que paga los $19: el webhook es quien asigna starter.
        store = {"users/uid-free": {"plan": "free", "email": "nuevo@empresa.com"}}
        db = _FakeClient(store)
        session = {
            "id": "cs_free",
            "client_reference_id": "uid-free",
            "customer_email": "nuevo@empresa.com",
            "mode": "payment",
            "payment_status": "paid",
            "amount_total": 1900,
            "currency": "usd",
            "metadata": {"productId": "prod_VtbGasPtzYhAcM"},
        }

        with mock.patch.object(stripe_billing, "_init_firebase", return_value=db):
            stripe_billing.apply_checkout_session_completed(session)

        self.assertEqual(store["users/uid-free"]["plan"], "starter")
        self.assertEqual(store["users/uid-free"]["subscriptionStatus"], "active")
        self.assertIn("paidAt", store["users/uid-free"])

    def test_suscripcion_business_sube_el_plan(self):
        store = {"users/uid-2": {"plan": "starter"}}
        db = _FakeClient(store)

        session = {
            "id": "cs_sub",
            "client_reference_id": "uid-2",
            "customer_details": {"email": "msp@empresa.com"},
            "mode": "subscription",
            "subscription": "sub_99",
            "metadata": {"productId": "prod_VtbHC03ofwbD4j"},
        }

        with mock.patch.object(stripe_billing, "_init_firebase", return_value=db):
            stripe_billing.apply_checkout_session_completed(session)

        self.assertEqual(store["users/uid-2"]["plan"], "business")
        self.assertEqual(store["users/uid-2"]["stripeSubscriptionId"], "sub_99")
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
            "metadata": {"catalogId": "prod_VtbHC03ofwbD4j"},
        }

        with mock.patch.object(stripe_billing, "_init_firebase", return_value=db), \
             mock.patch.object(stripe_billing, "_uid_from_email", return_value="uid-mail"):
            stripe_billing.apply_checkout_session_completed(session)

        self.assertEqual(store["users/uid-mail"]["plan"], "business")
        self.assertEqual(store["users/uid-mail"]["email"], "pago@empresa.com")


class TestSubscriptionEvents(unittest.TestCase):
    def test_updated_activo_sincroniza_plan_y_estado(self):
        store = {"users/uid-2": {"plan": "starter"}}
        db = _FakeClient(store)
        subscription = {
            "id": "sub_99",
            "customer": "cus_99",
            "status": "active",
            "cancel_at_period_end": False,
            "current_period_end": 1_800_000_000,
            "metadata": {"firebaseUID": "uid-2"},
            "items": {
                "data": [
                    {
                        "price": {
                            "id": "price_business",
                            "product": "prod_VtbHC03ofwbD4j",
                        }
                    }
                ]
            },
        }
        event = {
            "type": "customer.subscription.updated",
            "data": {"object": subscription},
        }

        with mock.patch.object(stripe_billing, "_init_firebase", return_value=db):
            stripe_billing.apply_stripe_event(event)

        self.assertEqual(store["users/uid-2"]["plan"], "business")
        self.assertEqual(store["users/uid-2"]["subscriptionStatus"], "active")
        saved = store["customers/uid-2/subscriptions/sub_99"]
        self.assertEqual(saved["status"], "active")
        self.assertEqual(saved["stripeStatus"], "active")
        self.assertEqual(saved["productId"], "prod_VtbHC03ofwbD4j")
        self.assertEqual(saved["currentPeriodEnd"], 1_800_000_000)

    def test_deleted_revoca_acceso_y_marca_cancelada(self):
        store = {"users/uid-3": {"plan": "agencia", "paidAt": "2026-03-01T00:00:00+00:00"}}
        db = _FakeClient(store)
        event = {
            "type": "customer.subscription.deleted",
            "data": {
                "object": {
                    "id": "sub_deleted",
                    "customer": "cus_3",
                    "status": "canceled",
                    "metadata": {"firebaseUID": "uid-3"},
                    "items": {"data": []},
                }
            },
        }

        with mock.patch.object(stripe_billing, "_init_firebase", return_value=db):
            stripe_billing.apply_stripe_event(event)

        # Sin pago Starter previo, perder la suscripcion devuelve a free: nunca
        # se regala un plan de pago por cancelar otro.
        self.assertEqual(store["users/uid-3"]["plan"], "free")
        self.assertEqual(store["users/uid-3"]["subscriptionStatus"], "canceled")
        self.assertNotIn("paidAt", store["users/uid-3"])
        self.assertEqual(
            store["customers/uid-3/subscriptions/sub_deleted"]["status"],
            "canceled",
        )
        self.assertEqual(
            store["customers/uid-3"]["subscriptionStatus"],
            "canceled",
        )

    def test_updated_past_due_revoca_acceso(self):
        store = {"users/uid-4": {"plan": "business"}}
        db = _FakeClient(store)
        event = {
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_due",
                    "customer": "cus_4",
                    "status": "past_due",
                    "metadata": {"firebaseUID": "uid-4"},
                    "items": {"data": []},
                }
            },
        }

        with mock.patch.object(stripe_billing, "_init_firebase", return_value=db):
            stripe_billing.apply_stripe_event(event)

        self.assertEqual(store["users/uid-4"]["plan"], "free")
        self.assertEqual(store["users/uid-4"]["subscriptionStatus"], "past_due")

    def test_cancelar_suscripcion_conserva_starter_si_se_pago(self):
        # Compro Starter ($19), luego Business; al cancelar Business vuelve a
        # Starter porque el pago unico esta registrado en customers/.../payments.
        paid_at = "2026-01-15T00:00:00+00:00"
        store = {
            "users/uid-5": {"plan": "business", "paidAt": paid_at},
            "customers/uid-5/payments/cs_starter": {"plan": "starter", "status": "paid"},
        }
        db = _FakeClient(store)
        event = {
            "type": "customer.subscription.deleted",
            "data": {
                "object": {
                    "id": "sub_gone",
                    "customer": "cus_5",
                    "status": "canceled",
                    "metadata": {"firebaseUID": "uid-5"},
                    "items": {"data": []},
                }
            },
        }

        with mock.patch.object(stripe_billing, "_init_firebase", return_value=db):
            stripe_billing.apply_stripe_event(event)

        self.assertEqual(store["users/uid-5"]["plan"], "starter")
        self.assertEqual(store["users/uid-5"]["subscriptionStatus"], "canceled")
        self.assertEqual(store["users/uid-5"]["paidAt"], paid_at)

    def test_cancelar_restaura_paid_at_desde_el_pago_starter(self):
        created = "2026-02-01T12:00:00+00:00"
        store = {
            "users/uid-5": {"plan": "business"},
            "customers/uid-5/payments/cs_starter": {
                "plan": "starter",
                "status": "paid",
                "createdAt": created,
            },
        }
        db = _FakeClient(store)
        event = {
            "type": "customer.subscription.deleted",
            "data": {
                "object": {
                    "id": "sub_gone",
                    "customer": "cus_5",
                    "status": "canceled",
                    "metadata": {"firebaseUID": "uid-5"},
                    "items": {"data": []},
                }
            },
        }

        with mock.patch.object(stripe_billing, "_init_firebase", return_value=db):
            stripe_billing.apply_stripe_event(event)

        self.assertEqual(store["users/uid-5"]["plan"], "starter")
        self.assertEqual(store["users/uid-5"]["paidAt"], created)

    def test_un_pago_starter_no_confirmado_no_cuenta(self):
        store = {
            "users/uid-6": {"plan": "business"},
            "customers/uid-6/payments/cs_unpaid": {"plan": "starter", "status": "unpaid"},
        }
        db = _FakeClient(store)
        event = {
            "type": "customer.subscription.deleted",
            "data": {
                "object": {
                    "id": "sub_gone",
                    "customer": "cus_6",
                    "status": "canceled",
                    "metadata": {"firebaseUID": "uid-6"},
                    "items": {"data": []},
                }
            },
        }

        with mock.patch.object(stripe_billing, "_init_firebase", return_value=db):
            stripe_billing.apply_stripe_event(event)

        self.assertEqual(store["users/uid-6"]["plan"], "free")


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


class TestCreateBillingPortalSession(unittest.TestCase):
    def _create(self, store, uid="uid-1", **portal_kwargs):
        portal = mock.Mock(return_value={"url": "https://billing.stripe.com/p/session/x"})
        portal.configure_mock(**portal_kwargs)
        with mock.patch.object(stripe_billing, "configure_stripe"), \
             mock.patch.object(stripe_billing, "init_firebase_admin", return_value=_FakeClient(store)), \
             mock.patch.object(stripe_billing.stripe.billing_portal.Session, "create", portal):
            result = stripe_billing.create_billing_portal_session(
                uid=uid, return_url="https://app.example/dashboard.html"
            )
        return result, portal

    def test_usa_el_cliente_de_stripe_guardado_por_el_webhook(self):
        store = {"customers/uid-1": {"stripeId": "cus_123", "email": "pago@empresa.com"}}
        result, portal = self._create(store)
        self.assertEqual(result, {"url": "https://billing.stripe.com/p/session/x"})
        portal.assert_called_once_with(
            customer="cus_123", return_url="https://app.example/dashboard.html"
        )

    def test_sin_cliente_de_stripe_es_lookup_error(self):
        for store in ({}, {"customers/uid-1": {"email": "x@y.z"}}, {"customers/uid-1": {"stripeId": "  "}}):
            with self.subTest(store=store):
                with mock.patch.object(stripe_billing, "configure_stripe"), \
                     mock.patch.object(stripe_billing, "init_firebase_admin", return_value=_FakeClient(store)), \
                     mock.patch.object(stripe_billing.stripe.billing_portal.Session, "create") as portal:
                    with self.assertRaises(LookupError):
                        stripe_billing.create_billing_portal_session(
                            uid="uid-1", return_url="https://app.example/"
                        )
                portal.assert_not_called()

    def test_sin_url_de_stripe_es_runtime_error(self):
        store = {"customers/uid-1": {"stripeId": "cus_123"}}
        with self.assertRaises(RuntimeError):
            self._create(store, return_value={"id": "bps_1"})

    def test_sin_clave_de_stripe_falla_antes_de_tocar_firestore(self):
        with mock.patch.dict("os.environ", {"STRIPE_SECRET_KEY": ""}), \
             mock.patch.object(stripe_billing, "init_firebase_admin") as init:
            with self.assertRaises(RuntimeError):
                stripe_billing.create_billing_portal_session(
                    uid="uid-1", return_url="https://app.example/"
                )
        init.assert_not_called()


class TestCheckoutPlanVerificado(unittest.TestCase):
    """El plan que se activa es siempre el del precio que se cobra."""

    STARTER = "prod_VtbGasPtzYhAcM"
    AGENCIA = "prod_VtbHbWFZpjhbQx"

    def _checkout(self, price, **ids):
        with mock.patch.object(stripe_billing, "configure_stripe"), \
             mock.patch.object(
                 stripe_billing.stripe.Price, "retrieve", return_value=price
             ), \
             mock.patch.object(
                 stripe_billing.stripe.checkout.Session,
                 "create",
                 return_value={"id": "cs_1", "url": "https://checkout.stripe.com/c/pay/cs_1"},
             ) as self.create:
            return stripe_billing.create_checkout_session(
                uid="uid-1",
                customer_email="pago@empresa.com",
                success_url="https://app.example/dashboard.html?checkout=success",
                cancel_url="https://app.example/paquetes.html?checkout=cancel",
                **ids,
            )

    def test_precio_de_starter_con_producto_agencia_se_rechaza(self):
        with self.assertLogs("zonguarn.stripe", level="WARNING") as logs, \
             self.assertRaises(ValueError):
            self._checkout(
                {"type": "one_time", "product": self.STARTER},
                price_id="price_starter",
                product_id=self.AGENCIA,
            )
        self.assertIn(self.AGENCIA, logs.output[0])
        self.create.assert_not_called()

    def test_solo_price_id_deriva_el_producto_de_stripe(self):
        self._checkout(
            {"type": "one_time", "product": self.STARTER}, price_id="price_starter"
        )
        metadata = self.create.call_args.kwargs["metadata"]
        self.assertEqual(metadata["productId"], self.STARTER)
        # Lo que lee el webhook al confirmarse el pago.
        self.assertEqual(
            stripe_billing._plan_from_session({"metadata": metadata}), "starter"
        )

    def test_producto_coincidente_se_acepta(self):
        self._checkout(
            {"type": "recurring", "product": self.AGENCIA},
            price_id="price_agencia",
            product_id=self.AGENCIA,
        )
        self.assertEqual(
            self.create.call_args.kwargs["metadata"]["productId"], self.AGENCIA
        )

    def test_acepta_el_producto_expandido_y_como_objeto(self):
        for product in ({"id": self.STARTER}, SimpleNamespace(id=self.STARTER)):
            with self.subTest(product=type(product).__name__):
                self._checkout(
                    SimpleNamespace(type="one_time", product=product),
                    price_id="price_starter",
                )
                self.assertEqual(
                    self.create.call_args.kwargs["metadata"]["productId"], self.STARTER
                )

    def test_precio_ajeno_al_catalogo_se_rechaza(self):
        for product in ("prod_barato", None):
            with self.subTest(product=product), self.assertRaises(ValueError):
                self._checkout(
                    {"type": "one_time", "product": product}, price_id="price_otro"
                )
            self.create.assert_not_called()


class _SinCredencial(credentials.Base):
    def get_credential(self):
        return None


class TestVerifyFirebaseIdToken(unittest.TestCase):
    """Fallo del servidor → FirebaseUnavailable; token malo → otra excepción."""

    def _verify(self, token="token", *, init=None, verify=None):
        with mock.patch.object(stripe_billing, "init_firebase_admin", side_effect=init), \
             mock.patch.object(
                 stripe_billing.firebase_auth, "verify_id_token", side_effect=verify
             ):
            return stripe_billing.verify_firebase_id_token(token)

    def _verify_con_sdk_real(self, token, options):
        """Ejercita el SDK de verdad; falla antes de necesitar la red."""
        # App con nombre propio: otras pruebas pueden haber creado la de por defecto.
        app = firebase_admin.initialize_app(_SinCredencial(), options, name=self.id())
        self.addCleanup(firebase_admin.delete_app, app)
        verify = partial(firebase_auth.verify_id_token, app=app)
        with mock.patch.object(stripe_billing, "init_firebase_admin"), \
             mock.patch.object(stripe_billing.firebase_auth, "verify_id_token", verify), \
             mock.patch.dict("os.environ"):
            for key in ("GOOGLE_CLOUD_PROJECT", "GCLOUD_PROJECT"):
                os.environ.pop(key, None)
            stripe_billing.verify_firebase_id_token(token)

    @staticmethod
    def _jwt(payload):
        def encode(part):
            raw = json.dumps(part).encode()
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

        return ".".join((encode({"alg": "RS256", "kid": "k"}), encode(payload), "c2ln"))

    def test_fallos_de_inicializacion(self):
        for exc in (
            RuntimeError("ADC missing"),
            ValueError("FIREBASE_SERVICE_ACCOUNT_JSON inválido"),
            FileNotFoundError("serviceAccount.json"),
        ):
            with self.subTest(exc=type(exc).__name__), \
                 self.assertRaises(stripe_billing.FirebaseUnavailable):
                self._verify(init=exc)

    def test_fallos_de_credenciales_y_certificados(self):
        for exc in (
            DefaultCredentialsError("could not load"),
            firebase_auth.CertificateFetchError("sin red", cause=None),
        ):
            with self.subTest(exc=type(exc).__name__), \
                 self.assertRaises(stripe_billing.FirebaseUnavailable):
                self._verify(verify=exc)

    def test_token_invalido_o_caducado_no_es_fallo_del_servidor(self):
        for exc in (
            firebase_auth.InvalidIdTokenError("firma"),
            firebase_auth.ExpiredIdTokenError("caducado", cause=None),
        ):
            with self.subTest(exc=type(exc).__name__), self.assertRaises(type(exc)):
                self._verify(verify=exc)

    def test_token_vacio_es_del_usuario(self):
        with self.assertRaises(ValueError):
            self._verify("")

    def test_sdk_real_token_malformado(self):
        with self.assertRaises(firebase_auth.InvalidIdTokenError):
            self._verify_con_sdk_real("basura", {"projectId": "demo"})

    def test_sdk_real_token_de_otro_proyecto(self):
        # Su mensaje menciona "service account": clasificar por texto daría 503.
        with self.assertRaises(firebase_auth.InvalidIdTokenError) as ctx:
            self._verify_con_sdk_real(
                self._jwt({"aud": "otro", "iss": "x", "sub": "u"}), {"projectId": "demo"}
            )
        self.assertIn("service account", str(ctx.exception))

    def test_sdk_real_sin_project_id(self):
        with self.assertRaises(stripe_billing.FirebaseUnavailable):
            self._verify_con_sdk_real(self._jwt({"aud": "demo"}), {})


class TestCreateCheckoutSession(unittest.TestCase):
    def test_vincula_uid_y_conserva_urls_dinamicas(self):
        with mock.patch.object(stripe_billing, "configure_stripe"), \
             mock.patch.object(
                 stripe_billing,
                 "resolve_price_id",
                 return_value="price_business",
             ), \
             mock.patch.object(
                 stripe_billing.stripe.Price,
                 "retrieve",
                 return_value={"type": "recurring", "product": "prod_VtbHC03ofwbD4j"},
             ), \
             mock.patch.object(
                 stripe_billing.stripe.checkout.Session,
                 "create",
                 return_value={
                     "id": "cs_test",
                     "url": "https://checkout.stripe.com/c/pay/cs_test",
                 },
             ) as create:
            result = stripe_billing.create_checkout_session(
                uid="uid-1",
                customer_email="pago@empresa.com",
                product_id="prod_VtbHC03ofwbD4j",
                success_url="https://app.example/dashboard.html?checkout=success",
                cancel_url="https://app.example/paquetes.html?checkout=cancel",
            )

        self.assertEqual(result["sessionId"], "cs_test")
        payload = create.call_args.kwargs
        self.assertEqual(payload["client_reference_id"], "uid-1")
        self.assertEqual(payload["metadata"]["firebaseUID"], "uid-1")
        self.assertEqual(
            payload["success_url"],
            "https://app.example/dashboard.html?checkout=success",
        )
        self.assertEqual(
            payload["cancel_url"],
            "https://app.example/paquetes.html?checkout=cancel",
        )
        self.assertEqual(
            payload["subscription_data"]["metadata"]["firebaseUID"],
            "uid-1",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
