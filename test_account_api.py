"""Pruebas HTTP del Bloque A: API keys, `X-API-Key` y marca blanca.

Igual que `test_api`, el motor y Firebase se sustituyen por dobles. La emisión
de keys usa el `account_settings` real sobre el Firestore en memoria de
`test_account_settings`, para verificar de punta a punta qué se persiste.

Ejecutar: python -m unittest test_account_api -v
"""

from __future__ import annotations

import logging
import unittest
from unittest import mock

from fastapi.testclient import TestClient

import account_settings
import main
from account_settings import generate_api_key, hash_api_key
from domain_registry import ScanRecord
from test_account_settings import PNG_DATA_URI, FakeDb
from test_api import _domain_status, _report, _stored_scan, _translation_result

logging.getLogger("zonguarn.api").setLevel(logging.CRITICAL)

API_KEYS_URL = "/api/v1/api-keys"
BRANDING_URL = "/api/v1/users/me/branding"
SCAN_URL = "/api/v1/scan"
TRANSLATE_URL = "/api/v1/translate"
REPORT_PDF_URL = "/api/v1/report/pdf"

BEARER = {"Authorization": "Bearer firebase-token"}
AGENCIA = {"plan": "agencia", "subscriptionStatus": "active"}
AGENCIA_CANCELADA = {"plan": "agencia", "subscriptionStatus": "canceled"}
BUSINESS = {"plan": "business", "subscriptionStatus": "active"}
VALID_KEY = "zg_live_" + "ab" * 32


class _ClientCase(unittest.TestCase):
    def setUp(self) -> None:
        main.TRANSLATION_CACHE.clear()
        self.scan_mock = mock.AsyncMock(return_value=_report())
        self._patch(main, "scan_domain_async", self.scan_mock)
        self.client = TestClient(main.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)

    def _patch(self, target, name, new=mock.DEFAULT, **kwargs):
        patcher = mock.patch.object(target, name, new, **kwargs)
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked


class _SessionCase(_ClientCase):
    """Sesión de Firebase válida para `uid-1` con el perfil indicado."""

    profile: dict = AGENCIA

    def setUp(self) -> None:
        super().setUp()
        self.token_mock = self._patch(
            main, "verify_firebase_id_token", return_value={"uid": "uid-1"}
        )
        self.profile_mock = self._patch(main, "get_user_profile", return_value=self.profile)


# ---------------------------------------------------------------------------
# POST / DELETE /api/v1/api-keys
# ---------------------------------------------------------------------------


class TestCreateApiKey(_SessionCase):
    def setUp(self) -> None:
        super().setUp()
        self.db = FakeDb({"uid-1": dict(AGENCIA)})
        self._patch(account_settings, "init_firebase_admin", return_value=self.db)

    def test_emite_key_y_solo_guarda_el_hash(self):
        respuesta = self.client.post(API_KEYS_URL, headers=BEARER)

        self.assertEqual(respuesta.status_code, 201)
        self.assertEqual(respuesta.headers["cache-control"], "no-store")
        body = respuesta.json()
        token = body["api_key"]
        self.assertRegex(token, r"^zg_live_[0-9a-f]{64}$")
        self.assertEqual(body["prefix"], token[:12])

        stored = self.db.store["uid-1"]
        self.assertEqual(stored["apiKeyHash"], hash_api_key(token))
        self.assertEqual(stored["apiKeyPrefix"], token[:12])
        self.assertIn("apiKeyCreatedAt", stored)
        self.assertNotIn(token, [str(value) for value in stored.values()])

    def test_cada_post_rota_la_key(self):
        primera = self.client.post(API_KEYS_URL, headers=BEARER).json()["api_key"]
        segunda = self.client.post(API_KEYS_URL, headers=BEARER).json()["api_key"]
        self.assertNotEqual(primera, segunda)
        self.assertEqual(self.db.store["uid-1"]["apiKeyHash"], hash_api_key(segunda))

    def test_la_key_en_claro_no_se_registra(self):
        with self.assertLogs("zonguarn.api", level="INFO") as logs:
            token = self.client.post(API_KEYS_URL, headers=BEARER).json()["api_key"]
        self.assertFalse(any(token in line for line in logs.output))
        self.assertTrue(any(token[:12] in line for line in logs.output))

    def test_sin_bearer_es_401(self):
        respuesta = self.client.post(API_KEYS_URL)
        self.assertEqual(respuesta.status_code, 401)
        self.assertNotIn("apiKeyHash", self.db.store["uid-1"])

    def test_x_api_key_no_sirve_para_gestionar_keys(self):
        respuesta = self.client.post(API_KEYS_URL, headers={"X-API-Key": VALID_KEY})
        self.assertEqual(respuesta.status_code, 401)

    def test_firestore_caido_es_503(self):
        self.db.users.document = mock.Mock(side_effect=RuntimeError("deadline"))
        respuesta = self.client.post(API_KEYS_URL, headers=BEARER)
        self.assertEqual(respuesta.status_code, 503)
        self.assertNotIn("zg_live_", respuesta.text)


class TestCreateApiKeyPlanes(_SessionCase):
    def test_planes_sin_agencia_activa_son_403(self):
        issue = self._patch(main, "issue_api_key")
        for profile in (BUSINESS, AGENCIA_CANCELADA, {"plan": "starter", "paidAt": "x"}, None):
            with self.subTest(profile=profile):
                self.profile_mock.return_value = profile
                respuesta = self.client.post(API_KEYS_URL, headers=BEARER)
                self.assertEqual(respuesta.status_code, 403)
                self.assertIn("Agencia", respuesta.json()["detail"])
        issue.assert_not_called()

    def test_perfil_ilegible_es_503(self):
        self.profile_mock.side_effect = RuntimeError("ADC missing")
        respuesta = self.client.post(API_KEYS_URL, headers=BEARER)
        self.assertEqual(respuesta.status_code, 503)


class TestRevokeApiKey(_SessionCase):
    def test_revoca(self):
        revoke = self._patch(main, "revoke_api_key", return_value=True)
        respuesta = self.client.delete(API_KEYS_URL, headers=BEARER)
        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(respuesta.json(), {"revoked": True})
        revoke.assert_called_once_with("uid-1")

    def test_sin_key_previa(self):
        self._patch(main, "revoke_api_key", return_value=False)
        respuesta = self.client.delete(API_KEYS_URL, headers=BEARER)
        self.assertEqual(respuesta.json(), {"revoked": False})

    def test_business_es_403(self):
        self.profile_mock.return_value = BUSINESS
        revoke = self._patch(main, "revoke_api_key")
        respuesta = self.client.delete(API_KEYS_URL, headers=BEARER)
        self.assertEqual(respuesta.status_code, 403)
        revoke.assert_not_called()

    def test_firestore_caido_es_503(self):
        self._patch(main, "revoke_api_key", side_effect=RuntimeError("deadline"))
        respuesta = self.client.delete(API_KEYS_URL, headers=BEARER)
        self.assertEqual(respuesta.status_code, 503)


# ---------------------------------------------------------------------------
# X-API-Key como alternativa al Bearer
# ---------------------------------------------------------------------------


class TestApiKeyOnScan(_ClientCase):
    def setUp(self) -> None:
        super().setUp()
        self.owner_mock = self._patch(
            main, "find_api_key_owner", return_value=("uid-ag", dict(AGENCIA))
        )
        self.token_mock = self._patch(main, "verify_firebase_id_token")
        self.profile_mock = self._patch(main, "get_user_profile")
        self.status_mock = self._patch(
            main, "get_domain_status", return_value=_domain_status(plan="agencia", limit=25)
        )
        self.record_mock = self._patch(
            main, "record_scan", return_value=ScanRecord("ejemplo.com", "scan-2", 2)
        )

    def _scan(self, key=VALID_KEY, domain="ejemplo.com"):
        return self.client.post(SCAN_URL, json={"domain": domain}, headers={"X-API-Key": key})

    def test_key_valida_escanea_y_registra_historial(self):
        respuesta = self._scan()
        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(respuesta.json()["history"]["scan_id"], "scan-2")
        self.owner_mock.assert_called_once_with(VALID_KEY)
        self.status_mock.assert_called_once_with("uid-ag", "ejemplo.com", "agencia")
        self.record_mock.assert_called_once()
        self.assertEqual(self.record_mock.call_args.args[0], "uid-ag")
        # La key ya trae el perfil: ni Bearer ni segunda lectura del plan.
        self.token_mock.assert_not_called()
        self.profile_mock.assert_not_called()

    def test_key_mal_formada_es_401_sin_consultar_firestore(self):
        for key in ("", "zg_live_123", "Bearer algo", "zg_live_" + "Z" * 64):
            with self.subTest(key=key):
                respuesta = self._scan(key=key)
                self.assertEqual(respuesta.status_code, 401)
                self.assertEqual(respuesta.json()["error"], "unauthenticated")
        self.owner_mock.assert_not_called()
        self.scan_mock.assert_not_awaited()

    def test_key_desconocida_es_401_y_no_escanea(self):
        self.owner_mock.return_value = None
        respuesta = self._scan()
        self.assertEqual(respuesta.status_code, 401)
        self.scan_mock.assert_not_awaited()

    def test_titular_sin_agencia_activa_es_403(self):
        for profile in (BUSINESS, AGENCIA_CANCELADA):
            with self.subTest(profile=profile):
                self.owner_mock.return_value = ("uid-ag", profile)
                respuesta = self._scan()
                self.assertEqual(respuesta.status_code, 403)
        self.scan_mock.assert_not_awaited()

    def test_firestore_caido_es_503(self):
        self.owner_mock.side_effect = RuntimeError("deadline")
        respuesta = self._scan()
        self.assertEqual(respuesta.status_code, 503)
        self.scan_mock.assert_not_awaited()

    def test_dominio_no_registrado_es_403(self):
        self.status_mock.return_value = _domain_status(registered=False, plan="agencia", limit=25)
        respuesta = self._scan()
        self.assertEqual(respuesta.status_code, 403)
        self.scan_mock.assert_not_awaited()

    def test_key_presente_prevalece_sobre_bearer(self):
        self.owner_mock.return_value = None
        respuesta = self.client.post(
            SCAN_URL,
            json={"domain": "ejemplo.com"},
            headers={"X-API-Key": VALID_KEY, **BEARER},
        )
        self.assertEqual(respuesta.status_code, 401)
        self.token_mock.assert_not_called()

    def test_sin_cabeceras_sigue_siendo_anonimo(self):
        respuesta = self.client.post(SCAN_URL, json={"domain": "ejemplo.com"})
        self.assertEqual(respuesta.status_code, 200)
        self.assertNotIn("history", respuesta.json())
        self.owner_mock.assert_not_called()


class TestApiKeyOnTranslateAndPdf(_ClientCase):
    def setUp(self) -> None:
        super().setUp()
        self.owner_mock = self._patch(
            main, "find_api_key_owner", return_value=("uid-ag", dict(AGENCIA, brand_name="Acme MSP"))
        )
        self.token_mock = self._patch(main, "verify_firebase_id_token")
        self.status_mock = self._patch(
            main, "get_domain_status", return_value=_domain_status(plan="agencia", limit=25)
        )
        self._patch(main, "get_latest_scan", return_value=_stored_scan("HDR_HSTS_MISSING"))

    def test_translate_con_key(self):
        translator = self._patch(
            main,
            "translate_findings_to_business_async",
            new=mock.AsyncMock(return_value=_translation_result("HDR_HSTS_MISSING")),
        )
        respuesta = self.client.post(
            TRANSLATE_URL, json={"domain": "ejemplo.com"}, headers={"X-API-Key": VALID_KEY}
        )
        self.assertEqual(respuesta.status_code, 200)
        translator.assert_awaited_once()
        self.status_mock.assert_called_once_with("uid-ag", "ejemplo.com", "agencia")
        self.token_mock.assert_not_called()

    def test_translate_con_key_invalida_es_401(self):
        self.owner_mock.return_value = None
        respuesta = self.client.post(
            TRANSLATE_URL, json={"domain": "ejemplo.com"}, headers={"X-API-Key": VALID_KEY}
        )
        self.assertEqual(respuesta.status_code, 401)

    def test_translate_con_key_de_plan_vencido_es_403(self):
        self.owner_mock.return_value = ("uid-ag", AGENCIA_CANCELADA)
        respuesta = self.client.post(
            TRANSLATE_URL, json={"domain": "ejemplo.com"}, headers={"X-API-Key": VALID_KEY}
        )
        self.assertEqual(respuesta.status_code, 403)

    def test_pdf_con_key_aplica_marca_blanca(self):
        self._patch(
            main,
            "_translate_payload",
            new=mock.AsyncMock(return_value=[{"finding_code": "HDR_HSTS_MISSING"}]),
        )

        def fake_pdf(report_data, translations_data, output_path):
            self.assertEqual(report_data["brand_name"], "Acme MSP")
            with open(output_path, "wb") as output:
                output.write(b"%PDF-1.7 key")
            return output_path

        self._patch(main, "generate_executive_pdf", side_effect=fake_pdf)
        respuesta = self.client.post(
            REPORT_PDF_URL, json={"domain": "ejemplo.com"}, headers={"X-API-Key": VALID_KEY}
        )
        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(respuesta.content, b"%PDF-1.7 key")
        self.token_mock.assert_not_called()

    def test_pdf_con_key_desconocida_es_401(self):
        self.owner_mock.return_value = None
        pdf = self._patch(main, "generate_executive_pdf")
        respuesta = self.client.post(
            REPORT_PDF_URL, json={"domain": "ejemplo.com"}, headers={"X-API-Key": VALID_KEY}
        )
        self.assertEqual(respuesta.status_code, 401)
        pdf.assert_not_called()


class TestApiKeyEndToEnd(_ClientCase):
    """La key emitida por POST autentica /scan a través del hash en Firestore."""

    def test_emitir_y_usar(self):
        db = FakeDb({"uid-1": dict(AGENCIA)})
        self._patch(account_settings, "init_firebase_admin", return_value=db)
        self._patch(main, "verify_firebase_id_token", return_value={"uid": "uid-1"})
        self._patch(main, "get_user_profile", return_value=AGENCIA)
        self._patch(main, "get_domain_status", return_value=_domain_status(plan="agencia", limit=25))
        self._patch(main, "record_scan", return_value=ScanRecord("ejemplo.com", "scan-9", 2))

        token = self.client.post(API_KEYS_URL, headers=BEARER).json()["api_key"]
        ok = self.client.post(SCAN_URL, json={"domain": "ejemplo.com"}, headers={"X-API-Key": token})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json()["history"]["scan_id"], "scan-9")

        self.client.delete(API_KEYS_URL, headers=BEARER)
        revocada = self.client.post(
            SCAN_URL, json={"domain": "ejemplo.com"}, headers={"X-API-Key": token}
        )
        self.assertEqual(revocada.status_code, 401)
        otra = self.client.post(
            SCAN_URL, json={"domain": "ejemplo.com"}, headers={"X-API-Key": generate_api_key()}
        )
        self.assertEqual(otra.status_code, 401)


# ---------------------------------------------------------------------------
# PUT /api/v1/users/me/branding
# ---------------------------------------------------------------------------


class TestBranding(_SessionCase):
    def setUp(self) -> None:
        super().setUp()
        self.save_mock = self._patch(
            main,
            "save_branding",
            side_effect=lambda uid, name, logo: {"brand_name": name, "brand_logo_url": logo},
        )
        self.dns_mock = self._patch(account_settings, "assert_public_host")

    def _put(self, body, headers=BEARER):
        return self.client.put(BRANDING_URL, json=body, headers=headers)

    def test_guarda_nombre_y_logo_https(self):
        respuesta = self._put(
            {"brand_name": "  Acme   MSP ", "brand_logo_url": "https://cdn.acme.com/logo.png"}
        )
        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(
            respuesta.json(),
            {"brand_name": "Acme MSP", "brand_logo_url": "https://cdn.acme.com/logo.png"},
        )
        self.save_mock.assert_called_once_with("uid-1", "Acme MSP", "https://cdn.acme.com/logo.png")
        self.dns_mock.assert_called_once_with("cdn.acme.com", 443)

    def test_acepta_data_image_y_alias_camel_case(self):
        respuesta = self._put({"brandName": "Acme", "brandLogoUrl": PNG_DATA_URI})
        self.assertEqual(respuesta.status_code, 200)
        self.save_mock.assert_called_once_with("uid-1", "Acme", PNG_DATA_URI)
        self.dns_mock.assert_not_called()

    def test_vacio_restablece_la_marca_por_defecto(self):
        respuesta = self._put({})
        self.assertEqual(respuesta.status_code, 200)
        self.save_mock.assert_called_once_with("uid-1", "", "")

    def test_nombre_de_mas_de_80_es_400(self):
        respuesta = self._put({"brand_name": "a" * 81})
        self.assertEqual(respuesta.status_code, 400)
        self.save_mock.assert_not_called()

    def test_logos_inseguros_son_400(self):
        for url in (
            "http://cdn.acme.com/logo.png",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=",
            "https://cdn.acme.com:8443/logo.png",
        ):
            with self.subTest(url=url):
                respuesta = self._put({"brand_logo_url": url})
                self.assertEqual(respuesta.status_code, 400)
        self.save_mock.assert_not_called()

    def test_logo_que_resuelve_a_ip_privada_es_400(self):
        self.dns_mock.side_effect = ValueError("cdn.acme.com resolvió a una dirección no pública.")
        respuesta = self._put({"brand_logo_url": "https://cdn.acme.com/logo.png"})
        self.assertEqual(respuesta.status_code, 400)
        self.assertIn("no pública", respuesta.json()["detail"])
        self.save_mock.assert_not_called()

    def test_business_es_403(self):
        self.profile_mock.return_value = BUSINESS
        respuesta = self._put({"brand_name": "Acme"})
        self.assertEqual(respuesta.status_code, 403)
        self.save_mock.assert_not_called()

    def test_sin_sesion_es_401(self):
        respuesta = self._put({"brand_name": "Acme"}, headers={})
        self.assertEqual(respuesta.status_code, 401)

    def test_x_api_key_no_cambia_la_marca(self):
        respuesta = self._put({"brand_name": "Acme"}, headers={"X-API-Key": VALID_KEY})
        self.assertEqual(respuesta.status_code, 401)
        self.save_mock.assert_not_called()

    def test_firestore_caido_es_503(self):
        self.save_mock.side_effect = RuntimeError("deadline")
        respuesta = self._put({"brand_name": "Acme"})
        self.assertEqual(respuesta.status_code, 503)


class TestCors(_ClientCase):
    def test_preflight_admite_x_api_key_put_y_delete(self):
        origin = main.CORS_ORIGINS[0] if main.CORS_ORIGINS else "http://localhost:8000"
        for method in ("PUT", "DELETE"):
            with self.subTest(method=method):
                respuesta = self.client.options(
                    API_KEYS_URL if method == "DELETE" else BRANDING_URL,
                    headers={
                        "Origin": origin,
                        "Access-Control-Request-Method": method,
                        "Access-Control-Request-Headers": "x-api-key, content-type",
                    },
                )
                self.assertEqual(respuesta.status_code, 200)
                self.assertIn(method, respuesta.headers["access-control-allow-methods"])
                self.assertIn("x-api-key", respuesta.headers["access-control-allow-headers"].lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
