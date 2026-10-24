"""
Pruebas de la API HTTP (`main.py`).

El orquestador se sustituye por un doble, asi que ninguna prueba escanea nada ni
toca la red: lo que se verifica es la capa HTTP, que es lo que `main.py` aporta.
El motor ya tiene sus propias 312 pruebas.

Estructura:

- `TestScanRequestValidation`: normalizacion y rechazo de dominios (400).
- `TestNonPublicTargets`: el control que evita usar la API como escaner interno.
- `TestScanEndpoint`: camino feliz, propagacion de contexto y serializacion.
- `TestErrorHandling`: 400, 500, 504 y que no se filtren detalles internos.
- `TestConcurrencyLimit`: el semaforo acota los escaneos simultaneos.
- `TestHealth` y `TestOpenApi`: sonda de salud y contrato publicado.

Ejecutar:  python -m unittest test_api -v
"""

from __future__ import annotations

import asyncio
import logging
import os
import unittest
from datetime import datetime, timezone
from unittest import mock

from fastapi.testclient import TestClient

import main
from ai_translator import (
    TranslatedFinding,
    TranslationResult,
    TranslationSource,
    TranslationStatus,
)
from core_types import ScanStatus, Severity
from orchestrator import DomainScanReport, ModuleOutcome

SCAN_URL = "/api/v1/scan"
TRANSLATE_URL = "/api/v1/translate"
STRIPE_WEBHOOK_URL = "/api/v1/webhook/stripe"
CHECKOUT_SESSION_URL = "/api/v1/checkout/session"
USERS_ME_URL = "/api/v1/users/me"
REPORT_PDF_URL = "/api/v1/report/pdf"
DOMAINS_URL = "/api/v1/domains"

# Varias pruebas provocan errores a proposito y el manejador los registra con su
# traza. Silenciar el logger deja legible la salida de la suite.
logging.getLogger("zonguarn.api").setLevel(logging.CRITICAL)


def _report(domain: str = "ejemplo.com", **kwargs) -> DomainScanReport:
    """Reporte minimo pero realista, como el que devuelve el orquestador."""
    defaults = dict(
        domain=domain,
        scanned_at=datetime(2026, 8, 25, 21, 0, tzinfo=timezone.utc),
        duration_ms=8730,
        security_score=55,
        modules={
            "ssl_tls": ModuleOutcome(
                module="ssl_tls",
                status=ScanStatus.COMPLETED,
                is_conclusive=True,
                max_severity=Severity.CRITICAL,
                duration_ms=234,
                findings=[],
                detail={"module": "ssl_tls"},
            )
        },
        findings=[],
    )
    defaults.update(kwargs)
    return DomainScanReport(**defaults)


def _client(scan_result=None, side_effect=None) -> tuple[TestClient, mock.AsyncMock]:
    """Cliente de pruebas con `scan_domain_async` sustituido.

    Se devuelve el doble para poder inspeccionar con que argumentos se llamo.
    """
    doble = mock.AsyncMock(
        return_value=scan_result if scan_result is not None else _report(),
        side_effect=side_effect,
    )
    patcher = mock.patch.object(main, "scan_domain_async", doble)
    patcher.start()
    client = TestClient(main.app)
    client._patcher = patcher  # type: ignore[attr-defined]
    return client, doble


class _ApiTestCase(unittest.TestCase):
    """Base que monta y desmonta el cliente con el motor mockeado."""

    scan_result = None
    side_effect = None

    def setUp(self) -> None:
        self.client, self.scan_mock = _client(self.scan_result, self.side_effect)
        self.client.__enter__()

    def tearDown(self) -> None:
        self.client.__exit__(None, None, None)
        self.client._patcher.stop()  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# Validacion de entrada
# ---------------------------------------------------------------------------


class TestScanRequestValidation(_ApiTestCase):
    def test_dominio_simple(self):
        respuesta = self.client.post(SCAN_URL, json={"domain": "ejemplo.com"})
        self.assertEqual(respuesta.status_code, 200)
        self.scan_mock.assert_awaited_once()
        self.assertEqual(self.scan_mock.await_args.args[0], "ejemplo.com")

    def test_normaliza_url_completa(self):
        # La API reutiliza `normalize_domain`, el mismo que usan los modulos, asi
        # que no tiene su propia idea de que es un dominio valido.
        respuesta = self.client.post(
            SCAN_URL, json={"domain": "HTTPS://Ejemplo.com:443/ruta?x=1"}
        )
        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(self.scan_mock.await_args.args[0], "ejemplo.com")

    def test_normaliza_dominio_internacional(self):
        respuesta = self.client.post(SCAN_URL, json={"domain": "mipyme-españa.com"})
        self.assertEqual(respuesta.status_code, 200)
        self.assertTrue(self.scan_mock.await_args.args[0].startswith("xn--"))

    def test_dominio_vacio_es_400(self):
        for entrada in ("", "   "):
            with self.subTest(entrada=repr(entrada)):
                respuesta = self.client.post(SCAN_URL, json={"domain": entrada})
                self.assertEqual(respuesta.status_code, 400)
                self.assertEqual(respuesta.json()["error"], "invalid_request")

    def test_dominio_mal_formado_es_400(self):
        for entrada in ("http://", "///", "://ejemplo"):
            with self.subTest(entrada=entrada):
                respuesta = self.client.post(SCAN_URL, json={"domain": entrada})
                self.assertEqual(respuesta.status_code, 400)

    def test_falta_el_campo_domain(self):
        respuesta = self.client.post(SCAN_URL, json={})
        self.assertEqual(respuesta.status_code, 400)
        self.assertIn("domain", respuesta.json()["detail"])

    def test_cuerpo_no_json(self):
        respuesta = self.client.post(
            SCAN_URL, content=b"no soy json", headers={"Content-Type": "application/json"}
        )
        self.assertEqual(respuesta.status_code, 400)

    def test_tipo_incorrecto(self):
        respuesta = self.client.post(SCAN_URL, json={"domain": 42})
        self.assertEqual(respuesta.status_code, 400)

    def test_una_peticion_invalida_no_llega_al_motor(self):
        self.client.post(SCAN_URL, json={"domain": ""})
        self.scan_mock.assert_not_awaited()

    def test_el_error_de_validacion_tiene_la_forma_estandar(self):
        payload = self.client.post(SCAN_URL, json={"domain": ""}).json()
        self.assertEqual(set(payload), {"error", "detail"})
        self.assertIsInstance(payload["detail"], str)

    def test_el_detalle_no_arrastra_jerga_de_pydantic(self):
        # El mensaje lo lee una persona: "Value error, ..." solo estorba.
        payload = self.client.post(SCAN_URL, json={"domain": ""}).json()
        self.assertNotIn("Value error", payload["detail"])
        self.assertIn("vacio", payload["detail"])


class TestNonPublicTargets(_ApiTestCase):
    """El endpoint escanea puertos por encargo: no puede apuntar a redes internas."""

    def test_rechaza_ips_privadas(self):
        for entrada in ("10.0.0.1", "192.168.1.1", "172.16.0.1"):
            with self.subTest(entrada=entrada):
                respuesta = self.client.post(SCAN_URL, json={"domain": entrada})
                self.assertEqual(respuesta.status_code, 400)

    def test_rechaza_loopback(self):
        for entrada in ("127.0.0.1", "localhost"):
            with self.subTest(entrada=entrada):
                respuesta = self.client.post(SCAN_URL, json={"domain": entrada})
                self.assertEqual(respuesta.status_code, 400)

    def test_rechaza_el_endpoint_de_metadatos_de_la_nube(self):
        # 169.254.169.254 expone credenciales en AWS, GCP y Azure.
        respuesta = self.client.post(SCAN_URL, json={"domain": "169.254.169.254"})
        self.assertEqual(respuesta.status_code, 400)

    def test_rechaza_ipv6_no_global(self):
        for entrada in ("::1", "fe80::1"):
            with self.subTest(entrada=entrada):
                respuesta = self.client.post(SCAN_URL, json={"domain": entrada})
                self.assertEqual(respuesta.status_code, 400)

    def test_rechaza_nombres_de_una_sola_etiqueta(self):
        for entrada in ("router", "intranet", "servidor"):
            with self.subTest(entrada=entrada):
                respuesta = self.client.post(SCAN_URL, json={"domain": entrada})
                self.assertEqual(respuesta.status_code, 400)

    def test_acepta_ips_publicas(self):
        respuesta = self.client.post(SCAN_URL, json={"domain": "8.8.8.8"})
        self.assertEqual(respuesta.status_code, 200)

    def test_ningun_objetivo_interno_llega_al_motor(self):
        for entrada in ("127.0.0.1", "10.0.0.1", "localhost", "169.254.169.254"):
            self.client.post(SCAN_URL, json={"domain": entrada})
        self.scan_mock.assert_not_awaited()


# ---------------------------------------------------------------------------
# Endpoint de escaneo
# ---------------------------------------------------------------------------


class TestScanEndpoint(_ApiTestCase):
    def test_devuelve_el_reporte_serializado(self):
        payload = self.client.post(SCAN_URL, json={"domain": "ejemplo.com"}).json()

        self.assertEqual(payload["domain"], "ejemplo.com")
        self.assertEqual(payload["security_score"], 55)
        self.assertTrue(payload["score_available"])
        for clave in ("coverage", "modules", "findings", "findings_summary", "scanned_at"):
            with self.subTest(clave=clave):
                self.assertIn(clave, payload)

    def test_propaga_el_contexto_multi_tenant(self):
        self.client.post(
            SCAN_URL,
            json={
                "domain": "ejemplo.com",
                "tenant_id": "agencia-01",
                "domain_id": "d-42",
                "scan_id": "s-99",
            },
        )
        kwargs = self.scan_mock.await_args.kwargs
        self.assertEqual(kwargs["tenant_id"], "agencia-01")
        self.assertEqual(kwargs["domain_id"], "d-42")
        self.assertEqual(kwargs["scan_id"], "s-99")

    def test_el_contexto_es_opcional(self):
        self.client.post(SCAN_URL, json={"domain": "ejemplo.com"})
        kwargs = self.scan_mock.await_args.kwargs
        self.assertIsNone(kwargs["tenant_id"])

    def test_los_detalles_se_omiten_por_defecto(self):
        payload = self.client.post(SCAN_URL, json={"domain": "ejemplo.com"}).json()
        self.assertNotIn("detail", payload["modules"]["ssl_tls"])

    def test_los_detalles_se_incluyen_a_peticion(self):
        payload = self.client.post(
            SCAN_URL, json={"domain": "ejemplo.com", "include_details": True}
        ).json()
        self.assertIn("detail", payload["modules"]["ssl_tls"])

    def test_get_no_esta_permitido(self):
        self.assertEqual(self.client.get(SCAN_URL).status_code, 405)


class TestPartialCoverage(_ApiTestCase):
    """Un 200 no significa que todo se pudo medir."""

    scan_result = _report(
        security_score=None,
        modules={
            "ssl_tls": ModuleOutcome(
                module="ssl_tls",
                status=ScanStatus.DNS_ERROR,
                is_conclusive=False,
                max_severity=None,
                duration_ms=12,
                findings=[],
            )
        },
    )

    def test_un_dominio_no_evaluable_responde_200_con_score_null(self):
        respuesta = self.client.post(SCAN_URL, json={"domain": "ejemplo.com"})
        payload = respuesta.json()

        # El fallo del motor es un resultado valido, no un error HTTP.
        self.assertEqual(respuesta.status_code, 200)
        self.assertIsNone(payload["security_score"])
        self.assertFalse(payload["score_available"])
        self.assertFalse(payload["coverage"]["is_complete"])


# ---------------------------------------------------------------------------
# Endpoint de traduccion
# ---------------------------------------------------------------------------


def _translation_result(
    *codes: str, source: TranslationSource = TranslationSource.LLM
) -> TranslationResult:
    return TranslationResult(
        domain="ejemplo.com",
        status=TranslationStatus.COMPLETED,
        findings=[
            TranslatedFinding(
                finding_code=code,
                titulo_amigable=f"Titulo de {code}",
                impacto_negocio=f"Impacto de {code}.",
                plan_de_accion=[f"Corregir {code}."],
                severity=Severity.HIGH,
                source=source,
            )
            for code in codes
        ],
    )


def _translation_payload(*codes: str) -> dict:
    return {
        "domain": "ejemplo.com",
        "security_score": 70,
        "findings": [
            {
                "module": "security_headers",
                "finding_code": code,
                "severity": "high",
                "title": f"Titulo tecnico de {code}",
                "evidence": {"observed": True},
                "owasp_reference": "OWASP ASVS 14.4.1",
            }
            for code in codes
        ],
    }


class TestTranslateEndpoint(_ApiTestCase):
    def setUp(self) -> None:
        main.TRANSLATION_CACHE.clear()
        super().setUp()
        self.auth_patcher = mock.patch.object(
            main,
            "verify_firebase_id_token",
            return_value={"uid": "uid-active", "email": "owner@empresa.com"},
        )
        self.profile_patcher = mock.patch.object(
            main,
            "get_user_profile",
            return_value={
                "plan": "business",
                "subscriptionStatus": "active",
            },
        )
        self.auth_mock = self.auth_patcher.start()
        self.profile_mock = self.profile_patcher.start()
        self.client.headers["Authorization"] = "Bearer firebase-token"

    def tearDown(self) -> None:
        main.TRANSLATION_CACHE.clear()
        self.profile_patcher.stop()
        self.auth_patcher.stop()
        super().tearDown()

    def test_requiere_bearer(self):
        del self.client.headers["Authorization"]
        response = self.client.post(
            TRANSLATE_URL,
            json=_translation_payload("HDR_HSTS_MISSING"),
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["error"], "unauthenticated")

    def test_requiere_plan_activo(self):
        self.profile_mock.return_value = {
            "plan": "business",
            "subscriptionStatus": "canceled",
        }
        response = self.client.post(
            TRANSLATE_URL,
            json=_translation_payload("HDR_HSTS_MISSING"),
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["error"], "forbidden")

    def test_plan_free_es_rechazado(self):
        # Alta nueva sin pago: ni traduccion IA ni PDF.
        self.profile_mock.return_value = {"plan": "free"}
        translator = mock.AsyncMock()
        with mock.patch.object(
            main, "translate_findings_to_business_async", translator
        ):
            response = self.client.post(
                TRANSLATE_URL, json=_translation_payload("HDR_HSTS_MISSING")
            )
        self.assertEqual(response.status_code, 403)
        translator.assert_not_awaited()

    def test_starter_pagado_puede_traducir(self):
        # Pago unico confirmado por el webhook: subscriptionStatus=active + paidAt.
        self.profile_mock.return_value = {
            "plan": "starter",
            "subscriptionStatus": "active",
            "paidAt": "2026-10-01T00:00:00Z",
        }
        translator = mock.AsyncMock(
            return_value=_translation_result("HDR_HSTS_MISSING")
        )
        with mock.patch.object(
            main, "translate_findings_to_business_async", translator
        ):
            response = self.client.post(
                TRANSLATE_URL, json=_translation_payload("HDR_HSTS_MISSING")
            )
        self.assertEqual(response.status_code, 200)
        translator.assert_awaited_once()

    def test_starter_conserva_acceso_aunque_una_suscripcion_se_cancele(self):
        # Starter es pago unico: cancelar un Business posterior no lo revoca.
        self.profile_mock.return_value = {
            "plan": "starter",
            "subscriptionStatus": "canceled",
            "paidAt": "2026-10-01T00:00:00Z",
        }
        translator = mock.AsyncMock(
            return_value=_translation_result("HDR_HSTS_MISSING")
        )
        with mock.patch.object(
            main, "translate_findings_to_business_async", translator
        ):
            response = self.client.post(
                TRANSLATE_URL, json=_translation_payload("HDR_HSTS_MISSING")
            )
        self.assertEqual(response.status_code, 200)

    def test_starter_sin_evidencia_de_pago_es_rechazado(self):
        # Perfil heredado con plan starter pero sin cobro registrado.
        self.profile_mock.return_value = {"plan": "starter"}
        response = self.client.post(
            TRANSLATE_URL, json=_translation_payload("HDR_HSTS_MISSING")
        )
        self.assertEqual(response.status_code, 403)

    def test_devuelve_200_con_las_traducciones(self):
        translator = mock.AsyncMock(
            return_value=_translation_result("HDR_HSTS_MISSING")
        )
        with mock.patch.object(
            main, "translate_findings_to_business_async", translator
        ):
            response = self.client.post(
                TRANSLATE_URL, json=_translation_payload("HDR_HSTS_MISSING")
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            [
                {
                    "finding_code": "HDR_HSTS_MISSING",
                    "titulo_amigable": "Titulo de HDR_HSTS_MISSING",
                    "impacto_negocio": "Impacto de HDR_HSTS_MISSING.",
                    "plan_de_accion": ["Corregir HDR_HSTS_MISSING."],
                }
            ],
        )
        translator.assert_awaited_once()

    def test_segunda_peticion_igual_es_hit_y_no_invoca_el_llm(self):
        translator = mock.AsyncMock(
            return_value=_translation_result("HDR_HSTS_MISSING")
        )
        payload = _translation_payload("HDR_HSTS_MISSING")

        with mock.patch.object(
            main, "translate_findings_to_business_async", translator
        ):
            first = self.client.post(TRANSLATE_URL, json=payload)
            second = self.client.post(TRANSLATE_URL, json=payload)

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        self.assertEqual(second.json(), first.json())
        translator.assert_awaited_once()

    def test_un_hit_parcial_envia_solo_los_codigos_faltantes(self):
        payload = _translation_payload("HDR_HSTS_MISSING", "SSL_CERT_EXPIRED")
        parsed = main.TranslateRequest.model_validate(payload)
        _, cache_keys = main._translation_cache_keys(parsed)
        main._translation_cache_set(cache_keys["HDR_HSTS_MISSING"], {
            "finding_code": "HDR_HSTS_MISSING",
            "titulo_amigable": "En cache",
            "impacto_negocio": "Impacto cacheado.",
            "plan_de_accion": ["Paso cacheado."],
        })
        translator = mock.AsyncMock(
            return_value=_translation_result("SSL_CERT_EXPIRED")
        )

        with mock.patch.object(
            main, "translate_findings_to_business_async", translator
        ):
            response = self.client.post(
                TRANSLATE_URL,
                json=payload,
            )

        self.assertEqual(response.status_code, 200)
        report = translator.await_args.args[0]
        self.assertEqual(
            [finding.code for _, finding in report.findings],
            ["SSL_CERT_EXPIRED"],
        )
        self.assertEqual(
            [item["finding_code"] for item in response.json()],
            ["HDR_HSTS_MISSING", "SSL_CERT_EXPIRED"],
        )

    def test_acepta_code_como_lo_emite_el_reporte_del_motor(self):
        payload = _translation_payload("HDR_HSTS_MISSING")
        finding = payload["findings"][0]
        finding["code"] = finding.pop("finding_code")
        translator = mock.AsyncMock(
            return_value=_translation_result("HDR_HSTS_MISSING")
        )

        with mock.patch.object(
            main, "translate_findings_to_business_async", translator
        ):
            response = self.client.post(TRANSLATE_URL, json=payload)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()[0]["finding_code"], "HDR_HSTS_MISSING")

    def test_los_codigos_repetidos_salen_una_sola_vez(self):
        translator = mock.AsyncMock(
            return_value=_translation_result("PORT_DATABASE_EXPOSED")
        )
        with mock.patch.object(
            main, "translate_findings_to_business_async", translator
        ):
            response = self.client.post(
                TRANSLATE_URL,
                json=_translation_payload(
                    "PORT_DATABASE_EXPOSED", "PORT_DATABASE_EXPOSED"
                ),
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json()), 1)

    def test_un_fallback_no_envenena_el_cache(self):
        translator = mock.AsyncMock(
            return_value=_translation_result(
                "HDR_HSTS_MISSING", source=TranslationSource.FALLBACK
            )
        )
        payload = _translation_payload("HDR_HSTS_MISSING")

        with mock.patch.object(
            main, "translate_findings_to_business_async", translator
        ):
            self.client.post(TRANSLATE_URL, json=payload)
            self.client.post(TRANSLATE_URL, json=payload)

        self.assertEqual(translator.await_count, 2)
        self.assertEqual(len(main.TRANSLATION_CACHE), 0)

    def test_mismo_codigo_con_evidencia_distinta_no_comparte_cache(self):
        translator = mock.AsyncMock(
            return_value=_translation_result("HDR_HSTS_MISSING")
        )
        first_payload = _translation_payload("HDR_HSTS_MISSING")
        second_payload = _translation_payload("HDR_HSTS_MISSING")
        first_payload["findings"][0]["evidence"] = {"host": "cliente-a.com"}
        second_payload["findings"][0]["evidence"] = {"host": "cliente-b.com"}

        with mock.patch.object(
            main, "translate_findings_to_business_async", translator
        ):
            first = self.client.post(TRANSLATE_URL, json=first_payload)
            second = self.client.post(TRANSLATE_URL, json=second_payload)

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        self.assertEqual(translator.await_count, 2)
        self.assertEqual(len(main.TRANSLATION_CACHE), 2)

    def test_evidencia_canonica_ignora_el_orden_de_claves(self):
        translator = mock.AsyncMock(
            return_value=_translation_result("HDR_HSTS_MISSING")
        )
        first_payload = _translation_payload("HDR_HSTS_MISSING")
        second_payload = _translation_payload("HDR_HSTS_MISSING")
        first_payload["findings"][0]["evidence"] = {"b": 2, "a": 1}
        second_payload["findings"][0]["evidence"] = {"a": 1, "b": 2}

        with mock.patch.object(
            main, "translate_findings_to_business_async", translator
        ):
            self.client.post(TRANSLATE_URL, json=first_payload)
            self.client.post(TRANSLATE_URL, json=second_payload)

        translator.assert_awaited_once()

    def test_lru_expulsa_la_entrada_menos_reciente(self):
        with mock.patch.object(main, "TRANSLATION_CACHE_MAX_SIZE", 2):
            main._translation_cache_set("a", {"finding_code": "A"})
            main._translation_cache_set("b", {"finding_code": "B"})
            self.assertIsNotNone(main._translation_cache_get("a"))
            main._translation_cache_set("c", {"finding_code": "C"})

        self.assertEqual(list(main.TRANSLATION_CACHE), ["a", "c"])

    def test_payload_sin_hallazgos_es_400(self):
        response = self.client.post(
            TRANSLATE_URL, json={"domain": "ejemplo.com", "findings": []}
        )
        self.assertEqual(response.status_code, 400)

    def test_no_ejecuta_un_nuevo_escaneo(self):
        translator = mock.AsyncMock(
            return_value=_translation_result("HDR_HSTS_MISSING")
        )
        with mock.patch.object(
            main, "translate_findings_to_business_async", translator
        ):
            self.client.post(
                TRANSLATE_URL, json=_translation_payload("HDR_HSTS_MISSING")
            )
        self.scan_mock.assert_not_awaited()


# ---------------------------------------------------------------------------
# Errores
# ---------------------------------------------------------------------------


class TestInternalError(_ApiTestCase):
    side_effect = RuntimeError("el motor exploto")

    def test_una_excepcion_del_motor_es_500(self):
        respuesta = self.client.post(SCAN_URL, json={"domain": "ejemplo.com"})
        self.assertEqual(respuesta.status_code, 500)
        self.assertEqual(respuesta.json()["error"], "internal_error")

    def test_el_500_no_filtra_detalles_internos(self):
        # Una traza revela rutas, versiones y estructura interna: es util para un
        # atacante e inutil para el consumidor legitimo.
        cuerpo = self.client.post(SCAN_URL, json={"domain": "ejemplo.com"}).text
        self.assertNotIn("el motor exploto", cuerpo)
        self.assertNotIn("RuntimeError", cuerpo)
        self.assertNotIn("Traceback", cuerpo)


class TestScanTimeout(_ApiTestCase):
    side_effect = asyncio.TimeoutError()

    def test_un_escaneo_que_no_termina_es_504(self):
        respuesta = self.client.post(SCAN_URL, json={"domain": "ejemplo.com"})
        self.assertEqual(respuesta.status_code, 504)
        self.assertEqual(respuesta.json()["error"], "scan_timeout")

    def test_el_504_menciona_el_dominio(self):
        detalle = self.client.post(SCAN_URL, json={"domain": "ejemplo.com"}).json()["detail"]
        self.assertIn("ejemplo.com", detalle)


class TestTimeoutGuard(unittest.TestCase):
    def test_el_guardia_de_tiempo_corta_un_escaneo_colgado(self):
        # No se mockea TimeoutError: se comprueba que `wait_for` realmente corta.
        async def nunca_termina(*args, **kwargs):
            await asyncio.sleep(60)

        with mock.patch.object(main, "scan_domain_async", nunca_termina), \
             mock.patch.object(main, "SCAN_TIMEOUT_SECONDS", 0.05):
            with TestClient(main.app) as client:
                respuesta = client.post(SCAN_URL, json={"domain": "ejemplo.com"})

        self.assertEqual(respuesta.status_code, 504)


class TestNotFound(_ApiTestCase):
    def test_una_ruta_inexistente_usa_el_envoltorio_estandar(self):
        payload = self.client.get("/api/v1/no-existe").json()
        self.assertEqual(payload["error"], "not_found")
        self.assertIn("detail", payload)


# ---------------------------------------------------------------------------
# Concurrencia
# ---------------------------------------------------------------------------


class TestConcurrencyLimit(unittest.TestCase):
    """Un escaneo cuesta ~20 hilos: sin limite, unas decenas tumban el proceso."""

    def test_el_semaforo_acota_los_escaneos_simultaneos(self):
        activos = 0
        pico = 0
        cerrojo = asyncio.Lock()

        async def escaneo_lento(*args, **kwargs):
            nonlocal activos, pico
            async with cerrojo:
                activos += 1
                pico = max(pico, activos)
            await asyncio.sleep(0.05)
            async with cerrojo:
                activos -= 1
            return _report()

        with mock.patch.object(main, "scan_domain_async", escaneo_lento), \
             mock.patch.object(main, "MAX_CONCURRENT_SCANS", 2), \
             mock.patch.object(main, "SCAN_RATE_LIMIT_REQUESTS", 100):
            with TestClient(main.app) as client:
                import concurrent.futures

                with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                    respuestas = list(
                        pool.map(
                            lambda _: client.post(SCAN_URL, json={"domain": "ejemplo.com"}),
                            range(6),
                        )
                    )

        # Las peticiones que exceden el limite esperan turno, no se rechazan.
        self.assertTrue(all(r.status_code == 200 for r in respuestas))
        self.assertLessEqual(pico, 2)

    def test_el_semaforo_se_crea_por_ciclo_de_vida(self):
        # `asyncio.Semaphore` se ata al primer event loop que lo usa, asi que
        # crearlo a nivel de modulo romperia al instanciar la app dos veces.
        with mock.patch.object(main, "scan_domain_async", mock.AsyncMock(return_value=_report())):
            for _ in range(2):
                with TestClient(main.app) as client:
                    respuesta = client.post(SCAN_URL, json={"domain": "ejemplo.com"})
                    self.assertEqual(respuesta.status_code, 200)


class TestScanRateLimit(unittest.TestCase):
    def test_rechaza_antes_de_saturar_el_motor(self):
        scanner = mock.AsyncMock(return_value=_report())
        with mock.patch.object(main, "scan_domain_async", scanner), \
             mock.patch.object(main, "SCAN_RATE_LIMIT_REQUESTS", 2):
            with TestClient(main.app) as client:
                first = client.post(SCAN_URL, json={"domain": "ejemplo.com"})
                second = client.post(SCAN_URL, json={"domain": "ejemplo.com"})
                rejected = client.post(SCAN_URL, json={"domain": "ejemplo.com"})

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        self.assertEqual(rejected.status_code, 429)
        self.assertEqual(rejected.json()["error"], "rate_limited")
        self.assertEqual(scanner.await_count, 2)

    def test_la_ventana_expira(self):
        scanner = mock.AsyncMock(return_value=_report())
        with mock.patch.object(main, "scan_domain_async", scanner), \
             mock.patch.object(main, "SCAN_RATE_LIMIT_REQUESTS", 2), \
             mock.patch.object(main, "SCAN_RATE_LIMIT_WINDOW_SECONDS", 60.0), \
             mock.patch.object(main, "_rate_limit_now", side_effect=[0.0, 1.0, 61.1]):
            with TestClient(main.app) as client:
                responses = [
                    client.post(SCAN_URL, json={"domain": "ejemplo.com"})
                    for _ in range(3)
                ]

        self.assertTrue(all(response.status_code == 200 for response in responses))
        self.assertEqual(scanner.await_count, 3)


# ---------------------------------------------------------------------------
# Salud y contrato
# ---------------------------------------------------------------------------


class TestHealth(_ApiTestCase):
    def test_responde_ok(self):
        respuesta = self.client.get("/health")
        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(respuesta.json()["status"], "ok")
        self.assertEqual(respuesta.json()["version"], main.API_VERSION)

    def test_no_toca_el_motor(self):
        # Una sonda que dependiera de crt.sh marcaria el servicio como caido cada
        # vez que un tercero tiene problemas.
        self.client.get("/health")
        self.scan_mock.assert_not_awaited()

    def test_coop_permite_popups(self):
        respuesta = self.client.get("/health")
        self.assertEqual(
            respuesta.headers.get("cross-origin-opener-policy"),
            "same-origin-allow-popups",
        )


class TestCreateCheckoutSession(unittest.TestCase):
    PAYLOAD = {
        "productId": "prod_business",
        "priceId": "",
        "customerEmail": "pago@empresa.com",
        "successUrl": "https://app.example/dashboard.html?checkout=success",
        "cancelUrl": "https://app.example/paquetes.html?checkout=cancel",
    }

    def test_sin_bearer_es_401(self):
        with TestClient(main.app) as client:
            respuesta = client.post(CHECKOUT_SESSION_URL, json=self.PAYLOAD)
        self.assertEqual(respuesta.status_code, 401)

    def test_usa_uid_email_y_urls_dinamicas(self):
        checkout = {
            "sessionId": "cs_test",
            "url": "https://checkout.stripe.com/c/pay/cs_test",
        }
        with mock.patch.object(
            main,
            "verify_firebase_id_token",
            return_value={"uid": "uid-1", "email": "token@empresa.com"},
        ), mock.patch.object(
            main, "create_checkout_session", return_value=checkout
        ) as create:
            with TestClient(main.app) as client:
                respuesta = client.post(
                    CHECKOUT_SESSION_URL,
                    headers={"Authorization": "Bearer firebase-token"},
                    json=self.PAYLOAD,
                )

        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(respuesta.json(), checkout)
        create.assert_called_once_with(
            uid="uid-1",
            customer_email="pago@empresa.com",
            product_id="prod_business",
            price_id="",
            success_url="https://app.example/dashboard.html?checkout=success",
            cancel_url="https://app.example/paquetes.html?checkout=cancel",
        )

    def test_endpoint_obsoleto_ya_no_existe(self):
        with TestClient(main.app) as client:
            respuesta = client.post(
                "/api/v1/checkout/create-session",
                json={"price_id": "price_old", "customer_email": "x@example.com"},
            )
        self.assertEqual(respuesta.status_code, 404)


class TestReportPdf(unittest.TestCase):
    PAYLOAD = {
        "domain": "empresa.com",
        "security_score": 55,
        "findings": [
            {
                "finding_code": "SSL_CERT_EXPIRED",
                "module": "ssl_tls",
                "severity": "critical",
                "title": "Certificado expirado",
                "evidence": {"not_after": "2026-01-01"},
                "owasp_reference": "OWASP ASVS 9.1.1",
            }
        ],
    }

    STARTER_PAGADO = {
        "plan": "starter",
        "subscriptionStatus": "active",
        "paidAt": "2026-10-01T00:00:00Z",
    }

    def test_requiere_bearer(self):
        with TestClient(main.app) as client:
            respuesta = client.post(REPORT_PDF_URL, json=self.PAYLOAD)
        self.assertEqual(respuesta.status_code, 401)

    def test_plan_free_no_genera_pdf(self):
        # Misma barrera que /translate: sin plan de pago no hay traduccion ni PDF.
        with mock.patch.object(
            main,
            "verify_firebase_id_token",
            return_value={"uid": "uid-free", "email": "nuevo@empresa.com"},
        ), mock.patch.object(
            main, "get_user_profile", return_value={"plan": "free"}
        ), mock.patch.object(
            main, "_translate_payload", new=mock.AsyncMock()
        ) as translate_mock, mock.patch.object(
            main, "generate_executive_pdf"
        ) as pdf_mock:
            with TestClient(main.app) as client:
                respuesta = client.post(
                    REPORT_PDF_URL,
                    headers={"Authorization": "Bearer firebase-token"},
                    json=self.PAYLOAD,
                )

        self.assertEqual(respuesta.status_code, 403)
        self.assertEqual(respuesta.json()["error"], "forbidden")
        translate_mock.assert_not_awaited()
        pdf_mock.assert_not_called()

    def test_firestore_caido_es_503(self):
        with mock.patch.object(
            main,
            "verify_firebase_id_token",
            return_value={"uid": "uid-1", "email": "owner@empresa.com"},
        ), mock.patch.object(
            main, "get_user_profile", side_effect=RuntimeError("ADC missing")
        ):
            with TestClient(main.app) as client:
                respuesta = client.post(
                    REPORT_PDF_URL,
                    headers={"Authorization": "Bearer firebase-token"},
                    json=self.PAYLOAD,
                )
        self.assertEqual(respuesta.status_code, 503)

    def test_traduce_y_devuelve_pdf(self):
        translations = [
            {
                "finding_code": "SSL_CERT_EXPIRED",
                "titulo_amigable": "Certificado no válido",
                "impacto_negocio": "Los clientes reciben advertencias.",
                "plan_de_accion": ["Renovar el certificado."],
            }
        ]

        def fake_pdf(report_data, translations_data, output_path):
            self.assertEqual(report_data["domain"], "empresa.com")
            self.assertEqual(translations_data, translations)
            with open(output_path, "wb") as output:
                output.write(b"%PDF-1.7 test")
            return output_path

        with mock.patch.object(
            main,
            "verify_firebase_id_token",
            return_value={"uid": "uid-1", "email": "owner@empresa.com"},
        ), mock.patch.object(
            main, "get_user_profile", return_value=self.STARTER_PAGADO
        ), mock.patch.object(
            main,
            "_translate_payload",
            new=mock.AsyncMock(return_value=translations),
        ) as translate_mock, mock.patch.object(
            main,
            "generate_executive_pdf",
            side_effect=fake_pdf,
        ):
            with TestClient(main.app) as client:
                respuesta = client.post(
                    REPORT_PDF_URL,
                    headers={"Authorization": "Bearer firebase-token"},
                    json=self.PAYLOAD,
                )

        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(respuesta.headers["content-type"], "application/pdf")
        self.assertIn(
            'filename="zonguarn-empresa.com.pdf"',
            respuesta.headers["content-disposition"],
        )
        self.assertEqual(respuesta.content, b"%PDF-1.7 test")
        translated_payload = translate_mock.await_args.args[1]
        self.assertEqual(
            translated_payload.findings[0].finding_code,
            "SSL_CERT_EXPIRED",
        )


class TestCreateDomain(unittest.TestCase):
    """POST /api/v1/domains: la cuota de dominios se decide en el servidor."""

    HEADERS = {"Authorization": "Bearer firebase-token"}

    def _post(self, body, *, plan="starter", register=None, profile_error=None):
        from domain_registry import DomainRegistration

        register = register or mock.Mock(
            return_value=DomainRegistration("empresa.com", True, 1, 1, plan)
        )
        profile = mock.Mock(
            side_effect=profile_error,
            return_value=None if profile_error else {"plan": plan},
        )
        with mock.patch.object(
            main, "verify_firebase_id_token", return_value={"uid": "uid-1"}
        ), mock.patch.object(main, "get_user_profile", profile), mock.patch.object(
            main, "register_domain", register
        ):
            with TestClient(main.app) as client:
                respuesta = client.post(DOMAINS_URL, json=body, headers=self.HEADERS)
        return respuesta, register

    def test_requiere_bearer(self):
        with TestClient(main.app) as client:
            respuesta = client.post(DOMAINS_URL, json={"domain": "empresa.com"})
        self.assertEqual(respuesta.status_code, 401)
        self.assertEqual(respuesta.json()["error"], "unauthenticated")

    def test_crea_y_devuelve_201(self):
        respuesta, register = self._post({"domain": "https://Empresa.com/ruta"})
        self.assertEqual(respuesta.status_code, 201)
        self.assertEqual(
            respuesta.json(),
            {"domain": "empresa.com", "created": True, "count": 1, "limit": 1, "plan": "starter"},
        )
        # Llega normalizado y con el plan leido de Firestore.
        register.assert_called_once_with("uid-1", "empresa.com", "starter")

    def test_existente_devuelve_200_sin_consumir_cuota(self):
        from domain_registry import DomainRegistration

        respuesta, _ = self._post(
            {"domain": "empresa.com"},
            register=mock.Mock(
                return_value=DomainRegistration("empresa.com", False, 1, 1, "starter")
            ),
        )
        self.assertEqual(respuesta.status_code, 200)
        self.assertFalse(respuesta.json()["created"])

    def test_cuota_agotada_es_403_con_mensaje_del_servidor(self):
        from domain_registry import DomainQuotaExceeded

        respuesta, _ = self._post(
            {"domain": "otra.com"},
            register=mock.Mock(side_effect=DomainQuotaExceeded("starter", 1, 1)),
        )
        self.assertEqual(respuesta.status_code, 403)
        cuerpo = respuesta.json()
        self.assertEqual(cuerpo["error"], "forbidden")
        self.assertIn("1 dominio", cuerpo["detail"])
        self.assertIn("Agencia", cuerpo["detail"])

    def test_dominio_invalido_es_400(self):
        respuesta, register = self._post({"domain": "   "})
        self.assertEqual(respuesta.status_code, 400)
        register.assert_not_called()

    def test_destino_no_publico_es_400(self):
        respuesta, register = self._post({"domain": "localhost"})
        self.assertEqual(respuesta.status_code, 400)
        register.assert_not_called()

    def test_sin_perfil_cuenta_como_free(self):
        # Cuenta recien creada cuyo documento users/{uid} aun no existe.
        from domain_registry import DomainRegistration

        register = mock.Mock(return_value=DomainRegistration("a.com", True, 1, 1, "free"))
        with mock.patch.object(
            main, "verify_firebase_id_token", return_value={"uid": "uid-nuevo"}
        ), mock.patch.object(main, "get_user_profile", return_value=None), mock.patch.object(
            main, "register_domain", register
        ):
            with TestClient(main.app) as client:
                respuesta = client.post(DOMAINS_URL, json={"domain": "a.com"}, headers=self.HEADERS)
        self.assertEqual(respuesta.status_code, 201)
        register.assert_called_once_with("uid-nuevo", "a.com", "")

    def test_firestore_caido_al_leer_plan_es_503(self):
        respuesta, register = self._post(
            {"domain": "empresa.com"}, profile_error=RuntimeError("ADC missing")
        )
        self.assertEqual(respuesta.status_code, 503)
        register.assert_not_called()

    def test_firestore_caido_al_registrar_es_503(self):
        respuesta, _ = self._post(
            {"domain": "empresa.com"},
            register=mock.Mock(side_effect=RuntimeError("deadline exceeded")),
        )
        self.assertEqual(respuesta.status_code, 503)
        self.assertEqual(respuesta.json()["error"], "service_unavailable")


class TestStripeWebhook(unittest.TestCase):
    def test_sin_secreto_es_503(self):
        with mock.patch.dict(os.environ, {"STRIPE_WEBHOOK_SECRET": ""}, clear=False):
            with TestClient(main.app) as client:
                respuesta = client.post(
                    STRIPE_WEBHOOK_URL,
                    content=b"{}",
                    headers={"stripe-signature": "t=1,v1=abc"},
                )
        self.assertEqual(respuesta.status_code, 503)
        self.assertEqual(respuesta.json()["error"], "service_unavailable")

    def test_sin_firma_es_400(self):
        with mock.patch.dict(os.environ, {"STRIPE_WEBHOOK_SECRET": "whsec_test"}):
            with TestClient(main.app) as client:
                respuesta = client.post(STRIPE_WEBHOOK_URL, content=b"{}")
        self.assertEqual(respuesta.status_code, 400)
        self.assertIn("stripe-signature", respuesta.json()["detail"])

    def test_firma_invalida_es_400(self):
        with mock.patch.dict(os.environ, {"STRIPE_WEBHOOK_SECRET": "whsec_test"}):
            with mock.patch.object(
                main.stripe.Webhook,
                "construct_event",
                side_effect=main.stripe.SignatureVerificationError("bad", "sig"),
            ):
                with TestClient(main.app) as client:
                    respuesta = client.post(
                        STRIPE_WEBHOOK_URL,
                        content=b"{}",
                        headers={"stripe-signature": "t=1,v1=abc"},
                    )
        self.assertEqual(respuesta.status_code, 400)
        self.assertEqual(respuesta.json()["error"], "invalid_request")

    def test_checkout_completed_devuelve_200_rapido(self):
        evento = {
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_test",
                    "customer_email": "pago@empresa.com",
                    "client_reference_id": "uid-1",
                    "mode": "payment",
                    "payment_status": "paid",
                }
            },
        }
        with mock.patch.dict(os.environ, {"STRIPE_WEBHOOK_SECRET": "whsec_test"}):
            with mock.patch.object(
                main.stripe.Webhook, "construct_event", return_value=evento
            ) as construct:
                with mock.patch.object(main, "apply_stripe_event") as apply:
                    with TestClient(main.app) as client:
                        respuesta = client.post(
                            STRIPE_WEBHOOK_URL,
                            content=b'{"type":"checkout.session.completed"}',
                            headers={"stripe-signature": "t=1,v1=abc"},
                        )
        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(respuesta.json(), {"received": True})
        construct.assert_called_once()
        apply.assert_called_once_with(evento)

    def test_otros_eventos_tambien_responden_200(self):
        evento = {"type": "ping", "data": {"object": {}}}
        with mock.patch.dict(os.environ, {"STRIPE_WEBHOOK_SECRET": "whsec_test"}):
            with mock.patch.object(
                main.stripe.Webhook, "construct_event", return_value=evento
            ):
                with mock.patch.object(main, "apply_stripe_event") as apply:
                    with TestClient(main.app) as client:
                        respuesta = client.post(
                            STRIPE_WEBHOOK_URL,
                            content=b'{"type":"ping"}',
                            headers={"stripe-signature": "t=1,v1=abc"},
                        )
        self.assertEqual(respuesta.status_code, 200)
        apply.assert_called_once()


class TestUsersMe(unittest.TestCase):
    def test_sin_token_es_401(self):
        with TestClient(main.app) as client:
            respuesta = client.get(USERS_ME_URL)
        self.assertEqual(respuesta.status_code, 401)

    def test_devuelve_el_plan(self):
        with mock.patch.object(
            main, "verify_firebase_id_token", return_value={"uid": "uid-1", "email": "a@b.com"}
        ), mock.patch.object(
            main,
            "get_user_profile",
            return_value={"plan": "business", "email": "a@b.com", "displayName": "Ana"},
        ):
            with TestClient(main.app) as client:
                respuesta = client.get(USERS_ME_URL, headers={"Authorization": "Bearer tok"})
        self.assertEqual(respuesta.status_code, 200)
        cuerpo = respuesta.json()
        self.assertEqual(cuerpo["plan"], "business")
        self.assertEqual(cuerpo["uid"], "uid-1")
        self.assertEqual(cuerpo["email"], "a@b.com")

    def test_sin_perfil_es_404(self):
        with mock.patch.object(
            main, "verify_firebase_id_token", return_value={"uid": "uid-1"}
        ), mock.patch.object(main, "get_user_profile", return_value=None):
            with TestClient(main.app) as client:
                respuesta = client.get(USERS_ME_URL, headers={"Authorization": "Bearer tok"})
        self.assertEqual(respuesta.status_code, 404)

    def test_firestore_caido_es_503(self):
        with mock.patch.object(
            main, "verify_firebase_id_token", return_value={"uid": "uid-1"}
        ), mock.patch.object(
            main, "get_user_profile", side_effect=RuntimeError("Firestore offline")
        ):
            with TestClient(main.app) as client:
                respuesta = client.get(USERS_ME_URL, headers={"Authorization": "Bearer tok"})
        self.assertEqual(respuesta.status_code, 503)

    def test_credenciales_admin_son_503(self):
        with mock.patch.object(
            main,
            "verify_firebase_id_token",
            side_effect=RuntimeError("DefaultCredentialsError: could not load"),
        ):
            with TestClient(main.app) as client:
                respuesta = client.get(USERS_ME_URL, headers={"Authorization": "Bearer tok"})
        self.assertEqual(respuesta.status_code, 503)
        self.assertEqual(respuesta.json()["error"], "service_unavailable")


class TestOpenApi(_ApiTestCase):
    def test_el_esquema_se_genera(self):
        esquema = self.client.get("/openapi.json").json()
        self.assertEqual(esquema["info"]["title"], "Zonguarn API")
        self.assertIn(SCAN_URL, esquema["paths"])
        self.assertIn(TRANSLATE_URL, esquema["paths"])

    def test_documenta_los_codigos_de_error(self):
        respuestas = self.client.get("/openapi.json").json()["paths"][SCAN_URL]["post"][
            "responses"
        ]
        for codigo in ("200", "400", "500", "504"):
            with self.subTest(codigo=codigo):
                self.assertIn(codigo, respuestas)

    def test_la_documentacion_interactiva_responde(self):
        self.assertEqual(self.client.get("/docs").status_code, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
