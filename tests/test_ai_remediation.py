"""Pruebas de `api/ai_remediation.py`.

Gemini y Firestore se sustituyen por dobles: ninguna prueba llama a la API
ni escribe en la nube. Se verifica el cache, el 400 sin critical/high, la
lista blanca de `finding_code` y la autenticación.

Ejecutar: python -m unittest tests.test_ai_remediation -v
"""

from __future__ import annotations

import logging
import os
import unittest
from unittest import mock

from fastapi.testclient import TestClient

import main
from api import ai_remediation, deps

logging.getLogger("zonguarn.remediation").setLevel(logging.CRITICAL)
logging.getLogger("zonguarn.api").setLevel(logging.CRITICAL)

REMEDIATION_URL = "/api/v1/scans/scan-1/remediation"
BEARER = {"Authorization": "Bearer firebase-token"}
PAID = {"plan": "business", "subscriptionStatus": "active"}

PLAN_MD = """\
# Plan de Acción Ejecutivo y Técnico
## Resumen ejecutivo
El certificado caducó y hay que renovarlo.
## SSL_CERT_EXPIRED — Certificado
**Prioridad:** Crítica
### Acción ejecutiva
Aprobar la renovación.
### Pasos técnicos
1. Emitir un certificado nuevo.
### Verificación
Abrir el sitio sin aviso del navegador.
"""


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
        self.updates: list[dict] = []

    def get(self):
        return _Snap(self.id, self.store.get(self.path))

    def update(self, data: dict) -> None:
        self.updates.append(data)
        current = dict(self.store.get(self.path) or {})
        current.update(data)
        self.store[self.path] = current

    def collection(self, name: str):
        return _Col(self.store, f"{self.path}/{name}")


class _Col:
    def __init__(self, store: dict, prefix: str) -> None:
        self.store = store
        self.prefix = prefix

    def document(self, doc_id: str) -> _Doc:
        return _Doc(self.store, f"{self.prefix}/{doc_id}")

    def stream(self):
        for path, data in self.store.items():
            parent, _, doc_id = path.rpartition("/")
            if parent == self.prefix:
                yield _Snap(doc_id, data)


class FakeDb:
    def __init__(self, store: dict) -> None:
        self.store = store

    def collection(self, name: str) -> _Col:
        return _Col(self.store, name)


def _scan(*findings, cached=None, domain="acme.com"):
    data = {
        "domain": domain,
        "findings": [
            {
                "code": code,
                "severity": severity,
                "title": f"Titulo {code}",
                "module": "ssl_tls",
                "evidence": {"observed": True},
            }
            for code, severity in findings
        ],
    }
    if cached is not None:
        data["ai_remediation_md"] = cached
    return data


class TestRemediationFindings(unittest.TestCase):
    def test_solo_critical_y_high_unicos_criticos_primero(self):
        selected = ai_remediation.remediation_findings(
            {
                "findings": [
                    {"code": "LOW_X", "severity": "low"},
                    {"code": "HDR_HSTS_MISSING", "severity": "high"},
                    {"code": "SSL_CERT_EXPIRED", "severity": "critical"},
                    {"code": "HDR_HSTS_MISSING", "severity": "high"},
                    {"finding_code": "PORT_RDP_OPEN", "severity": "HIGH"},
                    {"code": "", "severity": "critical"},
                    "basura",
                ]
            }
        )
        self.assertEqual(
            [item["code"] for item in selected],
            ["SSL_CERT_EXPIRED", "HDR_HSTS_MISSING", "PORT_RDP_OPEN"],
        )

    def test_vacio_si_no_hay_severidad_alta(self):
        self.assertEqual(
            ai_remediation.remediation_findings(
                {"findings": [{"code": "X", "severity": "medium"}]}
            ),
            [],
        )


class TestWhitelist(unittest.TestCase):
    def test_descarta_codigos_inventados_y_completa_faltantes(self):
        findings = [
            {"code": "SSL_CERT_EXPIRED", "title": "Certificado"},
            {"code": "PORT_RDP_OPEN", "title": "RDP"},
        ]
        raw = (
            "# Plan\n"
            "## Resumen ejecutivo\nResumen.\n"
            "## SSL_CERT_EXPIRED — ok\nPasos. <script>alert(1)</script>\n"
            "## CVE_INVENTADA — no\nInventado.\n"
        )
        cleaned = ai_remediation.enforce_whitelist(raw, findings)
        self.assertIn("SSL_CERT_EXPIRED", cleaned)
        self.assertIn("PORT_RDP_OPEN", cleaned)
        self.assertNotIn("CVE_INVENTADA", cleaned)
        self.assertNotIn("<script>", cleaned)
        self.assertIn("&lt;script", cleaned)

    def test_sin_secciones_validas_falla(self):
        with self.assertRaises(ai_remediation.RemediationUnavailable):
            ai_remediation.enforce_whitelist("## INVENTADO\ntexto", [{"code": "REAL"}])

    def test_acepta_variantes_del_encabezado_de_codigo(self):
        findings = [{"code": "SSL_CERT_EXPIRED", "title": "Certificado"}]
        for heading in (
            "## **SSL_CERT_EXPIRED** — Certificado",
            "## 1. SSL_CERT_EXPIRED — Certificado",
            "### SSL_CERT_EXPIRED — Certificado",
            "## `SSL_CERT_EXPIRED` — Certificado",
            "### 2) **`SSL_CERT_EXPIRED`** — Certificado",
            "## **1. SSL_CERT_EXPIRED — Certificado**",
        ):
            with self.subTest(heading=heading):
                raw = f"# Plan\n## Resumen ejecutivo\nResumen.\n{heading}\n### Pasos técnicos\n1. Renovar."
                cleaned = ai_remediation.enforce_whitelist(raw, findings)
                self.assertEqual(cleaned, raw)

    def test_h3_descarta_codigos_inventados_y_conserva_subsecciones(self):
        raw = (
            "### SSL_CERT_EXPIRED — ok\n"
            "### Verificación\nComprobar.\n"
            "### CVE_INVENTADA — no\nInventado.\n"
            "### Pasos técnicos\nTambién fuera.\n"
            "### HDR_HSTS_MISSING — ok\nConfigurar HSTS."
        )
        cleaned = ai_remediation.enforce_whitelist(
            raw, [{"code": "SSL_CERT_EXPIRED"}, {"code": "HDR_HSTS_MISSING"}]
        )
        self.assertIn("### Verificación\nComprobar.", cleaned)
        self.assertIn("Configurar HSTS.", cleaned)
        self.assertNotIn("CVE_INVENTADA", cleaned)
        self.assertNotIn("También fuera.", cleaned)

    def test_quita_el_bloque_markdown_que_envuelve_la_respuesta(self):
        findings = [{"code": "SSL_CERT_EXPIRED"}]
        for language in ("markdown", "md", ""):
            with self.subTest(language=language):
                raw = f"```{language}\n{PLAN_MD}```"
                self.assertEqual(ai_remediation.enforce_whitelist(raw, findings), PLAN_MD.strip())

    def test_conserva_bloques_de_codigo_internos(self):
        findings = [{"code": "SSL_CERT_EXPIRED"}]
        body = "## SSL_CERT_EXPIRED\n```bash\nopenssl x509\n```"
        self.assertEqual(ai_remediation.enforce_whitelist(body, findings), body)
        self.assertEqual(
            ai_remediation.enforce_whitelist(f"```markdown\n{body}\n```", findings), body
        )
        two_blocks = "```\ninicio\n```\n## SSL_CERT_EXPIRED\n```\nfin\n```"
        self.assertEqual(ai_remediation.enforce_whitelist(two_blocks, findings), two_blocks)

    def test_sin_secciones_validas_registra_el_inicio_de_la_respuesta(self):
        raw = "Texto libre. " + "x" * 400 + "FINAL"
        with self.assertLogs("zonguarn.remediation", level="WARNING") as logs:
            with self.assertRaises(ai_remediation.RemediationUnavailable):
                ai_remediation.enforce_whitelist(raw, [{"code": "REAL"}])
        message = logs.output[-1]
        self.assertIn(raw[:300], message)
        self.assertNotIn(raw[:301], message)


class TestGenerateRemediation(unittest.TestCase):
    def test_llama_a_gemini_con_prompt_estricto_y_filtra(self):
        client = mock.Mock()
        client.models.generate_content.return_value = mock.Mock(text=PLAN_MD)
        result = ai_remediation.generate_remediation(
            "acme.com",
            [{"code": "SSL_CERT_EXPIRED", "severity": "critical", "title": "Cert"}],
            client=client,
        )
        self.assertIn("SSL_CERT_EXPIRED", result)
        kwargs = client.models.generate_content.call_args.kwargs
        self.assertIn("acme.com", kwargs["contents"])
        self.assertIn("SSL_CERT_EXPIRED", kwargs["contents"])
        self.assertIn("No diagnosticas", kwargs["config"].system_instruction)

    def test_usa_razonamiento_bajo_y_temperatura_por_defecto(self):
        client = mock.Mock()
        client.models.generate_content.return_value = mock.Mock(text=PLAN_MD)
        ai_remediation.generate_remediation(
            "acme.com",
            [{"code": "SSL_CERT_EXPIRED", "severity": "critical", "title": "Cert"}],
            client=client,
        )
        config = client.models.generate_content.call_args.kwargs["config"]
        self.assertEqual(config.thinking_config.thinking_level, "LOW")
        self.assertIsNone(config.temperature)

    def test_modelo_por_defecto_sin_variable_de_entorno(self):
        client = mock.Mock()
        client.models.generate_content.return_value = mock.Mock(text=PLAN_MD)
        with mock.patch.dict(os.environ, {ai_remediation.GEMINI_MODEL_ENV: ""}):
            self.assertEqual(ai_remediation.gemini_model(), "gemini-3.5-flash-lite")
            ai_remediation.generate_remediation(
                "acme.com",
                [{"code": "SSL_CERT_EXPIRED", "severity": "critical", "title": "Cert"}],
                client=client,
            )
        self.assertEqual(
            client.models.generate_content.call_args.kwargs["model"], "gemini-3.5-flash-lite"
        )

    def test_la_variable_de_entorno_sigue_teniendo_prioridad(self):
        with mock.patch.dict(os.environ, {ai_remediation.GEMINI_MODEL_ENV: "otro-modelo"}):
            self.assertEqual(ai_remediation.gemini_model(), "otro-modelo")

    def test_sin_clave_no_importa_el_sdk(self):
        with mock.patch.dict(os.environ, {"ZONGUARN_GEMINI_API_KEY": ""}, clear=False), \
             mock.patch.object(ai_remediation, "_gemini_client") as factory:
            with self.assertRaises(ai_remediation.RemediationUnavailable):
                ai_remediation.generate_remediation("acme.com", [{"code": "X"}])
        factory.assert_not_called()

    def test_respuesta_vacia_es_error(self):
        client = mock.Mock()
        client.models.generate_content.return_value = mock.Mock(text="   ")
        with self.assertRaises(ai_remediation.RemediationUnavailable):
            ai_remediation.generate_remediation(
                "acme.com",
                [{"code": "SSL_CERT_EXPIRED", "severity": "critical"}],
                client=client,
            )


class TestFindOwnedScan(unittest.TestCase):
    def test_solo_mira_dominios_del_uid(self):
        store = {
            "users/uid-1/domains/acme.com": {"domain": "acme.com"},
            "users/uid-1/domains/acme.com/scans/scan-1": _scan(("SSL_CERT_EXPIRED", "critical")),
            "users/uid-2/domains/otro.com/scans/scan-1": {"domain": "otro.com"},
        }
        with mock.patch.object(ai_remediation, "init_firebase_admin", return_value=FakeDb(store)):
            owned = ai_remediation.find_owned_scan("uid-1", "scan-1")
        self.assertEqual(owned.domain, "acme.com")
        self.assertEqual(owned.data["findings"][0]["code"], "SSL_CERT_EXPIRED")

    def test_ajeno_es_none(self):
        store = {"users/uid-2/domains/otro.com/scans/scan-1": {"domain": "otro.com"}}
        with mock.patch.object(ai_remediation, "init_firebase_admin", return_value=FakeDb(store)):
            self.assertIsNone(ai_remediation.find_owned_scan("uid-1", "scan-1"))


class _HttpCase(unittest.TestCase):
    def setUp(self) -> None:
        self._patch(deps, "verify_firebase_id_token", return_value={"uid": "uid-1"})
        self.profile = self._patch(deps, "get_user_profile", return_value=dict(PAID))
        self.owned = ai_remediation.OwnedScan(
            ref=mock.Mock(), data=_scan(("SSL_CERT_EXPIRED", "critical")), domain="acme.com"
        )
        self.find = self._patch(ai_remediation, "find_owned_scan", return_value=self.owned)
        self.generate = self._patch(
            ai_remediation, "generate_remediation", return_value=PLAN_MD
        )
        self.store = self._patch(ai_remediation, "store_remediation")
        self.client = TestClient(main.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)

    def _patch(self, target, name, **kwargs):
        patcher = mock.patch.object(target, name, **kwargs)
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked

    def _post(self, url=REMEDIATION_URL, headers=BEARER):
        return self.client.post(url, headers=headers)


class TestRemediationEndpoint(_HttpCase):
    def test_genera_guarda_y_no_cachea_si_es_nuevo(self):
        respuesta = self._post()
        self.assertEqual(respuesta.status_code, 200)
        body = respuesta.json()
        self.assertFalse(body["cached"])
        self.assertTrue(body["stored"])
        self.assertEqual(body["ai_remediation_md"], PLAN_MD)
        self.assertEqual(body["domain"], "acme.com")
        self.generate.assert_called_once()
        self.store.assert_called_once()

    def test_cache_no_llama_a_gemini(self):
        self.owned.data["ai_remediation_md"] = "plan guardado"
        respuesta = self._post()
        self.assertEqual(respuesta.status_code, 200)
        self.assertTrue(respuesta.json()["cached"])
        self.assertEqual(respuesta.json()["ai_remediation_md"], "plan guardado")
        self.generate.assert_not_called()
        self.store.assert_not_called()

    def test_sin_critical_ni_high_es_400(self):
        self.owned = ai_remediation.OwnedScan(
            ref=mock.Mock(), data=_scan(("HDR_X", "medium")), domain="acme.com"
        )
        self.find.return_value = self.owned
        respuesta = self._post()
        self.assertEqual(respuesta.status_code, 400)
        self.assertIn("no requiere remediación", respuesta.json()["detail"])
        self.generate.assert_not_called()

    def test_escaneo_ajeno_es_404(self):
        self.find.return_value = None
        respuesta = self._post()
        self.assertEqual(respuesta.status_code, 404)
        self.generate.assert_not_called()

    def test_id_malicioso_es_404_sin_consultar(self):
        respuesta = self._post("/api/v1/scans/../users/remediation")
        self.assertIn(respuesta.status_code, (400, 404))
        self.find.assert_not_called()

    def test_sin_sesion_es_401(self):
        respuesta = self._post(headers={})
        self.assertEqual(respuesta.status_code, 401)

    def test_plan_free_es_403(self):
        self.profile.return_value = {"plan": "free"}
        respuesta = self._post()
        self.assertEqual(respuesta.status_code, 403)
        self.find.assert_not_called()

    def test_gemini_caido_es_503(self):
        self.generate.side_effect = RuntimeError("quota")
        respuesta = self._post()
        self.assertEqual(respuesta.status_code, 503)
        self.store.assert_not_called()

    def test_fallo_al_guardar_igual_devuelve_el_plan(self):
        self.store.side_effect = RuntimeError("deadline")
        respuesta = self._post()
        self.assertEqual(respuesta.status_code, 200)
        self.assertFalse(respuesta.json()["stored"])
        self.assertEqual(respuesta.json()["ai_remediation_md"], PLAN_MD)


if __name__ == "__main__":
    unittest.main(verbosity=2)
