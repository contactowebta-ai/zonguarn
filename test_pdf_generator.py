"""Pruebas del generador de reportes ejecutivos.

WeasyPrint se sustituye por un doble: se verifica el HTML que recibe y la ruta
de exportacion, pero nunca se renderiza un PDF real. Asi la suite no paga el
costo del motor de maquetacion.

Ejecutar: python -m unittest test_pdf_generator -v
"""

from __future__ import annotations

import base64
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import httpx

import pdf_generator


def _report(score=72):
    return {
        "domain": "pyme-ejemplo.com",
        "security_score": score,
    }


def _translations():
    return [
        {
            "finding_code": "SSL_CERT_EXPIRED",
            "titulo_amigable": "El certificado del sitio dejo de ser valido",
            "impacto_negocio": (
                "Los visitantes reciben una advertencia y pueden abandonar "
                "el sitio antes de comprar."
            ),
            "plan_de_accion": [
                "Renovar el certificado.",
                "Configurar la renovacion automatica.",
            ],
            "severity": "critical",
            "titulo_tecnico": "Certificado expirado",
            "modules": ["ssl_tls"],
            "owasp_reference": "OWASP ASVS 9.1.1",
        }
    ]


class TestTemplateRendering(unittest.TestCase):
    def test_el_html_contiene_el_dominio_y_el_score(self):
        html = pdf_generator.render_executive_html(_report(), _translations())

        self.assertIn("pyme-ejemplo.com", html)
        self.assertIn("72", html)

    def test_renderiza_titulo_impacto_y_pasos(self):
        html = pdf_generator.render_executive_html(_report(), _translations())

        self.assertIn("El certificado del sitio dejo de ser valido", html)
        self.assertIn("Los visitantes reciben una advertencia", html)
        self.assertIn("Renovar el certificado.", html)
        self.assertIn("Configurar la renovacion automatica.", html)

    def test_renderiza_todos_los_hallazgos(self):
        translations = _translations() + [
            {
                "finding_code": "HDR_HSTS_MISSING",
                "titulo_amigable": "La conexion segura no es obligatoria",
                "impacto_negocio": "Un cliente podria entrar por una conexion insegura.",
                "plan_de_accion": ["Configurar Strict-Transport-Security."],
                "severity": "high",
            }
        ]
        html = pdf_generator.render_executive_html(_report(), translations)

        self.assertEqual(html.count('<article class="finding'), 2)
        self.assertIn("severity-critical", html)
        self.assertIn("severity-high", html)
        self.assertIn("El certificado del sitio dejo de ser valido", html)
        self.assertIn("La conexion segura no es obligatoria", html)

    def test_envia_scanned_at_coverage_y_resumen(self):
        report = {
            **_report(),
            "scanned_at": "2026-10-24T20:00:00+00:00",
            "coverage": {"modules_total": 4, "modules_conclusive": 3, "is_complete": False},
            "findings_summary": {"critical": 1, "high": 2, "total": 3},
        }
        html = pdf_generator.render_executive_html(report, _translations())
        self.assertIn("2026-10-24 20:00:00 UTC", html)
        self.assertIn("3 / 4 módulos", html)
        self.assertIn("1 críticos", html)

    def test_agencia_sustituye_la_marca(self):
        report = {
            **_report(),
            "brand_name": "Norte MSP",
            "brand_logo_url": "https://cdn.nortemsp.com/logo.png",
        }
        html = pdf_generator.render_executive_html(report, [])
        self.assertIn("Norte MSP · Reporte ejecutivo", html)
        self.assertIn('src="https://cdn.nortemsp.com/logo.png"', html)
        self.assertIn("Preparado por", html)
        self.assertIn("Norte MSP", html)
        self.assertNotIn("Zonguarn · Reporte ejecutivo", html)

    def test_logo_no_http_se_descarta(self):
        report = {**_report(), "brand_name": "Norte MSP", "brand_logo_url": "javascript:alert(1)"}
        html = pdf_generator.render_executive_html(report, [])
        self.assertNotIn("javascript:", html)
        self.assertNotIn('<img class="brand-logo"', html)

    def test_sin_traducciones_muestra_un_estado_vacio(self):
        html = pdf_generator.render_executive_html(_report(), [])
        self.assertIn("No hay hallazgos traducidos", html)

    def test_score_none_se_presenta_como_no_medido(self):
        html = pdf_generator.render_executive_html(_report(None), [])
        self.assertIn("N/D", html)
        self.assertIn("no medido", html)

    def test_el_contenido_no_confiable_se_escapa(self):
        report = {"domain": "<script>alert(1)</script>.com", "security_score": 90}
        translations = _translations()
        translations[0]["titulo_amigable"] = "<img src=x onerror=alert(1)>"

        html = pdf_generator.render_executive_html(report, translations)

        self.assertNotIn("<script>", html)
        self.assertNotIn("<img src=x", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("&lt;img", html)

    def test_rechaza_score_fuera_de_rango(self):
        for score in (-1, 101):
            with self.subTest(score=score):
                with self.assertRaises(ValueError):
                    pdf_generator.render_executive_html(_report(score), [])

    def test_rechaza_un_dominio_vacio(self):
        with self.assertRaises(ValueError):
            pdf_generator.render_executive_html(
                {"domain": "  ", "security_score": 80}, []
            )


class TestContextFindings(unittest.TestCase):
    """INFO y no concluyentes solo aparecen en la nota de cobertura."""

    def _context(self, code, severity, title, module="subdomains"):
        return {"finding_code": code, "severity": severity, "title": title, "module": module}

    def _translated(self, code, severity):
        return {
            "finding_code": code,
            "titulo_amigable": f"Falso riesgo {code}",
            "impacto_negocio": "Impacto inventado.",
            "plan_de_accion": ["Paso innecesario."],
            "severity": severity,
            "titulo_tecnico": f"Tecnico {code}",
            "modules": ["subdomains"],
        }

    def test_info_y_no_concluyentes_van_a_la_nota_de_cobertura(self):
        report = {
            **_report(),
            "findings": [
                self._context("SSL_CERT_EXPIRED", "critical", "Certificado expirado", "ssl_tls"),
                self._context("SUB_NONE_FOUND", "info", "Sin subdominios"),
                self._context("SSL_SCAN_INCONCLUSIVE", "medium", "TLS no concluyente", "ssl_tls"),
            ],
            "module_status": {
                "ssl_tls": {"status": "tls_error", "is_conclusive": False},
                "subdomains": {"status": "completed", "is_conclusive": True},
            },
        }
        translations = _translations() + [
            self._translated("SUB_NONE_FOUND", "info"),
            self._translated("SSL_SCAN_INCONCLUSIVE", "medium"),
        ]
        html = pdf_generator.render_executive_html(report, translations)
        prioridades, nota = html.split('<section class="coverage-note">')

        self.assertEqual(html.count('<article class="finding'), 1)
        self.assertNotIn("Falso riesgo", html)
        self.assertNotIn("Sin subdominios", prioridades)
        self.assertIn("Cobertura y estado de los módulos", nota)
        self.assertIn("Subdominios: Sin subdominios", nota)
        self.assertIn("Certificado SSL/TLS: TLS no concluyente", nota)
        self.assertIn("Certificado SSL/TLS: no concluyente", nota)
        self.assertIn("Subdominios: medido", nota)

    def test_filtra_traducciones_aunque_falten_los_hallazgos(self):
        html = pdf_generator.render_executive_html(
            _report(), [self._translated("SUB_SCAN_INCONCLUSIVE", "info")]
        )
        self.assertNotIn('<article class="finding', html)
        self.assertIn("No hay prioridades de acción confirmadas", html)
        self.assertIn("Tecnico SUB_SCAN_INCONCLUSIVE", html)

    def test_la_severidad_del_motor_manda_sobre_la_traduccion(self):
        report = {**_report(), "findings": [self._context("SUB_INVENTORY", "info", "Inventario")]}
        translation = self._translated("SUB_INVENTORY", None)
        del translation["severity"]
        html = pdf_generator.render_executive_html(report, [translation])
        self.assertNotIn("Falso riesgo", html)
        self.assertIn("Inventario", html)

    def test_sin_contexto_no_hay_nota(self):
        html = pdf_generator.render_executive_html(_report(), _translations())
        self.assertNotIn('<section class="coverage-note">', html)

    def test_la_nota_escapa_contenido_no_confiable(self):
        report = {**_report(), "findings": [self._context("SUB_INVENTORY", "info", "<b>x</b>")]}
        html = pdf_generator.render_executive_html(report, [])
        self.assertNotIn("<b>x</b>", html)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", html)

    def test_cobertura_insuficiente_no_muestra_score(self):
        report = {
            **_report(90),
            "coverage": {"modules_total": 4, "modules_conclusive": 2, "is_complete": False},
        }
        html = pdf_generator.render_executive_html(report, [])
        self.assertIn("N/D", html)
        self.assertIn("Análisis incompleto: solo 2 de 4 módulos", html)
        self.assertNotIn(pdf_generator._SCORE_GREEN, html)


class TestPdfExport(unittest.TestCase):
    def test_mockea_weasyprint_y_le_entrega_html_renderizado(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "reporte.pdf"
            with mock.patch.object(pdf_generator, "_export_pdf") as export_mock:
                result = pdf_generator.generate_executive_pdf(
                    _report(), _translations(), str(output)
                )

        export_mock.assert_called_once()
        rendered = export_mock.call_args.args[0]
        self.assertIn("pyme-ejemplo.com", rendered)
        self.assertIn("72", rendered)
        self.assertEqual(Path(result).name, "reporte.pdf")

    def test_invoca_la_exportacion_con_la_ruta_solicitada(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "cliente" / "reporte.pdf"
            with mock.patch.object(pdf_generator, "_export_pdf") as export_mock:
                pdf_generator.generate_executive_pdf(
                    _report(), _translations(), str(output)
                )

            export_mock.assert_called_once()
            self.assertEqual(export_mock.call_args.args[1], output.resolve())

    def test_crea_el_directorio_de_salida_si_no_existe(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "cliente" / "reportes" / "reporte.pdf"
            with mock.patch.object(pdf_generator, "_export_pdf"):
                pdf_generator.generate_executive_pdf(
                    _report(), _translations(), str(output)
                )

            self.assertTrue(output.parent.is_dir())

    def test_rechaza_una_extension_que_no_sea_pdf(self):
        with self.assertRaises(ValueError):
            pdf_generator.generate_executive_pdf(
                _report(), _translations(), "reporte.html"
            )


# ---------------------------------------------------------------------------
# url_fetcher seguro (SSRF)
# ---------------------------------------------------------------------------

PNG_BYTES = b"\x89PNG\r\n\x1a\nfake"
PNG_DATA_URI = "data:image/png;base64," + base64.b64encode(PNG_BYTES).decode()


def _resolves_to(*ips: str):
    """Doble de getaddrinfo que devuelve siempre `ips`."""

    def fake(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ips]

    return fake


def _transport(handler):
    calls: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return handler(request)

    return httpx.MockTransport(wrapped), calls


def _png_response(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, headers={"Content-Type": "image/png"}, content=PNG_BYTES)


class TestFetchPdfResource(unittest.TestCase):
    def _patch_dns(self, fake):
        patcher = mock.patch.object(pdf_generator.socket, "getaddrinfo", side_effect=fake)
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked

    def test_timeout_por_defecto_es_3_segundos(self):
        self.assertEqual(pdf_generator.REMOTE_FETCH_TIMEOUT_SECONDS, 3.0)

    def test_data_image_se_decodifica_sin_red(self):
        dns = self._patch_dns(_resolves_to("93.184.216.34"))
        resource = pdf_generator.fetch_pdf_resource(PNG_DATA_URI)
        self.assertEqual(resource.body, PNG_BYTES)
        self.assertEqual(resource.mime_type, "image/png")
        dns.assert_not_called()

    def test_esquemas_no_permitidos(self):
        dns = self._patch_dns(_resolves_to("93.184.216.34"))
        for url in (
            "file:///etc/passwd",
            "file:///C:/Windows/win.ini",
            "logo.png",
            "../secrets.txt",
            "ftp://cdn.acme.com/logo.png",
            "gopher://127.0.0.1:6379/_INFO",
            "data:text/html;base64,PGgxPmhpPC9oMT4=",
            "data:application/pdf;base64,JVBERg==",
            "",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    pdf_generator.fetch_pdf_resource(url)
        dns.assert_not_called()

    def test_ips_no_publicas_se_rechazan_antes_de_conectar(self):
        transport, calls = _transport(_png_response)
        for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.10", "169.254.169.254", "::1", "fd00::1"):
            with self.subTest(ip=ip):
                self._patch_dns(_resolves_to(ip))
                with self.assertRaisesRegex(ValueError, "no pública"):
                    pdf_generator.fetch_pdf_resource(
                        "https://logo.acme.com/a.png", transport=transport
                    )
        self.assertEqual(calls, [])

    def test_una_sola_ip_privada_entre_varias_basta_para_rechazar(self):
        self._patch_dns(_resolves_to("93.184.216.34", "10.0.0.5"))
        transport, calls = _transport(_png_response)
        with self.assertRaises(ValueError):
            pdf_generator.fetch_pdf_resource("https://logo.acme.com/a.png", transport=transport)
        self.assertEqual(calls, [])

    def test_dns_lento_se_abandona_por_timeout(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def slow(*args, **kwargs):
            release.wait(5)
            return _resolves_to("93.184.216.34")(*args, **kwargs)

        self._patch_dns(slow)
        started = time.monotonic()
        with self.assertRaisesRegex(ValueError, "DNS"):
            pdf_generator.assert_public_host("lento.acme.com", 443, timeout=0.1)
        self.assertLess(time.monotonic() - started, 2)

    def test_dns_fallido_se_rechaza(self):
        self._patch_dns(mock.Mock(side_effect=socket.gaierror("NXDOMAIN")))
        with self.assertRaisesRegex(ValueError, "resolver"):
            pdf_generator.assert_public_host("no-existe.acme.com", 443)

    def test_descarga_imagen_publica(self):
        self._patch_dns(_resolves_to("93.184.216.34"))
        transport, calls = _transport(_png_response)
        resource = pdf_generator.fetch_pdf_resource(
            "https://logo.acme.com/a.png", transport=transport
        )
        self.assertEqual(resource.body, PNG_BYTES)
        self.assertEqual(resource.mime_type, "image/png")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].headers["accept"], "image/*")

    def test_contenido_que_no_es_imagen_se_rechaza(self):
        self._patch_dns(_resolves_to("93.184.216.34"))
        transport, _ = _transport(
            lambda request: httpx.Response(
                200, headers={"Content-Type": "text/html"}, content=b"<html></html>"
            )
        )
        with self.assertRaisesRegex(ValueError, "imagen"):
            pdf_generator.fetch_pdf_resource("https://logo.acme.com/a.png", transport=transport)

    def test_respuesta_no_200_se_rechaza(self):
        self._patch_dns(_resolves_to("93.184.216.34"))
        transport, _ = _transport(lambda request: httpx.Response(404))
        with self.assertRaisesRegex(ValueError, "404"):
            pdf_generator.fetch_pdf_resource("https://logo.acme.com/a.png", transport=transport)

    def test_imagen_demasiado_grande_se_corta(self):
        self._patch_dns(_resolves_to("93.184.216.34"))
        transport, _ = _transport(_png_response)
        with mock.patch.object(pdf_generator, "_MAX_RESOURCE_BYTES", 4):
            with self.assertRaisesRegex(ValueError, "tamaño"):
                pdf_generator.fetch_pdf_resource(
                    "https://logo.acme.com/a.png", transport=transport
                )

    def test_redireccion_hacia_red_interna_se_rechaza(self):
        def dns(host, port, *args, **kwargs):
            ip = "127.0.0.1" if host == "interno.acme.com" else "93.184.216.34"
            return _resolves_to(ip)(host, port)

        self._patch_dns(dns)
        transport, calls = _transport(
            lambda request: httpx.Response(
                302, headers={"Location": "http://interno.acme.com/admin.png"}
            )
        )
        with self.assertRaisesRegex(ValueError, "no pública"):
            pdf_generator.fetch_pdf_resource("https://logo.acme.com/a.png", transport=transport)
        self.assertEqual(len(calls), 1)

    def test_redireccion_publica_se_sigue(self):
        self._patch_dns(_resolves_to("93.184.216.34"))

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/viejo.png":
                return httpx.Response(301, headers={"Location": "/nuevo.png"})
            return _png_response(request)

        transport, calls = _transport(handler)
        resource = pdf_generator.fetch_pdf_resource(
            "https://logo.acme.com/viejo.png", transport=transport
        )
        self.assertEqual(resource.url, "https://logo.acme.com/nuevo.png")
        self.assertEqual(len(calls), 2)

    def test_demasiadas_redirecciones(self):
        self._patch_dns(_resolves_to("93.184.216.34"))
        transport, calls = _transport(
            lambda request: httpx.Response(302, headers={"Location": "/otra.png"})
        )
        with self.assertRaisesRegex(ValueError, "redirecciones"):
            pdf_generator.fetch_pdf_resource("https://logo.acme.com/a.png", transport=transport)
        self.assertEqual(len(calls), 4)

    def test_credenciales_en_la_url_se_rechazan(self):
        dns = self._patch_dns(_resolves_to("93.184.216.34"))
        with self.assertRaises(ValueError):
            pdf_generator.fetch_pdf_resource("https://user:pw@logo.acme.com/a.png")
        dns.assert_not_called()


class _FakeUrlFetcherResponse:
    def __init__(self, url, body=None, headers=None, status=200, **kwargs):
        self.url = url
        self.body = body
        self.headers = headers
        self.status = status


def _fake_weasyprint_modules(html_cls=None):
    package = types.ModuleType("weasyprint")
    package.HTML = html_cls or mock.Mock()
    urls = types.ModuleType("weasyprint.urls")
    urls.URLFetcherResponse = _FakeUrlFetcherResponse
    package.urls = urls
    return {"weasyprint": package, "weasyprint.urls": urls}


class TestWeasyPrintIntegration(unittest.TestCase):
    def test_export_usa_el_fetcher_seguro(self):
        html_cls = mock.Mock()
        with mock.patch.dict(sys.modules, _fake_weasyprint_modules(html_cls)):
            pdf_generator._export_pdf("<html></html>", Path("salida.pdf"))
        kwargs = html_cls.call_args.kwargs
        self.assertIs(kwargs["url_fetcher"], pdf_generator._safe_url_fetcher)
        self.assertEqual(kwargs["string"], "<html></html>")
        html_cls.return_value.write_pdf.assert_called_once_with(target="salida.pdf")

    def test_fetcher_entrega_url_fetcher_response(self):
        with mock.patch.dict(sys.modules, _fake_weasyprint_modules()):
            response = pdf_generator._safe_url_fetcher(PNG_DATA_URI)
        self.assertIsInstance(response, _FakeUrlFetcherResponse)
        self.assertEqual(response.body, PNG_BYTES)
        self.assertEqual(response.headers, {"Content-Type": "image/png"})

    def test_fetcher_propaga_el_rechazo(self):
        with mock.patch.dict(sys.modules, _fake_weasyprint_modules()):
            with self.assertLogs("zonguarn.pdf", level="WARNING"):
                with self.assertRaises(ValueError):
                    pdf_generator._safe_url_fetcher("file:///etc/passwd")


if __name__ == "__main__":
    unittest.main(verbosity=2)
