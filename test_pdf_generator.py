"""Pruebas del generador de reportes ejecutivos.

WeasyPrint se sustituye por un doble: se verifica el HTML que recibe y la ruta
de exportacion, pero nunca se renderiza un PDF real. Asi la suite no paga el
costo del motor de maquetacion.

Ejecutar: python -m unittest test_pdf_generator -v
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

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
            }
        ]
        html = pdf_generator.render_executive_html(_report(), translations)

        self.assertEqual(html.count('<article class="finding">'), 2)
        self.assertIn("El certificado del sitio dejo de ser valido", html)
        self.assertIn("La conexion segura no es obligatoria", html)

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
