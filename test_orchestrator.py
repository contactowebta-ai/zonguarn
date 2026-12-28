"""
Pruebas del orquestador y del Security Score.

El foco esta en `calculate_security_score`: es la funcion que produce el numero
que el dueno del negocio ve como indicador principal, asi que su aritmetica se
verifica exhaustivamente, incluido el limite inferior de 0.

Ninguna prueba toca la red: los modulos se sustituyen con dobles que devuelven
resultados controlados.

Ejecutar:  python -m unittest test_orchestrator -v
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import unittest
from dataclasses import dataclass, field
from typing import Any
from unittest import mock

from core_types import Finding, ScanStatus, Severity
from orchestrator import (
    BASE_SCORE,
    COVERAGE_COMPLETE,
    COVERAGE_INCOMPLETE,
    COVERAGE_PARTIAL,
    HEADERS_MODULE,
    SSL_MODULE,
    PORTS_MODULE,
    SUBDOMAINS_MODULE,
    DomainScanReport,
    calculate_security_score,
    coverage_status,
    main,
    scan_domain,
    scan_domain_async,
    scan_domains,
)


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------


def _finding(severity: Severity, code: str = "TEST_CODE") -> Finding:
    return Finding(
        code=code,
        severity=severity,
        title=f"Hallazgo de prueba {severity.value}",
        evidence={"origen": "prueba"},
    )


def _findings(*severities: Severity) -> list[Finding]:
    return [_finding(severity) for severity in severities]


@dataclass
class _FakeResult:
    """Doble de un resultado de modulo, con el contrato que exige el orquestador."""

    status: ScanStatus = ScanStatus.COMPLETED
    findings: list[Finding] = field(default_factory=list)
    duration_ms: int = 5

    @property
    def is_conclusive(self) -> bool:
        return self.status == ScanStatus.COMPLETED

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: f.severity.penalty).severity

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "findings": [f.to_dict() for f in self.findings],
        }


MODULE_FUNCTIONS = (
    "scan_ssl_certificate",
    "scan_security_headers",
    "scan_ports",
    "scan_subdomains",
)


@contextlib.contextmanager
def _patch_modules(
    ssl_result=None,
    headers_result=None,
    ports_result=None,
    subdomains_result=None,
    ssl_side_effect=None,
):
    """Sustituye los cuatro modulos por dobles y cede los mocks para inspeccionarlos.

    `mock.patch.multiple` solo devuelve en su diccionario los mocks que crea el
    mismo, no los que se le pasan ya construidos, asi que se cede un diccionario
    propio.
    """
    resultados = (ssl_result, headers_result, ports_result, subdomains_result)
    mocks = {
        nombre: mock.Mock(
            return_value=resultado if resultado is not None else _FakeResult()
        )
        for nombre, resultado in zip(MODULE_FUNCTIONS, resultados)
    }
    mocks["scan_ssl_certificate"].side_effect = ssl_side_effect

    with mock.patch.multiple("orchestrator", **mocks):
        yield mocks


# ---------------------------------------------------------------------------
# Security Score: aritmetica
# ---------------------------------------------------------------------------


class TestScorePenaltyTable(unittest.TestCase):
    """Fija la tabla de penalizaciones acordada.

    Cambiar un valor cambia todos los scores historicos del producto, asi que
    esta prueba existe para que ningun ajuste pase inadvertido.
    """

    def test_la_tabla_es_la_acordada(self):
        esperado = {
            Severity.CRITICAL: 30,
            Severity.HIGH: 15,
            Severity.MEDIUM: 10,
            Severity.LOW: 5,
            Severity.INFO: 0,
        }
        for severity, penalizacion in esperado.items():
            with self.subTest(severity=severity):
                self.assertEqual(severity.penalty, penalizacion)

    def test_la_base_es_100(self):
        self.assertEqual(BASE_SCORE, 100)

    def test_las_penalizaciones_son_monotonas(self):
        orden = [
            Severity.CRITICAL,
            Severity.HIGH,
            Severity.MEDIUM,
            Severity.LOW,
            Severity.INFO,
        ]
        penalizaciones = [s.penalty for s in orden]
        self.assertEqual(penalizaciones, sorted(penalizaciones, reverse=True))


class TestCalculateSecurityScore(unittest.TestCase):
    def test_sin_hallazgos_da_100(self):
        self.assertEqual(calculate_security_score([]), 100)

    def test_un_hallazgo_de_cada_severidad(self):
        esperado = {
            Severity.CRITICAL: 70,
            Severity.HIGH: 85,
            Severity.MEDIUM: 90,
            Severity.LOW: 95,
            Severity.INFO: 100,
        }
        for severity, score in esperado.items():
            with self.subTest(severity=severity):
                self.assertEqual(calculate_security_score(_findings(severity)), score)

    def test_info_nunca_resta(self):
        # Aunque haya muchos, INFO describe el contexto del escaneo.
        self.assertEqual(calculate_security_score(_findings(*[Severity.INFO] * 50)), 100)

    def test_suma_de_severidades_distintas(self):
        # 100 - 30 - 15 - 10 - 5 = 40
        findings = _findings(
            Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW
        )
        self.assertEqual(calculate_security_score(findings), 40)

    def test_varios_del_mismo_tipo(self):
        casos = {
            (Severity.CRITICAL, 1): 70,
            (Severity.CRITICAL, 2): 40,
            (Severity.CRITICAL, 3): 10,
            (Severity.HIGH, 2): 70,
            (Severity.HIGH, 6): 10,
            (Severity.MEDIUM, 5): 50,
            (Severity.LOW, 4): 80,
            (Severity.LOW, 20): 0,
        }
        for (severity, cantidad), esperado in casos.items():
            with self.subTest(severity=severity, cantidad=cantidad):
                findings = _findings(*[severity] * cantidad)
                self.assertEqual(calculate_security_score(findings), esperado)

    def test_caso_realista(self):
        # Certificado expirado (critical), sin HSTS (high), sin CSP (medium),
        # sin XFO (medium), vigencia larga (low), respuesta 404 (info).
        findings = _findings(
            Severity.CRITICAL,
            Severity.HIGH,
            Severity.MEDIUM,
            Severity.MEDIUM,
            Severity.LOW,
            Severity.INFO,
        )
        # 100 - 30 - 15 - 10 - 10 - 5 - 0 = 30
        self.assertEqual(calculate_security_score(findings), 30)

    def test_el_orden_no_altera_el_resultado(self):
        findings = _findings(
            Severity.LOW, Severity.CRITICAL, Severity.INFO, Severity.MEDIUM
        )
        esperado = calculate_security_score(findings)
        self.assertEqual(calculate_security_score(list(reversed(findings))), esperado)
        self.assertEqual(esperado, 55)

    def test_es_determinista(self):
        findings = _findings(Severity.CRITICAL, Severity.MEDIUM, Severity.LOW)
        primero = calculate_security_score(findings)
        for _ in range(10):
            self.assertEqual(calculate_security_score(findings), primero)


class TestScoreFloor(unittest.TestCase):
    """El limite inferior de 0 nunca debe romperse."""

    def test_exactamente_cero(self):
        # 100 - 30 * 3 = 10; sumando un LOW y un LOW mas: 0 exacto.
        findings = _findings(
            Severity.CRITICAL, Severity.CRITICAL, Severity.CRITICAL,
            Severity.LOW, Severity.LOW,
        )
        self.assertEqual(calculate_security_score(findings), 0)

    def test_no_baja_de_cero_al_exceder_la_penalizacion(self):
        # 4 criticos son -120 sobre una base de 100.
        findings = _findings(*[Severity.CRITICAL] * 4)
        self.assertEqual(calculate_security_score(findings), 0)

    def test_muchos_hallazgos_siguen_dando_cero(self):
        findings = _findings(*[Severity.CRITICAL] * 100)
        self.assertEqual(calculate_security_score(findings), 0)

    def test_nunca_es_negativo(self):
        for cantidad in range(0, 30):
            with self.subTest(cantidad=cantidad):
                score = calculate_security_score(_findings(*[Severity.HIGH] * cantidad))
                self.assertGreaterEqual(score, 0)

    def test_siempre_esta_entre_0_y_100(self):
        combinaciones = [
            [],
            _findings(Severity.INFO),
            _findings(Severity.LOW, Severity.LOW),
            _findings(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM),
            _findings(*[Severity.CRITICAL] * 10),
        ]
        for findings in combinaciones:
            with self.subTest(n=len(findings)):
                score = calculate_security_score(findings)
                self.assertGreaterEqual(score, 0)
                self.assertLessEqual(score, 100)

    def test_el_score_es_un_entero(self):
        score = calculate_security_score(_findings(Severity.MEDIUM))
        self.assertIsInstance(score, int)


# ---------------------------------------------------------------------------
# Orquestacion
# ---------------------------------------------------------------------------


class TestScanDomain(unittest.TestCase):
    def test_ejecuta_todos_los_modulos(self):
        with _patch_modules() as mocks:
            report = scan_domain("ejemplo.com")

        for nombre in MODULE_FUNCTIONS:
            with self.subTest(modulo=nombre):
                mocks[nombre].assert_called_once()

        self.assertEqual(
            set(report.modules),
            {SSL_MODULE, HEADERS_MODULE, PORTS_MODULE, SUBDOMAINS_MODULE},
        )
        self.assertEqual(report.modules_total, 4)

    def test_sin_hallazgos_el_score_es_100(self):
        with _patch_modules():
            report = scan_domain("ejemplo.com")
        self.assertEqual(report.security_score, 100)
        self.assertTrue(report.is_complete)
        self.assertTrue(report.score_available)

    def test_consolida_los_hallazgos_de_todos_los_modulos(self):
        ssl_result = _FakeResult(findings=_findings(Severity.CRITICAL))
        headers_result = _FakeResult(findings=_findings(Severity.HIGH, Severity.MEDIUM))
        ports_result = _FakeResult(findings=_findings(Severity.LOW))
        subdomains_result = _FakeResult(findings=_findings(Severity.INFO))

        with _patch_modules(
            ssl_result, headers_result, ports_result, subdomains_result
        ):
            report = scan_domain("ejemplo.com")

        self.assertEqual(len(report.findings), 5)
        # 100 - 30 - 15 - 10 - 5 - 0 = 40
        self.assertEqual(report.security_score, 40)

    def test_el_modulo_de_subdominios_no_mueve_el_score(self):
        # Mapea superficie de ataque: solo emite INFO, con penalizacion 0.
        inventario = _FakeResult(findings=_findings(*([Severity.INFO] * 40)))

        with _patch_modules(subdomains_result=inventario):
            report = scan_domain("ejemplo.com")

        self.assertEqual(report.security_score, 100)
        self.assertEqual(len(report.findings), 40)

    def test_cada_hallazgo_queda_etiquetado_con_su_modulo(self):
        ssl_result = _FakeResult(findings=_findings(Severity.CRITICAL))
        headers_result = _FakeResult(findings=_findings(Severity.MEDIUM))
        ports_result = _FakeResult(findings=_findings(Severity.HIGH))
        subdomains_result = _FakeResult(findings=_findings(Severity.INFO))

        with _patch_modules(
            ssl_result, headers_result, ports_result, subdomains_result
        ):
            report = scan_domain("ejemplo.com")

        modulos = {module for module, _ in report.findings}
        self.assertEqual(
            modulos, {SSL_MODULE, HEADERS_MODULE, PORTS_MODULE, SUBDOMAINS_MODULE}
        )

        payload = report.to_dict()
        for finding in payload["findings"]:
            self.assertIn(
                finding["module"],
                (SSL_MODULE, HEADERS_MODULE, PORTS_MODULE, SUBDOMAINS_MODULE),
            )

    def test_los_hallazgos_se_ordenan_por_gravedad(self):
        ssl_result = _FakeResult(findings=_findings(Severity.LOW, Severity.CRITICAL))
        headers_result = _FakeResult(findings=_findings(Severity.INFO, Severity.HIGH))

        with _patch_modules(ssl_result, headers_result):
            report = scan_domain("ejemplo.com")

        severidades = [f.severity for _, f in report.findings]
        self.assertEqual(
            severidades,
            [Severity.CRITICAL, Severity.HIGH, Severity.LOW, Severity.INFO],
        )

    def test_reporta_el_estado_operativo_de_cada_modulo(self):
        ssl_result = _FakeResult(status=ScanStatus.TIMEOUT)
        headers_result = _FakeResult(status=ScanStatus.COMPLETED)

        with _patch_modules(ssl_result, headers_result):
            report = scan_domain("ejemplo.com")

        self.assertEqual(report.modules[SSL_MODULE].status, ScanStatus.TIMEOUT)
        self.assertFalse(report.modules[SSL_MODULE].is_conclusive)
        self.assertEqual(report.modules[HEADERS_MODULE].status, ScanStatus.COMPLETED)
        self.assertTrue(report.modules[HEADERS_MODULE].is_conclusive)
        self.assertEqual(report.modules[PORTS_MODULE].status, ScanStatus.COMPLETED)
        self.assertEqual(report.modules[SUBDOMAINS_MODULE].status, ScanStatus.COMPLETED)

    def test_cobertura_parcial_con_un_modulo_caido_conserva_el_score(self):
        caido = _FakeResult(status=ScanStatus.DNS_ERROR)
        headers_result = _FakeResult(findings=_findings(Severity.HIGH))

        with _patch_modules(caido, headers_result):
            report = scan_domain("ejemplo.com")

        self.assertFalse(report.is_complete)
        self.assertEqual(report.modules_conclusive, 3)
        self.assertEqual(report.modules_total, 4)
        self.assertEqual(report.coverage_status, COVERAGE_PARTIAL)
        # Se puntua lo que si se pudo medir.
        self.assertEqual(report.security_score, 85)

    def test_dos_o_mas_modulos_caidos_no_publican_score(self):
        caido = _FakeResult(status=ScanStatus.TIMEOUT)
        headers_result = _FakeResult(findings=_findings(Severity.HIGH))
        casos = {
            2: (caido, headers_result, caido, None),
            1: (caido, headers_result, caido, caido),
        }
        for concluyentes, resultados in casos.items():
            with self.subTest(concluyentes=concluyentes):
                with _patch_modules(*resultados):
                    report = scan_domain("ejemplo.com")

                self.assertEqual(report.modules_conclusive, concluyentes)
                self.assertIsNone(report.security_score)
                self.assertFalse(report.score_available)
                self.assertEqual(report.coverage_status, COVERAGE_INCOMPLETE)
                # Lo confirmado se conserva aunque no haya score.
                self.assertEqual(len(report.findings), 1)
                payload = json.loads(report.to_json())
                self.assertIsNone(payload["security_score"])
                self.assertEqual(payload["coverage"]["status"], "incomplete")

    def test_un_modulo_completado_pero_no_concluyente_cuenta_como_caido(self):
        class _NoConcluyente(_FakeResult):
            @property
            def is_conclusive(self) -> bool:
                return False

        with _patch_modules(_NoConcluyente(), _NoConcluyente()):
            report = scan_domain("ejemplo.com")

        self.assertIsNone(report.security_score)
        self.assertEqual(report.coverage_status, COVERAGE_INCOMPLETE)

    def test_clasificacion_de_cobertura(self):
        esperado = {
            4: COVERAGE_COMPLETE,
            3: COVERAGE_PARTIAL,
            2: COVERAGE_INCOMPLETE,
            1: COVERAGE_INCOMPLETE,
            0: COVERAGE_INCOMPLETE,
        }
        for concluyentes, estado in esperado.items():
            with self.subTest(concluyentes=concluyentes):
                self.assertEqual(coverage_status(4, concluyentes), estado)
        self.assertEqual(coverage_status(0, 0), COVERAGE_INCOMPLETE)

    def test_sin_modulos_concluyentes_el_score_es_none(self):
        # Un dominio caido no es "seguro": el motor no afirma lo que no midio.
        caido = _FakeResult(
            status=ScanStatus.DNS_ERROR, findings=_findings(Severity.INFO)
        )

        with _patch_modules(caido, caido, caido, caido):
            report = scan_domain("ejemplo.com")

        self.assertIsNone(report.security_score)
        self.assertFalse(report.score_available)
        self.assertFalse(report.is_complete)
        self.assertEqual(report.modules_conclusive, 0)

    def test_una_excepcion_en_un_modulo_no_tumba_el_reporte(self):
        headers_result = _FakeResult(findings=_findings(Severity.MEDIUM))
        with _patch_modules(
            headers_result=headers_result,
            ssl_side_effect=RuntimeError("fallo inesperado del modulo"),
        ):
            report = scan_domain("ejemplo.com")

        self.assertEqual(report.modules[SSL_MODULE].status, ScanStatus.UNEXPECTED_ERROR)
        self.assertFalse(report.modules[SSL_MODULE].is_conclusive)
        # El otro modulo si aporto, asi que hay score.
        self.assertEqual(report.security_score, 90)

    def test_propaga_el_contexto_multi_tenant_a_los_modulos(self):
        with _patch_modules() as mocks:
            report = scan_domain(
                "ejemplo.com",
                tenant_id="agencia-01",
                domain_id="d-42",
                scan_id="s-99",
            )

        for nombre in MODULE_FUNCTIONS:
            kwargs = mocks[nombre].call_args.kwargs
            self.assertEqual(kwargs["tenant_id"], "agencia-01")
            self.assertEqual(kwargs["domain_id"], "d-42")
            self.assertEqual(kwargs["scan_id"], "s-99")

        self.assertEqual(report.tenant_id, "agencia-01")

    def test_max_severity(self):
        ssl_result = _FakeResult(findings=_findings(Severity.LOW))
        headers_result = _FakeResult(findings=_findings(Severity.CRITICAL))
        with _patch_modules(ssl_result, headers_result):
            report = scan_domain("ejemplo.com")
        self.assertEqual(report.max_severity, Severity.CRITICAL)

    def test_conteo_por_severidad(self):
        ssl_result = _FakeResult(
            findings=_findings(Severity.CRITICAL, Severity.MEDIUM, Severity.MEDIUM)
        )
        headers_result = _FakeResult(findings=_findings(Severity.INFO))
        with _patch_modules(ssl_result, headers_result):
            report = scan_domain("ejemplo.com")

        counts = report.severity_counts()
        self.assertEqual(counts["critical"], 1)
        self.assertEqual(counts["medium"], 2)
        self.assertEqual(counts["info"], 1)
        self.assertEqual(counts["high"], 0)


class TestReportSerialization(unittest.TestCase):
    def _report(self) -> DomainScanReport:
        ssl_result = _FakeResult(findings=_findings(Severity.CRITICAL))
        headers_result = _FakeResult(
            status=ScanStatus.TIMEOUT, findings=_findings(Severity.INFO)
        )
        with _patch_modules(ssl_result, headers_result):
            return scan_domain("ejemplo.com", tenant_id="agencia-01")

    def test_contiene_los_campos_requeridos(self):
        payload = self._report().to_dict()

        self.assertEqual(payload["domain"], "ejemplo.com")
        self.assertIsInstance(payload["scanned_at"], str)
        self.assertEqual(payload["security_score"], 70)
        self.assertIn("coverage", payload)
        self.assertIn("modules", payload)
        self.assertIn("findings", payload)

        # Estado operativo de cada modulo.
        self.assertEqual(payload["modules"][SSL_MODULE]["status"], "completed")
        self.assertEqual(payload["modules"][HEADERS_MODULE]["status"], "timeout")

    def test_el_json_es_valido(self):
        payload = json.loads(self._report().to_json())
        self.assertEqual(payload["tenant_id"], "agencia-01")
        self.assertEqual(payload["coverage"]["modules_total"], 4)
        self.assertEqual(payload["coverage"]["modules_conclusive"], 3)
        self.assertFalse(payload["coverage"]["is_complete"])
        self.assertEqual(payload["coverage"]["status"], "partial")

    def test_los_detalles_se_omiten_por_defecto(self):
        payload = self._report().to_dict()
        self.assertNotIn("detail", payload["modules"][SSL_MODULE])

    def test_los_detalles_se_incluyen_a_peticion(self):
        payload = self._report().to_dict(include_details=True)
        self.assertIn("detail", payload["modules"][SSL_MODULE])

    def test_el_resumen_cuadra_con_la_lista_de_hallazgos(self):
        payload = self._report().to_dict()
        self.assertEqual(payload["findings_summary"]["total"], len(payload["findings"]))

    def test_los_codigos_serializan_como_texto(self):
        payload = self._report().to_dict()
        for finding in payload["findings"]:
            self.assertIsInstance(finding["code"], str)
            self.assertIn("severity_penalty", finding)

    def test_score_none_serializa_como_null(self):
        caido = _FakeResult(status=ScanStatus.DNS_ERROR)
        with _patch_modules(caido, caido, caido, caido):
            report = scan_domain("ejemplo.com")

        payload = json.loads(report.to_json())
        self.assertIsNone(payload["security_score"])
        self.assertFalse(payload["score_available"])


class TestBatchAndAsync(unittest.TestCase):
    def test_el_lote_preserva_el_orden(self):
        with _patch_modules():
            reports = scan_domains(["uno.com", "dos.com", "tres.com"])
        self.assertEqual(
            [r.domain for r in reports], ["uno.com", "dos.com", "tres.com"]
        )

    def test_lote_vacio(self):
        self.assertEqual(scan_domains([]), [])

    def test_la_version_asincrona_da_el_mismo_resultado(self):
        ssl_result = _FakeResult(findings=_findings(Severity.HIGH))
        with _patch_modules(ssl_result):
            report = asyncio.run(scan_domain_async("ejemplo.com"))

        self.assertEqual(report.domain, "ejemplo.com")
        self.assertEqual(report.security_score, 85)

    def test_la_version_asincrona_acepta_el_contexto_multi_tenant(self):
        with _patch_modules():
            report = asyncio.run(
                scan_domain_async("ejemplo.com", tenant_id="agencia-02")
            )
        self.assertEqual(report.tenant_id, "agencia-02")


class TestCli(unittest.TestCase):
    """El CLI se usa en cron y en CI, asi que su salida y su codigo importan."""

    def _run_cli(self, argv, *module_results):
        buffer = io.StringIO()
        with _patch_modules(*module_results):
            with contextlib.redirect_stdout(buffer):
                code = main(argv)
        return code, buffer.getvalue()

    def test_salida_json_valida(self):
        ssl_result = _FakeResult(findings=_findings(Severity.CRITICAL))
        code, salida = self._run_cli(["ejemplo.com", "--json"], ssl_result)

        payload = json.loads(salida)
        self.assertEqual(len(payload), 1)
        self.assertEqual(payload[0]["security_score"], 70)
        # 70 es exactamente el umbral y el CLI falla con `score < 70`, asi que
        # el limite es inclusivo: 70 pasa.
        self.assertEqual(code, 0)

    def test_el_texto_destaca_el_score(self):
        code, salida = self._run_cli(["ejemplo.com"])
        self.assertIn("SECURITY SCORE: 100 / 100", salida)
        self.assertEqual(code, 0)

    def test_el_texto_explica_un_score_no_disponible(self):
        caido = _FakeResult(status=ScanStatus.DNS_ERROR)
        code, salida = self._run_cli(["ejemplo.com"], caido, caido, caido, caido)

        self.assertIn("no disponible", salida)
        self.assertIn("no pudo ser evaluado", salida)
        # Un dominio no evaluable no puede pasar como correcto en un pipeline.
        self.assertEqual(code, 1)

    def test_el_texto_explica_un_analisis_incompleto(self):
        caido = _FakeResult(status=ScanStatus.TIMEOUT)
        code, salida = self._run_cli(["ejemplo.com"], caido, caido)

        self.assertIn("Analisis incompleto: solo 2 de 4", salida)
        self.assertEqual(code, 1)

    def test_el_texto_avisa_de_cobertura_parcial(self):
        _, salida = self._run_cli(
            ["ejemplo.com"], _FakeResult(status=ScanStatus.TIMEOUT), _FakeResult()
        )
        self.assertIn("Cobertura parcial", salida)

    def test_codigo_de_salida_cero_con_buen_score(self):
        # 100 - 15 = 85, por encima del umbral de 70.
        code, _ = self._run_cli(
            ["ejemplo.com"], _FakeResult(findings=_findings(Severity.HIGH))
        )
        self.assertEqual(code, 0)

    def test_codigo_de_salida_uno_con_mal_score(self):
        # 100 - 30 - 10 = 60, por debajo del umbral.
        code, _ = self._run_cli(
            ["ejemplo.com"],
            _FakeResult(findings=_findings(Severity.CRITICAL, Severity.MEDIUM)),
        )
        self.assertEqual(code, 1)

    def test_varios_dominios(self):
        _, salida = self._run_cli(["uno.com", "dos.com", "--json"])
        payload = json.loads(salida)
        self.assertEqual([r["domain"] for r in payload], ["uno.com", "dos.com"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
