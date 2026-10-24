"""
Pruebas del modulo headers_core.

Estructura:

- `TestParse*` y `Test*Rules` son unitarias puras: parsean headers sinteticos y
  evaluan reglas sin tocar la red. Cubren el grueso de la logica.
- `TestScanFlow` ejercita `scan_security_headers` de punta a punta con un
  `httpx.MockTransport`, lo que permite simular 404, 500, redirecciones,
  degradaciones a HTTP, certificados invalidos, DNS caido y timeouts de forma
  determinista y sin red.
- `TestNetworkBehaviour` valida contra internet real. Se omite con
  `-k "not Network"` en entornos aislados.

Ejecutar:  python -m unittest test_headers_core -v
"""

from __future__ import annotations

import socket
import ssl
import time
import unittest
from unittest import mock

import httpcore
import httpx

from core_types import ScanStatus, Severity, TimeBudget
from headers_core import (
    FindingCode,
    HeadersScanConfig,
    _PublicOnlyNetworkBackend,
    _phase_timeouts,
    _validate_public_url_target,
    evaluate_header_rules,
    parse_security_headers,
    scan_security_headers,
    scan_security_headers_batch,
)


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------


def _headers(*pairs: tuple[str, str]) -> httpx.Headers:
    """Construye headers a partir de pares, permitiendo claves repetidas."""
    return httpx.Headers(list(pairs))


def _codes(findings) -> set[str]:
    """Codigos de un conjunto de hallazgos, como texto plano."""
    return {getattr(f.code, "value", f.code) for f in findings}


def _evaluate(*pairs: tuple[str, str], scheme: str = "https", status: int = 200):
    """Atajo: parsea headers y aplica las reglas."""
    return evaluate_header_rules(
        parse_security_headers(_headers(*pairs)), scheme=scheme, http_status=status
    )


# Politica CSP solida, para partir de una base sin hallazgos.
_STRONG_CSP = "default-src 'self'; script-src 'self'; frame-ancestors 'none'"
_STRONG_HSTS = "max-age=31536000; includeSubDomains"


def _hardened(*extra: tuple[str, str]) -> tuple[tuple[str, str], ...]:
    """Headers de un sitio bien configurado, mas los que se quieran anadir."""
    return (
        ("strict-transport-security", _STRONG_HSTS),
        ("content-security-policy", _STRONG_CSP),
        ("x-frame-options", "DENY"),
    ) + extra


# ---------------------------------------------------------------------------
# Parseo
# ---------------------------------------------------------------------------


class TestParseHsts(unittest.TestCase):
    def _hsts(self, *values: str):
        pairs = tuple(("strict-transport-security", v) for v in values)
        return parse_security_headers(_headers(*pairs)).hsts

    def test_ausente(self):
        hsts = parse_security_headers(_headers()).hsts
        self.assertFalse(hsts.present)
        self.assertFalse(hsts.effective)

    def test_completo(self):
        hsts = self._hsts("max-age=31536000; includeSubDomains; preload")
        self.assertTrue(hsts.present)
        self.assertTrue(hsts.syntax_valid)
        self.assertTrue(hsts.effective)
        self.assertEqual(hsts.max_age, 31536000)
        self.assertTrue(hsts.include_subdomains)
        self.assertTrue(hsts.preload)

    def test_directivas_insensibles_a_mayusculas(self):
        hsts = self._hsts("MAX-AGE=600; IncludeSubDomains; PRELOAD")
        self.assertEqual(hsts.max_age, 600)
        self.assertTrue(hsts.include_subdomains)
        self.assertTrue(hsts.preload)

    def test_max_age_entre_comillas(self):
        # Sintaxis legal segun RFC 6797 y usada por algunos servidores.
        self.assertEqual(self._hsts('max-age="600"').max_age, 600)

    def test_sin_max_age_es_invalido(self):
        hsts = self._hsts("includeSubDomains")
        self.assertTrue(hsts.present)
        self.assertFalse(hsts.syntax_valid)
        self.assertFalse(hsts.effective)
        self.assertIn("max-age", hsts.invalid_reason)

    def test_max_age_no_numerico_es_invalido(self):
        hsts = self._hsts("max-age=abc")
        self.assertFalse(hsts.syntax_valid)

    def test_max_age_cero_es_valido_pero_no_efectivo(self):
        # Sintacticamente correcto, pero le dice al navegador que olvide HSTS.
        hsts = self._hsts("max-age=0")
        self.assertTrue(hsts.syntax_valid)
        self.assertFalse(hsts.effective)

    def test_headers_duplicados_invalidan_la_politica(self):
        # RFC 6797 s8.1: ante mas de un header, el navegador lo ignora.
        hsts = self._hsts("max-age=31536000", "max-age=600")
        self.assertTrue(hsts.present)
        self.assertFalse(hsts.syntax_valid)
        self.assertFalse(hsts.effective)

    def test_directiva_repetida_invalida_la_politica(self):
        hsts = self._hsts("max-age=600; max-age=31536000")
        self.assertFalse(hsts.syntax_valid)


class TestParseCsp(unittest.TestCase):
    def _csp(self, *values: str, report_only: str | None = None):
        pairs = [("content-security-policy", v) for v in values]
        if report_only:
            pairs.append(("content-security-policy-report-only", report_only))
        return parse_security_headers(_headers(*pairs)).csp

    def test_ausente(self):
        csp = parse_security_headers(_headers()).csp
        self.assertFalse(csp.present)
        self.assertFalse(csp.report_only_present)

    def test_solo_report_only(self):
        csp = self._csp(report_only="default-src 'self'")
        self.assertFalse(csp.present)
        self.assertTrue(csp.report_only_present)

    def test_directivas_parseadas(self):
        csp = self._csp("default-src 'self'; script-src 'self' https://cdn.example")
        self.assertEqual(csp.directives["default-src"], ["'self'"])
        self.assertEqual(
            csp.directives["script-src"], ["'self'", "https://cdn.example"]
        )
        self.assertTrue(csp.restricts_scripts)

    def test_script_src_tiene_prioridad_sobre_default_src(self):
        csp = self._csp("default-src 'unsafe-inline'; script-src 'self'")
        # default-src permite inline, pero script-src lo sobreescribe para scripts.
        self.assertFalse(csp.allows_unsafe_inline)

    def test_fallback_a_default_src(self):
        csp = self._csp("default-src 'self' 'unsafe-inline'")
        self.assertTrue(csp.allows_unsafe_inline)

    def test_directiva_repetida_gana_la_primera(self):
        # CSP nivel 3: el navegador ignora las repeticiones dentro de una politica.
        csp = self._csp("script-src 'self'; script-src 'unsafe-inline'")
        self.assertEqual(csp.directives["script-src"], ["'self'"])
        self.assertFalse(csp.allows_unsafe_inline)

    def test_un_nonce_neutraliza_unsafe_inline(self):
        csp = self._csp("script-src 'unsafe-inline' 'nonce-Ab3xYz'")
        self.assertFalse(csp.allows_unsafe_inline)

    def test_un_hash_neutraliza_unsafe_inline(self):
        csp = self._csp("script-src 'unsafe-inline' 'sha256-abc123='")
        self.assertFalse(csp.allows_unsafe_inline)

    def test_unsafe_inline_sin_nonce_ni_hash_es_efectivo(self):
        csp = self._csp("script-src 'self' 'unsafe-inline'")
        self.assertTrue(csp.allows_unsafe_inline)

    def test_strict_dynamic_neutraliza_el_comodin(self):
        csp = self._csp("script-src * 'strict-dynamic' 'nonce-abc'")
        self.assertFalse(csp.has_wildcard_script_source)

    def test_comodin_sin_strict_dynamic_es_efectivo(self):
        self.assertTrue(self._csp("script-src *").has_wildcard_script_source)
        self.assertTrue(self._csp("default-src https:").has_wildcard_script_source)

    def test_sin_directiva_de_scripts(self):
        csp = self._csp("img-src 'self'")
        self.assertTrue(csp.present)
        self.assertFalse(csp.restricts_scripts)

    def test_frame_ancestors_restrictivo(self):
        self.assertTrue(self._csp("frame-ancestors 'none'").frame_ancestors_restrictive)
        self.assertTrue(self._csp("frame-ancestors 'self'").frame_ancestors_restrictive)

    def test_frame_ancestors_comodin_no_protege(self):
        csp = self._csp("frame-ancestors *")
        self.assertTrue(csp.has_frame_ancestors)
        self.assertFalse(csp.frame_ancestors_restrictive)

    def test_frame_ancestors_no_hereda_de_default_src(self):
        csp = self._csp("default-src 'self'")
        self.assertFalse(csp.has_frame_ancestors)

    def test_varias_politicas_la_mas_restrictiva_gana(self):
        # El navegador aplica ambas: inline queda bloqueado por la segunda.
        csp = self._csp("script-src 'unsafe-inline'", "script-src 'self'")
        self.assertEqual(len(csp.policies), 2)
        self.assertFalse(csp.allows_unsafe_inline)

    def test_varias_politicas_debiles_siguen_siendo_debiles(self):
        csp = self._csp("script-src 'unsafe-inline'", "script-src 'unsafe-inline'")
        self.assertTrue(csp.allows_unsafe_inline)

    def test_politica_sin_restriccion_no_bloquea_a_la_otra(self):
        # La primera no restringe scripts, la segunda permite inline:
        # el resultado efectivo es que inline esta permitido.
        csp = self._csp("img-src 'self'", "script-src 'unsafe-inline'")
        self.assertTrue(csp.restricts_scripts)
        self.assertTrue(csp.allows_unsafe_inline)


class TestParseFrameOptions(unittest.TestCase):
    def _xfo(self, *values: str):
        pairs = tuple(("x-frame-options", v) for v in values)
        return parse_security_headers(_headers(*pairs)).frame_options

    def test_ausente(self):
        self.assertFalse(parse_security_headers(_headers()).frame_options.present)

    def test_valores_validos(self):
        for value in ("DENY", "deny", "SAMEORIGIN", "SameOrigin"):
            with self.subTest(value=value):
                xfo = self._xfo(value)
                self.assertTrue(xfo.present)
                self.assertTrue(xfo.syntax_valid)

    def test_allow_from_esta_retirado(self):
        xfo = self._xfo("ALLOW-FROM https://ejemplo.com")
        self.assertTrue(xfo.present)
        self.assertFalse(xfo.syntax_valid)
        self.assertIn("ALLOW-FROM", xfo.invalid_reason)

    def test_valor_desconocido(self):
        self.assertFalse(self._xfo("ALLOWALL").syntax_valid)

    def test_headers_duplicados_son_invalidos(self):
        xfo = self._xfo("DENY", "SAMEORIGIN")
        self.assertFalse(xfo.syntax_valid)


# ---------------------------------------------------------------------------
# Reglas
# ---------------------------------------------------------------------------


class TestHstsRules(unittest.TestCase):
    def test_sitio_endurecido_no_genera_hallazgos(self):
        self.assertEqual(_codes(_evaluate(*_hardened())), set())

    def test_ausente_en_https(self):
        findings = _evaluate(
            ("content-security-policy", _STRONG_CSP), ("x-frame-options", "DENY")
        )
        self.assertIn(FindingCode.HSTS_MISSING.value, _codes(findings))

    def test_no_se_evalua_sobre_http_en_claro(self):
        # RFC 6797: el navegador ignora HSTS recibido por HTTP, asi que
        # reportarlo ahi seria enganoso.
        findings = _evaluate(
            ("content-security-policy", _STRONG_CSP),
            ("x-frame-options", "DENY"),
            scheme="http",
        )
        self.assertNotIn(FindingCode.HSTS_MISSING.value, _codes(findings))

    def test_invalido(self):
        findings = _evaluate(
            ("strict-transport-security", "includeSubDomains"),
            ("content-security-policy", _STRONG_CSP),
            ("x-frame-options", "DENY"),
        )
        self.assertIn(FindingCode.HSTS_INVALID.value, _codes(findings))

    def test_desactivado_con_max_age_cero(self):
        findings = _evaluate(
            ("strict-transport-security", "max-age=0"),
            ("content-security-policy", _STRONG_CSP),
            ("x-frame-options", "DENY"),
        )
        self.assertIn(FindingCode.HSTS_DISABLED.value, _codes(findings))

    def test_severidad_escalonada_por_max_age(self):
        esperado = {
            "max-age=600": Severity.HIGH,  # menos de un dia
            "max-age=2592000": Severity.MEDIUM,  # 30 dias
            "max-age=20000000": Severity.LOW,  # mas de 6 meses, menos de un anio
        }
        for value, severidad in esperado.items():
            with self.subTest(value=value):
                findings = _evaluate(
                    ("strict-transport-security", f"{value}; includeSubDomains"),
                    ("content-security-policy", _STRONG_CSP),
                    ("x-frame-options", "DENY"),
                )
                cortos = [
                    f for f in findings if f.code == FindingCode.HSTS_SHORT_MAX_AGE
                ]
                self.assertEqual(len(cortos), 1)
                self.assertEqual(cortos[0].severity, severidad)

    def test_max_age_recomendado_no_genera_hallazgo(self):
        findings = _evaluate(
            ("strict-transport-security", "max-age=31536000; includeSubDomains"),
            ("content-security-policy", _STRONG_CSP),
            ("x-frame-options", "DENY"),
        )
        self.assertNotIn(FindingCode.HSTS_SHORT_MAX_AGE.value, _codes(findings))

    def test_falta_include_subdomains(self):
        findings = _evaluate(
            ("strict-transport-security", "max-age=31536000"),
            ("content-security-policy", _STRONG_CSP),
            ("x-frame-options", "DENY"),
        )
        codes = _codes(findings)
        self.assertIn(FindingCode.HSTS_NO_SUBDOMAINS.value, codes)
        self.assertNotIn(FindingCode.HSTS_SHORT_MAX_AGE.value, codes)


class TestCspRules(unittest.TestCase):
    def _csp_codes(self, *csp_values: str, report_only: str | None = None):
        pairs = [
            ("strict-transport-security", _STRONG_HSTS),
            ("x-frame-options", "DENY"),
        ]
        pairs.extend(("content-security-policy", v) for v in csp_values)
        if report_only:
            pairs.append(("content-security-policy-report-only", report_only))
        return _codes(_evaluate(*pairs))

    def test_ausente(self):
        self.assertIn(FindingCode.CSP_MISSING.value, self._csp_codes())

    def test_solo_report_only_no_bloquea(self):
        codes = self._csp_codes(report_only="default-src 'self'")
        self.assertIn(FindingCode.CSP_REPORT_ONLY.value, codes)
        self.assertNotIn(FindingCode.CSP_MISSING.value, codes)

    def test_sin_politica_de_scripts(self):
        codes = self._csp_codes("img-src 'self'; frame-ancestors 'none'")
        self.assertIn(FindingCode.CSP_NO_SCRIPT_POLICY.value, codes)

    def test_unsafe_inline(self):
        codes = self._csp_codes("script-src 'self' 'unsafe-inline'")
        self.assertIn(FindingCode.CSP_UNSAFE_INLINE.value, codes)

    def test_unsafe_inline_con_nonce_no_se_reporta(self):
        codes = self._csp_codes("script-src 'self' 'unsafe-inline' 'nonce-Ab3xYz'")
        self.assertNotIn(FindingCode.CSP_UNSAFE_INLINE.value, codes)

    def test_unsafe_eval(self):
        codes = self._csp_codes("script-src 'self' 'unsafe-eval'")
        self.assertIn(FindingCode.CSP_UNSAFE_EVAL.value, codes)

    def test_comodin(self):
        codes = self._csp_codes("script-src *")
        self.assertIn(FindingCode.CSP_WILDCARD_SOURCE.value, codes)

    def test_comodin_con_strict_dynamic_no_se_reporta(self):
        codes = self._csp_codes("script-src * 'strict-dynamic' 'nonce-abc'")
        self.assertNotIn(FindingCode.CSP_WILDCARD_SOURCE.value, codes)

    def test_politica_solida_no_genera_hallazgos_de_csp(self):
        codes = self._csp_codes(_STRONG_CSP)
        self.assertFalse({c for c in codes if c.startswith("HDR_CSP")})


class TestClickjackingRules(unittest.TestCase):
    def _clickjacking_codes(self, *pairs: tuple[str, str]):
        base = (("strict-transport-security", _STRONG_HSTS),)
        codes = _codes(_evaluate(*(base + pairs)))
        return {c for c in codes if c.startswith("HDR_XFO")}

    def test_sin_xfo_ni_frame_ancestors(self):
        codes = self._clickjacking_codes(("content-security-policy", "script-src 'self'"))
        self.assertIn(FindingCode.XFO_MISSING.value, codes)

    def test_frame_ancestors_supersede_a_xfo(self):
        # No es un hallazgo: frame-ancestors es el control moderno y protege.
        codes = self._clickjacking_codes(
            ("content-security-policy", "script-src 'self'; frame-ancestors 'none'")
        )
        self.assertEqual(codes, set())

    def test_frame_ancestors_comodin_no_reemplaza_a_xfo(self):
        codes = self._clickjacking_codes(
            ("content-security-policy", "script-src 'self'; frame-ancestors *")
        )
        self.assertIn(FindingCode.XFO_MISSING.value, codes)

    def test_xfo_valido_no_genera_hallazgo(self):
        codes = self._clickjacking_codes(
            ("content-security-policy", "script-src 'self'"),
            ("x-frame-options", "SAMEORIGIN"),
        )
        self.assertEqual(codes, set())

    def test_xfo_invalido_sin_csp_es_medium(self):
        findings = _evaluate(
            ("strict-transport-security", _STRONG_HSTS),
            ("content-security-policy", "script-src 'self'"),
            ("x-frame-options", "ALLOW-FROM https://ejemplo.com"),
        )
        invalidos = [f for f in findings if f.code == FindingCode.XFO_INVALID]
        self.assertEqual(len(invalidos), 1)
        self.assertEqual(invalidos[0].severity, Severity.MEDIUM)

    def test_xfo_invalido_con_csp_baja_a_low(self):
        findings = _evaluate(
            ("strict-transport-security", _STRONG_HSTS),
            ("content-security-policy", "script-src 'self'; frame-ancestors 'none'"),
            ("x-frame-options", "ALLOWALL"),
        )
        invalidos = [f for f in findings if f.code == FindingCode.XFO_INVALID]
        self.assertEqual(len(invalidos), 1)
        self.assertEqual(invalidos[0].severity, Severity.LOW)


class TestContextRules(unittest.TestCase):
    def test_respuesta_de_error_se_declara(self):
        for status in (404, 500, 503):
            with self.subTest(status=status):
                findings = _evaluate(*_hardened(), status=status)
                self.assertIn(FindingCode.ERROR_RESPONSE.value, _codes(findings))

    def test_respuesta_exitosa_no_declara_nada(self):
        for status in (200, 204, 301):
            with self.subTest(status=status):
                findings = _evaluate(*_hardened(), status=status)
                self.assertNotIn(FindingCode.ERROR_RESPONSE.value, _codes(findings))

    def test_el_hallazgo_de_error_es_solo_informativo(self):
        findings = _evaluate(*_hardened(), status=500)
        errores = [f for f in findings if f.code == FindingCode.ERROR_RESPONSE]
        self.assertEqual(errores[0].severity, Severity.INFO)

    def test_las_reglas_son_reproducibles(self):
        pairs = (
            ("strict-transport-security", "max-age=600"),
            ("content-security-policy", "script-src * 'unsafe-inline' 'unsafe-eval'"),
        )
        primera = _codes(_evaluate(*pairs))
        for _ in range(5):
            self.assertEqual(_codes(_evaluate(*pairs)), primera)

    def test_todo_hallazgo_lleva_evidencia(self):
        findings = _evaluate(("x-frame-options", "ALLOWALL"), status=500)
        self.assertTrue(findings)
        for finding in findings:
            self.assertIsInstance(finding.evidence, dict)
            self.assertTrue(finding.evidence, f"{finding.code} sin evidencia")

    def test_acepta_un_dict_plano_de_headers(self):
        # Permite reprocesar respuestas guardadas en base de datos sin red.
        headers = parse_security_headers(
            {"strict-transport-security": "max-age=31536000; includeSubDomains"}
        )
        self.assertTrue(headers.hsts.effective)


# ---------------------------------------------------------------------------
# Flujo completo, con transporte simulado
# ---------------------------------------------------------------------------


def _mock_transport(handler) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


def _connect_error(request, cause: BaseException) -> httpx.ConnectError:
    """Construye el ConnectError con el que httpx envuelve un fallo de socket.

    Se asigna `__cause__` a mano, que es exactamente lo que hace `raise ... from`:
    el modulo clasifica el error recorriendo esa cadena, asi que la simulacion
    tiene que reproducirla.
    """
    error = httpx.ConnectError(str(cause), request=request)
    error.__cause__ = cause
    return error


class TestPublicTargetValidation(unittest.TestCase):
    def test_rechaza_dns_privado(self):
        dns_private = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))
        ]
        with mock.patch.object(socket, "getaddrinfo", return_value=dns_private):
            with self.assertRaisesRegex(ValueError, "no pública"):
                _validate_public_url_target("https://metadata.ejemplo/")

    def test_acepta_dns_publico(self):
        dns_public = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ]
        with mock.patch.object(socket, "getaddrinfo", return_value=dns_public):
            _validate_public_url_target("https://ejemplo.com/")

    def test_backend_conecta_a_la_ip_validada_sin_resolver_otra_vez(self):
        dns_public = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ]
        backend = _PublicOnlyNetworkBackend()
        backend._backend.connect_tcp = mock.Mock(return_value=mock.sentinel.stream)

        with mock.patch.object(socket, "getaddrinfo", return_value=dns_public):
            stream = backend.connect_tcp("ejemplo.com", 443, timeout=2.0)

        self.assertIs(stream, mock.sentinel.stream)
        backend._backend.connect_tcp.assert_called_once_with(
            host="93.184.216.34",
            port=443,
            timeout=2.0,
            local_address=None,
            socket_options=None,
        )


class _RecordingStream(httpcore.NetworkStream):
    """Stream falso: anota el SNI y lo escrito, y responde un 200 sin cuerpo.

    Permite recorrer el transporte real de httpx/httpcore (cabeceras, TLS,
    parseo HTTP/1.1) sin abrir ningun socket.
    """

    RESPONSE = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 0\r\n"
        b"Strict-Transport-Security: max-age=63072000; includeSubDomains; preload\r\n"
        b"Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n"
        b"X-Content-Type-Options: nosniff\r\n"
        b"\r\n"
    )

    def __init__(self, record):
        self.record = record
        self._buffer = self.RESPONSE

    def read(self, max_bytes, timeout=None):
        chunk, self._buffer = self._buffer[:max_bytes], self._buffer[max_bytes:]
        return chunk

    def write(self, buffer, timeout=None):
        self.record["written"] += bytes(buffer)

    def close(self):
        pass

    def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        self.record["sni"] = server_hostname
        return self

    def get_extra_info(self, info):
        return None


class TestPinnedConnectionKeepsHostAndSni(unittest.TestCase):
    """Fijar la IP no debe alterar lo que ve el servidor: Host y SNI del dominio.

    Cloudflare y los CDN multi-tenant eligen certificado y sitio por SNI/Host;
    si llegara la IP en cualquiera de los dos, responderian 403/421 o con el
    certificado por defecto y el diagnostico seria falso.
    """

    def _scan_with_recording(self, domain):
        record = {"written": b"", "sni": None, "connect": None}
        dns_public = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ]

        def fake_connect_tcp(_backend, host, port, timeout=None,
                             local_address=None, socket_options=None):
            record["connect"] = (host, port)
            return _RecordingStream(record)

        with mock.patch.object(socket, "getaddrinfo", return_value=dns_public), \
             mock.patch.object(httpcore.SyncBackend, "connect_tcp", fake_connect_tcp):
            result = scan_security_headers(
                domain, config=HeadersScanConfig(check_http_redirect=False)
            )
        return result, record

    def test_tcp_a_la_ip_pero_host_y_sni_del_dominio(self):
        result, record = self._scan_with_recording("ejemplo.com")

        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertEqual(result.http_status, 200)
        # TCP: a la IP validada, nunca una segunda resolucion del nombre.
        self.assertEqual(record["connect"], ("93.184.216.34", 443))
        # TLS: SNI con el hostname original.
        self.assertEqual(record["sni"], "ejemplo.com")
        # HTTP: Host con el dominio, no con la IP.
        written = record["written"].lower()
        self.assertIn(b"host: ejemplo.com\r\n", written)
        self.assertNotIn(b"host: 93.184.216.34", written)

    def test_los_headers_leidos_son_los_del_servidor(self):
        # Prueba de extremo a extremo del transporte fijado: los headers que
        # llegan por el stream falso son los que evalua el motor.
        result, _ = self._scan_with_recording("ejemplo.com")
        self.assertTrue(result.headers.hsts.present)
        self.assertEqual(result.findings, [])


class TestScanFlow(unittest.TestCase):
    """Flujo de `scan_security_headers` sin tocar la red."""

    def setUp(self):
        # Sin sondeo de redireccion salvo que la prueba lo pida: mantiene los
        # handlers simples y las aserciones enfocadas.
        self.config = HeadersScanConfig(check_http_redirect=False)

    def _scan(self, handler, domain="ejemplo.com", config=None, **kwargs):
        return scan_security_headers(
            domain,
            config=config or self.config,
            transport=_mock_transport(handler),
            **kwargs,
        )

    def test_respuesta_200(self):
        def handler(request):
            return httpx.Response(200, headers=dict(_hardened()))

        result = self._scan(handler)
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertTrue(result.is_conclusive)
        self.assertEqual(result.http_status, 200)
        self.assertEqual(result.final_scheme, "https")
        self.assertEqual(result.findings, [])

    def test_un_404_es_un_escaneo_exitoso(self):
        # El servidor respondio: sus headers son evaluables.
        def handler(request):
            return httpx.Response(404, headers={"x-frame-options": "DENY"})

        result = self._scan(handler)
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertTrue(result.is_conclusive)
        self.assertEqual(result.http_status, 404)
        codes = _codes(result.findings)
        self.assertIn(FindingCode.ERROR_RESPONSE.value, codes)
        # Y los headers de esa respuesta si se evaluaron.
        self.assertIn(FindingCode.HSTS_MISSING.value, codes)
        self.assertIn(FindingCode.CSP_MISSING.value, codes)

    def test_un_500_es_un_escaneo_exitoso(self):
        def handler(request):
            return httpx.Response(500, headers=dict(_hardened()))

        result = self._scan(handler)
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertEqual(result.http_status, 500)
        self.assertIn(FindingCode.ERROR_RESPONSE.value, _codes(result.findings))

    def test_headers_evaluados_tras_seguir_redirecciones(self):
        # El navegador aplica los headers del destino final, no los del 301.
        def handler(request):
            if request.url.path == "/":
                return httpx.Response(
                    301, headers={"location": "https://ejemplo.com/inicio"}
                )
            return httpx.Response(200, headers=dict(_hardened()))

        result = self._scan(handler)
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertEqual(result.final_url, "https://ejemplo.com/inicio")
        self.assertEqual(len(result.redirect_chain), 1)
        self.assertEqual(result.findings, [])

    def test_degradacion_de_https_a_http(self):
        def handler(request):
            if request.url.scheme == "https":
                return httpx.Response(
                    301, headers={"location": "http://ejemplo.com/"}
                )
            return httpx.Response(200, headers=dict(_hardened()))

        result = self._scan(handler)
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertEqual(result.final_scheme, "http")
        self.assertIn(FindingCode.HTTPS_DOWNGRADE.value, _codes(result.findings))

    def test_certificado_invalido_reintenta_y_evalua_headers(self):
        state = {"intentos": 0}

        def handler(request):
            state["intentos"] += 1
            if state["intentos"] == 1:
                raise _connect_error(
                    request, ssl.SSLCertVerificationError("certificate has expired")
                )
            return httpx.Response(200, headers=dict(_hardened()))

        result = self._scan(handler)
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertFalse(result.tls_verified)
        codes = _codes(result.findings)
        self.assertIn(FindingCode.TLS_VERIFICATION_FAILED.value, codes)
        # El defecto del certificado lo reporta el modulo SSL, no este.
        self.assertEqual(
            [f.severity for f in result.findings if f.code == FindingCode.TLS_VERIFICATION_FAILED],
            [Severity.INFO],
        )

    def test_sin_https_evalua_http_y_lo_reporta(self):
        def handler(request):
            if request.url.scheme == "https":
                raise _connect_error(request, ConnectionRefusedError("puerto cerrado"))
            return httpx.Response(200, headers={})

        result = self._scan(handler)
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertEqual(result.final_scheme, "http")

        criticos = [
            f for f in result.findings if f.code == FindingCode.HTTPS_UNAVAILABLE
        ]
        self.assertEqual(len(criticos), 1)
        self.assertEqual(criticos[0].severity, Severity.CRITICAL)

        codes = _codes(result.findings)
        # No se reporta degradacion: nunca hubo sesion HTTPS que degradar.
        self.assertNotIn(FindingCode.HTTPS_DOWNGRADE.value, codes)
        # Ni ausencia de HSTS: el navegador lo ignoraria sobre HTTP.
        self.assertNotIn(FindingCode.HSTS_MISSING.value, codes)

    def test_dns_inexistente(self):
        def handler(request):
            raise _connect_error(request, socket.gaierror("getaddrinfo failed"))

        result = self._scan(handler)
        self.assertEqual(result.status, ScanStatus.DNS_ERROR)
        self.assertFalse(result.is_conclusive)
        self.assertIsNotNone(result.error_detail)
        self.assertIsNone(result.headers)

    def test_timeout_de_conexion(self):
        def handler(request):
            raise httpx.ConnectTimeout("se agoto el tiempo", request=request)

        result = self._scan(handler)
        self.assertEqual(result.status, ScanStatus.TIMEOUT)
        self.assertFalse(result.is_conclusive)

    def test_timeout_de_lectura(self):
        def handler(request):
            raise httpx.ReadTimeout("el servidor no envio la respuesta", request=request)

        result = self._scan(handler)
        self.assertEqual(result.status, ScanStatus.TIMEOUT)

    def test_puerto_cerrado(self):
        def handler(request):
            raise _connect_error(request, ConnectionRefusedError("rechazado"))

        config = HeadersScanConfig(check_http_redirect=False, allow_http_fallback=False)
        result = self._scan(handler, config=config)
        self.assertEqual(result.status, ScanStatus.CONNECTION_REFUSED)

    def test_exceso_de_redirecciones(self):
        def handler(request):
            return httpx.Response(301, headers={"location": "https://ejemplo.com/otra"})

        config = HeadersScanConfig(check_http_redirect=False, max_redirects=2)
        result = self._scan(handler, config=config)
        self.assertEqual(result.status, ScanStatus.TOO_MANY_REDIRECTS)
        self.assertFalse(result.is_conclusive)

    def test_error_de_protocolo(self):
        def handler(request):
            raise httpx.RemoteProtocolError("respuesta malformada", request=request)

        result = self._scan(handler)
        self.assertEqual(result.status, ScanStatus.PROTOCOL_ERROR)

    def test_dominio_invalido_no_lanza_excepcion(self):
        def handler(request):  # pragma: no cover - no deberia llamarse
            return httpx.Response(200)

        result = self._scan(handler, domain="   ")
        self.assertEqual(result.status, ScanStatus.UNEXPECTED_ERROR)
        self.assertFalse(result.is_conclusive)
        self.assertIn(FindingCode.SCAN_INCONCLUSIVE.value, _codes(result.findings))

    def test_http_que_no_redirige_a_https(self):
        def handler(request):
            if request.url.scheme == "https":
                return httpx.Response(200, headers=dict(_hardened()))
            return httpx.Response(200, headers={})

        result = self._scan(handler, config=HeadersScanConfig())
        self.assertFalse(result.http_redirects_to_https)
        self.assertIn(FindingCode.NO_HTTPS_REDIRECT.value, _codes(result.findings))

    def test_http_que_si_redirige_a_https(self):
        def handler(request):
            if request.url.scheme == "http":
                return httpx.Response(
                    301, headers={"location": "https://ejemplo.com/"}
                )
            return httpx.Response(200, headers=dict(_hardened()))

        result = self._scan(handler, config=HeadersScanConfig())
        self.assertTrue(result.http_redirects_to_https)
        self.assertEqual(result.findings, [])

    def test_sin_servicio_http_no_hay_hallazgo_de_redireccion(self):
        # Si el puerto 80 esta cerrado no hay exposicion en claro que reportar.
        def handler(request):
            if request.url.scheme == "http":
                raise _connect_error(request, ConnectionRefusedError("cerrado"))
            return httpx.Response(200, headers=dict(_hardened()))

        result = self._scan(handler, config=HeadersScanConfig())
        self.assertIsNone(result.http_redirects_to_https)
        self.assertNotIn(FindingCode.NO_HTTPS_REDIRECT.value, _codes(result.findings))

    def test_puerto_explicito_omite_los_sondeos_en_claro(self):
        def handler(request):
            self.assertEqual(request.url.scheme, "https")
            self.assertEqual(request.url.port, 8443)
            return httpx.Response(200, headers=dict(_hardened()))

        result = self._scan(handler, domain="ejemplo.com:8443", config=HeadersScanConfig())
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertIsNone(result.http_redirects_to_https)

    def test_normaliza_la_entrada(self):
        def handler(request):
            return httpx.Response(200, headers=dict(_hardened()))

        result = self._scan(handler, domain="HTTPS://Ejemplo.com/ruta?x=1")
        self.assertEqual(result.domain, "ejemplo.com")

    def test_propaga_el_contexto_multi_tenant(self):
        def handler(request):
            return httpx.Response(200, headers=dict(_hardened()))

        result = self._scan(
            handler, tenant_id="agencia-01", domain_id="d-42", scan_id="s-99"
        )
        self.assertEqual(result.tenant_id, "agencia-01")
        self.assertEqual(result.domain_id, "d-42")
        self.assertEqual(result.scan_id, "s-99")

    def test_el_resultado_es_serializable(self):
        import json

        def handler(request):
            return httpx.Response(404, headers={"x-frame-options": "DENY"})

        result = self._scan(handler)
        payload = json.loads(result.to_json())
        self.assertEqual(payload["module"], "security_headers")
        self.assertEqual(payload["http_status"], 404)
        self.assertTrue(payload["is_conclusive"])
        self.assertIsInstance(payload["findings"], list)
        # Los codigos deben serializar como texto plano, no como repr del enum.
        for finding in payload["findings"]:
            self.assertTrue(finding["code"].startswith("HDR_"))
            self.assertIn("severity_penalty", finding)

    def test_max_severity(self):
        def handler(request):
            return httpx.Response(200, headers={})

        result = self._scan(handler)
        # Sin ningun header de seguridad, lo mas grave es la ausencia de HSTS.
        self.assertEqual(result.max_severity, Severity.HIGH)

    def test_el_lote_preserva_el_orden_y_aisla_los_fallos(self):
        def handler(request):
            if "roto" in request.url.host:
                raise _connect_error(request, socket.gaierror("sin DNS"))
            return httpx.Response(200, headers=dict(_hardened()))

        dominios = ["uno.com", "roto.com", "tres.com"]
        results = scan_security_headers_batch(
            dominios,
            config=self.config,
            max_workers=3,
            transport=_mock_transport(handler),
        )
        self.assertEqual([r.domain for r in results], dominios)
        self.assertEqual(results[1].status, ScanStatus.DNS_ERROR)
        self.assertTrue(results[0].is_conclusive)
        self.assertTrue(results[2].is_conclusive)

    def test_lote_vacio(self):
        self.assertEqual(scan_security_headers_batch([]), [])


class TestManualRedirectFollowing(unittest.TestCase):
    """El seguimiento manual de redirecciones debe igualar el de httpx.

    Se sigue a mano para poder recalcular el presupuesto en cada salto, asi que
    hay que demostrar que no se pierde nada de la semantica de httpx.
    """

    @staticmethod
    def _chain_handler(request):
        """Cadena con Location relativo, cambio de host y bajada a HTTP."""
        url = str(request.url)
        rutas = {
            "https://ejemplo.com/": (302, "/paso-1"),
            "https://ejemplo.com/paso-1": (302, "https://www.ejemplo.com/paso-2"),
            "https://www.ejemplo.com/paso-2": (302, "http://www.ejemplo.com/final"),
        }
        if url in rutas:
            status, location = rutas[url]
            return httpx.Response(status, headers={"location": location})
        return httpx.Response(200, headers=dict(_hardened()))

    def test_coincide_con_el_seguimiento_nativo_de_httpx(self):
        transport = httpx.MockTransport(self._chain_handler)

        with httpx.Client(transport=transport, follow_redirects=True) as client:
            nativo = client.get("https://ejemplo.com/")
        esperado_chain = [str(r.url) for r in nativo.history]

        result = scan_security_headers(
            "ejemplo.com",
            config=HeadersScanConfig(check_http_redirect=False),
            transport=transport,
        )

        self.assertEqual(result.final_url, str(nativo.url))
        self.assertEqual(result.redirect_chain, esperado_chain)
        self.assertEqual(result.http_status, nativo.status_code)

    def test_resuelve_location_relativo(self):
        result = scan_security_headers(
            "ejemplo.com",
            config=HeadersScanConfig(check_http_redirect=False),
            transport=httpx.MockTransport(self._chain_handler),
        )
        # El primer salto es `/paso-1`, que debe resolverse contra el host actual.
        self.assertEqual(result.redirect_chain[0], "https://ejemplo.com/")
        self.assertIn("https://ejemplo.com/paso-1", result.redirect_chain)

    def test_detecta_la_bajada_a_http_al_final_de_la_cadena(self):
        result = scan_security_headers(
            "ejemplo.com",
            config=HeadersScanConfig(check_http_redirect=False),
            transport=httpx.MockTransport(self._chain_handler),
        )
        self.assertEqual(result.final_scheme, "http")
        self.assertIn(FindingCode.HTTPS_DOWNGRADE.value, _codes(result.findings))
        # Los headers evaluados son los del destino final, no los de los 302.
        self.assertTrue(result.headers.frame_options.syntax_valid)


class TestTimeoutBudget(unittest.TestCase):
    """El presupuesto debe acotar la cadena completa, no cada peticion."""

    def test_los_timeouts_no_se_escalan_si_sobra_presupuesto(self):
        config = HeadersScanConfig(connect_timeout=4.0, read_timeout=6.0)
        timeout = _phase_timeouts(config, TimeBudget(60.0))
        self.assertIsNotNone(timeout)
        self.assertAlmostEqual(timeout.connect, 4.0, places=1)
        self.assertAlmostEqual(timeout.read, 6.0, places=1)

    def test_los_timeouts_se_escalan_al_presupuesto_restante(self):
        # connect + read valen 10 s, pero solo quedan 5: deben reducirse a la
        # mitad conservando la proporcion, para que su suma no exceda lo que queda.
        config = HeadersScanConfig(connect_timeout=4.0, read_timeout=6.0)
        timeout = _phase_timeouts(config, TimeBudget(5.0))
        self.assertIsNotNone(timeout)
        self.assertLessEqual(timeout.connect + timeout.read, 5.0 + 0.1)
        self.assertAlmostEqual(timeout.connect, 2.0, places=1)
        self.assertAlmostEqual(timeout.read, 3.0, places=1)

    def test_sin_presupuesto_no_se_intenta_la_peticion(self):
        config = HeadersScanConfig(connect_timeout=4.0, read_timeout=6.0)
        self.assertIsNone(_phase_timeouts(config, TimeBudget(0.1)))

    def test_el_presupuesto_acota_la_cadena_de_redirecciones(self):
        # Regresion: httpx aplica su timeout a cada peticion de la cadena por
        # separado, asi que delegarle las redirecciones permitia que N saltos
        # consumieran N veces el limite. Aqui cada salto gasta tiempo real y el
        # presupuesto debe cortar la cadena.
        hops = {"n": 0}

        def handler(request):
            hops["n"] += 1
            time.sleep(0.3)
            return httpx.Response(
                302, headers={"location": f"https://ejemplo.com/salto-{hops['n']}"}
            )

        config = HeadersScanConfig(
            check_http_redirect=False,
            max_redirects=30,
            connect_timeout=1.0,
            read_timeout=1.0,
            total_timeout=1.5,
        )
        inicio = time.monotonic()
        result = scan_security_headers(
            "ejemplo.com", config=config, transport=httpx.MockTransport(handler)
        )
        transcurrido = time.monotonic() - inicio

        self.assertEqual(result.status, ScanStatus.TIMEOUT)
        self.assertFalse(result.is_conclusive)
        # Sin el corte, 30 saltos a 0.3 s serian 9 s.
        self.assertLess(transcurrido, 3.0)
        self.assertLess(hops["n"], 30)


class TestNetworkBehaviour(unittest.TestCase):
    """Comportamiento frente a internet real. Requiere salida a la red."""

    def test_sitio_bien_configurado(self):
        result = scan_security_headers("github.com")
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertEqual(result.http_status, 200)
        self.assertTrue(result.tls_verified)
        self.assertTrue(result.headers.hsts.effective)
        self.assertTrue(result.http_redirects_to_https)

    def test_sitio_sin_headers_de_seguridad(self):
        result = scan_security_headers("example.com")
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        codes = _codes(result.findings)
        self.assertIn(FindingCode.HSTS_MISSING.value, codes)
        self.assertIn(FindingCode.CSP_MISSING.value, codes)

    def test_certificado_expirado_no_impide_leer_headers(self):
        result = scan_security_headers("expired.badssl.com")
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertFalse(result.tls_verified)
        self.assertIn(
            FindingCode.TLS_VERIFICATION_FAILED.value, _codes(result.findings)
        )

    def test_dns_inexistente(self):
        result = scan_security_headers("dominio-que-no-existe-zz9871234.com")
        self.assertEqual(result.status, ScanStatus.DNS_ERROR)
        self.assertFalse(result.is_conclusive)

    def test_respeta_el_presupuesto_de_tiempo(self):
        # IP no enrutable: los paquetes se descartan en silencio, el peor caso
        # para un timeout (ni RST ni respuesta).
        config = HeadersScanConfig(total_timeout=4.0, connect_timeout=2.0)
        inicio = time.monotonic()
        result = scan_security_headers("10.255.255.1", config=config)
        transcurrido = time.monotonic() - inicio

        self.assertFalse(result.is_conclusive)
        self.assertLess(transcurrido, config.total_timeout + 2.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
