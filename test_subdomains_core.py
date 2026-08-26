"""
Pruebas del modulo subdomains_core.

Ninguna prueba sale a internet: la respuesta de crt.sh se intercepta con
`httpx.MockTransport`, que es la razon por la que `scan_subdomains` acepta un
parametro `transport`. La suite completa corre en milisegundos.

Estructura:

- `TestCleanSubdomainName`: limpieza y validacion de nombres crudos de CT.
- `TestExtractSubdomains`: extraccion y deduplicacion, como funcion pura.
- `TestSensitiveEnvironments`: coincidencia exacta de etiquetas de interes.
- `TestFindings`: forma y severidad de los hallazgos.
- `TestScanFlow`: `scan_subdomains` de punta a punta con crt.sh simulado.
- `TestTransportErrors`: DNS caido, timeouts, 5xx, JSON invalido, reintentos.
- `TestTimeoutBudget`: los timeouts se acotan al presupuesto restante.
- `TestCli`: salida y codigo de retorno.

Ejecutar:  python -m unittest test_subdomains_core -v
"""

from __future__ import annotations

import contextlib
import io
import json
import socket
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import httpx

from core_types import ScanStatus, Severity
from subdomains_core import (
    CT_ENDPOINT,
    FindingCode,
    SubdomainsScanConfig,
    clean_subdomain_name,
    extract_subdomains,
    main,
    scan_subdomains,
    scan_subdomains_batch,
)


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------


def _codes(findings) -> set[str]:
    return {getattr(f.code, "value", f.code) for f in findings}


def _finding(findings, code):
    return next(f for f in findings if f.code == code)


_FUTURE = (datetime.now(timezone.utc) + timedelta(days=60)).replace(tzinfo=None)
_PAST = (datetime.now(timezone.utc) - timedelta(days=800)).replace(tzinfo=None)


def _entry(name_value: str, *, not_after: datetime | None = None, not_before=None):
    """Un certificado como lo devuelve crt.sh."""
    vence = not_after if not_after is not None else _FUTURE
    emitido = not_before if not_before is not None else vence - timedelta(days=90)
    return {
        "issuer_ca_id": 183267,
        "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
        "common_name": name_value.splitlines()[0],
        "name_value": name_value,
        "id": 123456789,
        "entry_timestamp": emitido.isoformat(),
        "not_before": emitido.isoformat(),
        "not_after": vence.isoformat(),
        "serial_number": "03a1b2c3",
    }


def _transport(entries=None, *, status=200, body=None, content_type="application/json"):
    """MockTransport que responde como crt.sh."""
    if body is None:
        body = json.dumps(entries if entries is not None else [])

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status,
            content=body.encode() if isinstance(body, str) else body,
            headers={"Content-Type": content_type},
        )

    return httpx.MockTransport(handler)


def _failing_transport(exc):
    def handler(request: httpx.Request) -> httpx.Response:
        raise exc

    return httpx.MockTransport(handler)


def _connect_error(message: str, cause: Exception) -> httpx.ConnectError:
    """`httpx.ConnectError` con una causa encadenada.

    `raise X from Y` es una sentencia y no se puede usar dentro de una expresion,
    asi que se asigna `__cause__` a mano, que es lo que hace `raise from`.
    """
    error = httpx.ConnectError(message)
    error.__cause__ = cause
    return error


# ---------------------------------------------------------------------------
# Limpieza de nombres
# ---------------------------------------------------------------------------


class TestCleanSubdomainName(unittest.TestCase):
    def test_nombre_simple(self):
        self.assertEqual(clean_subdomain_name("www.ejemplo.com"), "www.ejemplo.com")

    def test_normaliza_mayusculas_y_espacios(self):
        self.assertEqual(clean_subdomain_name("  WWW.Ejemplo.COM "), "www.ejemplo.com")

    def test_quita_el_punto_final(self):
        self.assertEqual(clean_subdomain_name("www.ejemplo.com."), "www.ejemplo.com")

    def test_quita_el_asterisco_del_wildcard(self):
        self.assertEqual(clean_subdomain_name("*.ejemplo.com"), "ejemplo.com")
        self.assertEqual(clean_subdomain_name("*.api.ejemplo.com"), "api.ejemplo.com")

    def test_quita_wildcards_anidados(self):
        self.assertEqual(clean_subdomain_name("*.*.ejemplo.com"), "ejemplo.com")

    def test_rechaza_comodin_en_medio(self):
        # No es un nombre resoluble, asi que no es un activo.
        self.assertIsNone(clean_subdomain_name("api.*.ejemplo.com"))

    def test_rechaza_correos(self):
        # Los certificados S/MIME publican direcciones de correo en el SAN.
        self.assertIsNone(clean_subdomain_name("admin@ejemplo.com"))

    def test_rechaza_literales_ip(self):
        self.assertIsNone(clean_subdomain_name("192.168.1.1"))
        self.assertIsNone(clean_subdomain_name("2001:db8::1"))

    def test_rechaza_vacio(self):
        for entrada in ("", "   ", ".", "*."):
            with self.subTest(entrada=entrada):
                self.assertIsNone(clean_subdomain_name(entrada))

    def test_rechaza_etiqueta_unica(self):
        self.assertIsNone(clean_subdomain_name("localhost"))

    def test_rechaza_sintaxis_invalida(self):
        for entrada in (
            "-mal.ejemplo.com",
            "mal-.ejemplo.com",
            "con espacio.ejemplo.com",
            "sub..ejemplo.com",
            "sub_raro.ejemplo.com",
        ):
            with self.subTest(entrada=entrada):
                self.assertIsNone(clean_subdomain_name(entrada))

    def test_rechaza_etiqueta_demasiado_larga(self):
        self.assertIsNone(clean_subdomain_name("a" * 64 + ".ejemplo.com"))

    def test_acepta_etiqueta_en_el_limite(self):
        self.assertIsNotNone(clean_subdomain_name("a" * 63 + ".ejemplo.com"))

    def test_rechaza_nombre_demasiado_largo(self):
        largo = ".".join(["abcdefgh"] * 40) + ".com"
        self.assertIsNone(clean_subdomain_name(largo))

    def test_acepta_guiones_y_digitos(self):
        self.assertEqual(
            clean_subdomain_name("api-v2.ejemplo.com"), "api-v2.ejemplo.com"
        )


# ---------------------------------------------------------------------------
# Extraccion
# ---------------------------------------------------------------------------


class TestExtractSubdomains(unittest.TestCase):
    def test_respuesta_vacia(self):
        records, wildcards = extract_subdomains([], "ejemplo.com")
        self.assertEqual(records, [])
        self.assertEqual(wildcards, [])

    def test_un_certificado_un_nombre(self):
        records, _ = extract_subdomains([_entry("www.ejemplo.com")], "ejemplo.com")
        self.assertEqual([r.name for r in records], ["www.ejemplo.com"])

    def test_name_value_multilinea(self):
        # El detalle que mas importa: name_value trae todos los SAN separados por
        # saltos de linea. Tratarlo como un valor unico perderia casi todo.
        entrada = _entry("www.ejemplo.com\napi.ejemplo.com\nblog.ejemplo.com")
        records, _ = extract_subdomains([entrada], "ejemplo.com")
        self.assertEqual(
            [r.name for r in records],
            ["api.ejemplo.com", "blog.ejemplo.com", "www.ejemplo.com"],
        )

    def test_elimina_duplicados(self):
        entries = [
            _entry("www.ejemplo.com"),
            _entry("www.ejemplo.com\napi.ejemplo.com"),
            _entry("WWW.ejemplo.com"),
        ]
        records, _ = extract_subdomains(entries, "ejemplo.com")
        self.assertEqual([r.name for r in records], ["api.ejemplo.com", "www.ejemplo.com"])

    def test_cuenta_los_certificados_por_subdominio(self):
        entries = [_entry("www.ejemplo.com") for _ in range(3)]
        records, _ = extract_subdomains(entries, "ejemplo.com")
        self.assertEqual(records[0].certificate_count, 3)

    def test_el_apex_no_cuenta_como_subdominio(self):
        # Es el dominio que se esta auditando, no un activo descubierto.
        entries = [_entry("ejemplo.com\nwww.ejemplo.com")]
        records, _ = extract_subdomains(entries, "ejemplo.com")
        self.assertEqual([r.name for r in records], ["www.ejemplo.com"])

    def test_el_wildcard_del_apex_no_inventa_un_subdominio(self):
        # `*.ejemplo.com` limpio da el apex, no un nombre nuevo.
        records, wildcards = extract_subdomains(
            [_entry("*.ejemplo.com")], "ejemplo.com"
        )
        self.assertEqual(records, [])
        self.assertEqual(wildcards, ["*.ejemplo.com"])

    def test_wildcard_de_tercer_nivel_si_aporta_un_nombre(self):
        records, wildcards = extract_subdomains(
            [_entry("*.dev.ejemplo.com")], "ejemplo.com"
        )
        self.assertEqual([r.name for r in records], ["dev.ejemplo.com"])
        self.assertTrue(records[0].from_wildcard)
        self.assertEqual(wildcards, ["*.dev.ejemplo.com"])

    def test_descarta_nombres_fuera_de_alcance(self):
        # crt.sh hace coincidencia laxa. Sin este filtro, un certificado emitido
        # por un atacante para `ejemplo.com.malicioso.net` apareceria como activo
        # del cliente.
        entries = [
            _entry("www.ejemplo.com\nejemplo.com.malicioso.net\notrodominio.com")
        ]
        records, _ = extract_subdomains(entries, "ejemplo.com")
        self.assertEqual([r.name for r in records], ["www.ejemplo.com"])

    def test_no_confunde_un_sufijo_parecido(self):
        entries = [_entry("www.noesejemplo.com")]
        records, _ = extract_subdomains(entries, "ejemplo.com")
        self.assertEqual(records, [])

    def test_descarta_basura_sin_romperse(self):
        entries = [
            _entry("admin@ejemplo.com\nwww.ejemplo.com\n192.168.1.1\n-mal.ejemplo.com"),
        ]
        records, _ = extract_subdomains(entries, "ejemplo.com")
        self.assertEqual([r.name for r in records], ["www.ejemplo.com"])

    def test_tolera_entradas_malformadas(self):
        entries = [
            "no soy un dict",
            None,
            {},
            {"name_value": None},
            {"name_value": 42},
            _entry("www.ejemplo.com"),
        ]
        records, _ = extract_subdomains(entries, "ejemplo.com")
        self.assertEqual([r.name for r in records], ["www.ejemplo.com"])

    def test_tolera_fechas_invalidas(self):
        entrada = _entry("www.ejemplo.com")
        entrada["not_after"] = "no es una fecha"
        entrada["not_before"] = None
        records, _ = extract_subdomains([entrada], "ejemplo.com")
        self.assertEqual(len(records), 1)
        self.assertIsNone(records[0].valid_until)
        self.assertFalse(records[0].has_valid_certificate)

    def test_certificado_vigente(self):
        records, _ = extract_subdomains(
            [_entry("www.ejemplo.com", not_after=_FUTURE)], "ejemplo.com"
        )
        self.assertTrue(records[0].has_valid_certificate)

    def test_certificado_caducado(self):
        # CT es un archivo historico: un nombre visto en 2019 puede estar apagado.
        records, _ = extract_subdomains(
            [_entry("viejo.ejemplo.com", not_after=_PAST)], "ejemplo.com"
        )
        self.assertFalse(records[0].has_valid_certificate)

    def test_conserva_el_not_after_mas_lejano(self):
        entries = [
            _entry("www.ejemplo.com", not_after=_PAST),
            _entry("www.ejemplo.com", not_after=_FUTURE),
        ]
        records, _ = extract_subdomains(entries, "ejemplo.com")
        self.assertTrue(records[0].has_valid_certificate)

    def test_los_resultados_van_ordenados(self):
        entries = [_entry("zeta.ejemplo.com\nalfa.ejemplo.com\nmedio.ejemplo.com")]
        records, _ = extract_subdomains(entries, "ejemplo.com")
        nombres = [r.name for r in records]
        self.assertEqual(nombres, sorted(nombres))

    def test_la_extraccion_es_reproducible(self):
        entries = [_entry("www.ejemplo.com\napi.ejemplo.com"), _entry("*.ejemplo.com")]
        primera = [r.name for r in extract_subdomains(entries, "ejemplo.com")[0]]
        for _ in range(5):
            self.assertEqual(
                [r.name for r in extract_subdomains(entries, "ejemplo.com")[0]], primera
            )


# ---------------------------------------------------------------------------
# Etiquetas de interes
# ---------------------------------------------------------------------------


class TestSensitiveEnvironments(unittest.TestCase):
    def _matches(self, *nombres):
        entries = [_entry("\n".join(nombres))]
        result = _scan_with(entries)
        codes = _codes(result.findings)
        if FindingCode.SENSITIVE_ENVIRONMENT.value not in codes:
            return {}
        return _finding(result.findings, FindingCode.SENSITIVE_ENVIRONMENT).evidence[
            "matches"
        ]

    def test_detecta_entornos_de_no_produccion(self):
        matches = self._matches("dev.ejemplo.com", "staging.ejemplo.com")
        self.assertEqual(set(matches), {"dev.ejemplo.com", "staging.ejemplo.com"})

    def test_detecta_paneles_de_administracion(self):
        matches = self._matches("phpmyadmin.ejemplo.com")
        self.assertEqual(matches["phpmyadmin.ejemplo.com"], "panel de administracion")

    def test_detecta_herramientas_internas(self):
        matches = self._matches("jenkins.ejemplo.com")
        self.assertEqual(
            matches["jenkins.ejemplo.com"], "herramienta interna de desarrollo"
        )

    def test_no_marca_por_subcadena(self):
        # Buscar "dev" dentro del nombre marcaria estos tres y llenaria el
        # reporte de falsos positivos.
        self.assertEqual(
            self._matches(
                "devops.ejemplo.com", "developers.ejemplo.com", "device.ejemplo.com"
            ),
            {},
        )

    def test_no_marca_nombres_comunes_y_legitimos(self):
        self.assertEqual(
            self._matches(
                "www.ejemplo.com",
                "mail.ejemplo.com",
                "api.ejemplo.com",
                "ftp.ejemplo.com",
                "status.ejemplo.com",
                "blog.ejemplo.com",
            ),
            {},
        )

    def test_solo_mira_la_etiqueta_mas_a_la_izquierda(self):
        self.assertEqual(self._matches("app.dev.ejemplo.com"), {})

    def test_se_puede_desactivar(self):
        config = SubdomainsScanConfig(flag_sensitive_environments=False)
        result = _scan_with([_entry("dev.ejemplo.com")], config=config)
        self.assertNotIn(FindingCode.SENSITIVE_ENVIRONMENT.value, _codes(result.findings))


# ---------------------------------------------------------------------------
# Hallazgos
# ---------------------------------------------------------------------------


def _scan_with(entries, *, config=None, domain="ejemplo.com", **kwargs):
    """Escanea con crt.sh simulado."""
    return scan_subdomains(
        domain,
        config=config or SubdomainsScanConfig(),
        transport=_transport(entries),
        **kwargs,
    )


class TestFindings(unittest.TestCase):
    def test_todos_los_hallazgos_son_info_con_penalizacion_cero(self):
        # El modulo mapea superficie: nunca debe mover el Security Score.
        entries = [
            _entry("www.ejemplo.com\napi.ejemplo.com"),
            _entry("*.ejemplo.com"),
            _entry("dev.ejemplo.com"),
        ]
        result = _scan_with(entries)

        self.assertTrue(result.findings)
        for finding in result.findings:
            with self.subTest(code=finding.code):
                self.assertEqual(finding.severity, Severity.INFO)
                self.assertEqual(finding.severity.penalty, 0)
        self.assertEqual(result.max_severity, Severity.INFO)

    def test_el_inventario_encapsula_la_lista(self):
        entries = [_entry("www.ejemplo.com\napi.ejemplo.com")]
        result = _scan_with(entries)

        inventario = _finding(result.findings, FindingCode.INVENTORY)
        self.assertEqual(inventario.evidence["subdomain_count"], 2)
        self.assertEqual(
            inventario.evidence["subdomains"], ["api.ejemplo.com", "www.ejemplo.com"]
        )
        self.assertIn("crt.sh", inventario.evidence["source"])

    def test_el_inventario_separa_los_activos_vivos(self):
        entries = [
            _entry("vivo.ejemplo.com", not_after=_FUTURE),
            _entry("muerto.ejemplo.com", not_after=_PAST),
        ]
        result = _scan_with(entries)

        inventario = _finding(result.findings, FindingCode.INVENTORY)
        self.assertEqual(inventario.evidence["subdomain_count"], 2)
        self.assertEqual(inventario.evidence["active_subdomain_count"], 1)
        self.assertEqual(inventario.evidence["active_subdomains"], ["vivo.ejemplo.com"])

    def test_sin_subdominios_se_declara_explicitamente(self):
        result = _scan_with([])

        self.assertEqual(_codes(result.findings), {FindingCode.NONE_FOUND.value})
        hallazgo = _finding(result.findings, FindingCode.NONE_FOUND)
        self.assertEqual(hallazgo.severity, Severity.INFO)
        # La ausencia en CT no prueba que no existan subdominios.
        self.assertIn("no prueba", hallazgo.evidence["note"])

    def test_reporta_los_wildcards(self):
        result = _scan_with([_entry("*.ejemplo.com\nwww.ejemplo.com")])

        hallazgo = _finding(result.findings, FindingCode.WILDCARD_CERTIFICATE)
        self.assertEqual(hallazgo.evidence["wildcards"], ["*.ejemplo.com"])
        self.assertEqual(hallazgo.severity, Severity.INFO)

    def test_sin_wildcards_no_hay_hallazgo_de_wildcard(self):
        result = _scan_with([_entry("www.ejemplo.com")])
        self.assertNotIn(FindingCode.WILDCARD_CERTIFICATE.value, _codes(result.findings))

    def test_trunca_listas_muy_grandes_pero_reporta_el_total(self):
        nombres = "\n".join(f"sub{i}.ejemplo.com" for i in range(50))
        config = SubdomainsScanConfig(max_subdomains=10)
        result = _scan_with([_entry(nombres)], config=config)

        inventario = _finding(result.findings, FindingCode.INVENTORY)
        self.assertEqual(len(inventario.evidence["subdomains"]), 10)
        # El conteo real siempre es exacto.
        self.assertEqual(inventario.evidence["subdomain_count"], 50)
        self.assertIn(FindingCode.RESULTS_TRUNCATED.value, _codes(result.findings))

    def test_no_trunca_si_cabe(self):
        result = _scan_with([_entry("www.ejemplo.com")])
        self.assertNotIn(FindingCode.RESULTS_TRUNCATED.value, _codes(result.findings))

    def test_los_codigos_llevan_prefijo_del_modulo(self):
        result = _scan_with([_entry("dev.ejemplo.com\n*.ejemplo.com")])
        for code in _codes(result.findings):
            self.assertTrue(code.startswith("SUB_"))


# ---------------------------------------------------------------------------
# Flujo completo
# ---------------------------------------------------------------------------


class TestScanFlow(unittest.TestCase):
    def test_escaneo_exitoso(self):
        entries = [_entry("www.ejemplo.com\napi.ejemplo.com")]
        result = _scan_with(entries)

        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertTrue(result.is_conclusive)
        self.assertEqual(result.subdomains, ["api.ejemplo.com", "www.ejemplo.com"])
        self.assertEqual(result.ct_entries, 1)
        self.assertEqual(result.attempts, 1)
        self.assertIsNone(result.error_detail)

    def test_inventario_vacio_es_concluyente(self):
        # crt.sh respondio y no tiene registros: es una respuesta real, distinta
        # de no haber podido preguntar.
        result = _scan_with([])
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertTrue(result.is_conclusive)
        self.assertEqual(result.subdomains, [])

    def test_construye_la_consulta_con_el_patron_like(self):
        capturadas: list[httpx.URL] = []

        def handler(request: httpx.Request) -> httpx.Response:
            capturadas.append(request.url)
            return httpx.Response(200, json=[])

        scan_subdomains("ejemplo.com", transport=httpx.MockTransport(handler))

        self.assertEqual(len(capturadas), 1)
        url = capturadas[0]
        self.assertEqual(str(url).split("?")[0], CT_ENDPOINT)
        self.assertEqual(url.params["q"], "%.ejemplo.com")
        self.assertEqual(url.params["output"], "json")
        # El `%` debe viajar codificado o crt.sh devuelve una lista vacia.
        self.assertIn("%25.ejemplo.com", str(url))

    def test_normaliza_la_entrada(self):
        capturadas: list[httpx.URL] = []

        def handler(request: httpx.Request) -> httpx.Response:
            capturadas.append(request.url)
            return httpx.Response(200, json=[])

        result = scan_subdomains(
            "HTTPS://Ejemplo.com:443/ruta?x=1", transport=httpx.MockTransport(handler)
        )

        self.assertEqual(result.domain, "ejemplo.com")
        self.assertEqual(capturadas[0].params["q"], "%.ejemplo.com")

    def test_dominio_invalido_no_lanza_excepcion(self):
        result = scan_subdomains("   ")
        self.assertEqual(result.status, ScanStatus.UNEXPECTED_ERROR)
        self.assertFalse(result.is_conclusive)
        self.assertIn(FindingCode.SCAN_INCONCLUSIVE.value, _codes(result.findings))

    def test_propaga_el_contexto_multi_tenant(self):
        result = _scan_with(
            [], tenant_id="agencia-01", domain_id="d-42", scan_id="s-99"
        )
        self.assertEqual(result.tenant_id, "agencia-01")
        self.assertEqual(result.domain_id, "d-42")
        self.assertEqual(result.scan_id, "s-99")

    def test_el_resultado_es_serializable(self):
        entries = [_entry("www.ejemplo.com\n*.ejemplo.com")]
        payload = json.loads(_scan_with(entries).to_json())

        self.assertEqual(payload["module"], "subdomains")
        self.assertEqual(payload["domain"], "ejemplo.com")
        self.assertEqual(payload["query"], "%.ejemplo.com")
        self.assertIn("crt.sh", payload["source"])
        self.assertEqual(payload["subdomains"], ["www.ejemplo.com"])
        self.assertEqual(payload["wildcards"], ["*.ejemplo.com"])
        for finding in payload["findings"]:
            self.assertEqual(finding["severity"], "info")
            self.assertEqual(finding["severity_penalty"], 0)

    def test_el_lote_preserva_el_orden(self):
        results = scan_subdomains_batch(
            ["uno.com", "dos.com", "tres.com"], transport=_transport([])
        )
        self.assertEqual([r.domain for r in results], ["uno.com", "dos.com", "tres.com"])

    def test_lote_vacio(self):
        self.assertEqual(scan_subdomains_batch([]), [])

    def test_cumple_el_contrato_que_espera_el_orquestador(self):
        result = _scan_with([])
        for atributo in ("status", "findings", "is_conclusive", "max_severity", "duration_ms"):
            with self.subTest(atributo=atributo):
                self.assertTrue(hasattr(result, atributo))
        self.assertIsInstance(result.to_dict(), dict)


# ---------------------------------------------------------------------------
# Errores de transporte
# ---------------------------------------------------------------------------


class TestTransportErrors(unittest.TestCase):
    """crt.sh es un servicio publico e inestable: sus fallos no son del cliente."""

    def _scan(self, transport, config=None):
        return scan_subdomains(
            "ejemplo.com",
            config=config or SubdomainsScanConfig(retry_backoff=0.0),
            transport=transport,
        )

    def test_crt_sh_caido_no_es_un_hallazgo_del_cliente(self):
        # La respuesta HTTP aqui es el transporte de datos ajenos, no el sujeto
        # del analisis: un 500 de crt.sh no dice nada sobre el cliente.
        result = self._scan(_transport(status=503))

        self.assertEqual(result.status, ScanStatus.PROTOCOL_ERROR)
        self.assertFalse(result.is_conclusive)
        self.assertEqual(_codes(result.findings), {FindingCode.SCAN_INCONCLUSIVE.value})
        hallazgo = _finding(result.findings, FindingCode.SCAN_INCONCLUSIVE)
        self.assertEqual(hallazgo.severity, Severity.INFO)
        self.assertEqual(hallazgo.evidence["http_status"], 503)

    def test_reintenta_ante_un_5xx(self):
        intentos = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            intentos["n"] += 1
            if intentos["n"] == 1:
                return httpx.Response(502, text="Bad Gateway")
            return httpx.Response(200, json=[_entry("www.ejemplo.com")])

        result = self._scan(httpx.MockTransport(handler))

        self.assertEqual(intentos["n"], 2)
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertEqual(result.attempts, 2)
        self.assertEqual(result.subdomains, ["www.ejemplo.com"])

    def test_no_reintenta_ante_un_4xx(self):
        # Un 4xx no va a mejorar reintentando; gastar presupuesto no tiene sentido.
        intentos = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            intentos["n"] += 1
            return httpx.Response(404, text="Not Found")

        result = self._scan(httpx.MockTransport(handler))

        self.assertEqual(intentos["n"], 1)
        self.assertEqual(result.status, ScanStatus.PROTOCOL_ERROR)
        self.assertFalse(result.is_conclusive)

    def test_reintenta_ante_un_timeout(self):
        intentos = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            intentos["n"] += 1
            if intentos["n"] == 1:
                raise httpx.ReadTimeout("demasiado lento")
            return httpx.Response(200, json=[])

        result = self._scan(httpx.MockTransport(handler))

        self.assertEqual(intentos["n"], 2)
        self.assertEqual(result.status, ScanStatus.COMPLETED)

    def test_agota_los_reintentos_y_reporta_timeout(self):
        result = self._scan(_failing_transport(httpx.ReadTimeout("demasiado lento")))

        self.assertEqual(result.status, ScanStatus.TIMEOUT)
        self.assertFalse(result.is_conclusive)
        self.assertIn(FindingCode.SCAN_INCONCLUSIVE.value, _codes(result.findings))

    def test_respeta_max_attempts(self):
        intentos = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            intentos["n"] += 1
            raise httpx.ReadTimeout("lento")

        config = SubdomainsScanConfig(max_attempts=3, retry_backoff=0.0)
        self._scan(httpx.MockTransport(handler), config=config)
        self.assertEqual(intentos["n"], 3)

    def test_dns_de_crt_sh_caido(self):
        error = _connect_error("no resuelve", socket.gaierror("getaddrinfo failed"))
        result = self._scan(_failing_transport(error))

        self.assertEqual(result.status, ScanStatus.DNS_ERROR)
        self.assertFalse(result.is_conclusive)

    def test_conexion_rechazada(self):
        result = self._scan(_failing_transport(httpx.ConnectError("rechazada")))
        self.assertEqual(result.status, ScanStatus.CONNECTION_REFUSED)
        self.assertFalse(result.is_conclusive)

    def test_json_invalido(self):
        # crt.sh a veces responde 200 con una pagina HTML de error.
        result = self._scan(
            _transport(body="<html><body>502 Bad Gateway</body></html>",
                       content_type="text/html")
        )
        self.assertEqual(result.status, ScanStatus.PROTOCOL_ERROR)
        self.assertFalse(result.is_conclusive)
        self.assertIn("JSON", result.error_detail)

    def test_json_que_no_es_una_lista(self):
        result = self._scan(_transport(body=json.dumps({"error": "rate limited"})))
        self.assertEqual(result.status, ScanStatus.PROTOCOL_ERROR)
        self.assertFalse(result.is_conclusive)

    def test_respuesta_demasiado_grande(self):
        # El tamano lo decide un tercero: sin tope, un escaneo agota la memoria.
        enorme = json.dumps([_entry(f"sub{i}.ejemplo.com") for i in range(200)])
        config = SubdomainsScanConfig(max_response_bytes=1024, retry_backoff=0.0)
        result = self._scan(_transport(body=enorme), config=config)

        self.assertEqual(result.status, ScanStatus.PROTOCOL_ERROR)
        self.assertFalse(result.is_conclusive)
        self.assertIn("1024", result.error_detail)

    def test_un_error_inesperado_no_lanza_excepcion(self):
        result = self._scan(_failing_transport(RuntimeError("fallo raro")))
        self.assertEqual(result.status, ScanStatus.UNEXPECTED_ERROR)
        self.assertFalse(result.is_conclusive)

    def test_un_escaneo_no_concluyente_no_inventa_inventario(self):
        result = self._scan(_transport(status=503))
        self.assertEqual(result.subdomains, [])
        self.assertEqual(result.ct_entries, 0)
        self.assertNotIn(FindingCode.INVENTORY.value, _codes(result.findings))
        # Tampoco afirma que no haya subdominios.
        self.assertNotIn(FindingCode.NONE_FOUND.value, _codes(result.findings))


class TestTimeoutBudget(unittest.TestCase):
    def test_los_timeouts_se_acotan_al_presupuesto(self):
        capturados: list[httpx.Timeout] = []

        def handler(request: httpx.Request) -> httpx.Response:
            capturados.append(request.extensions["timeout"])
            return httpx.Response(200, json=[])

        config = SubdomainsScanConfig(
            connect_timeout=10.0, read_timeout=30.0, total_timeout=4.0
        )
        scan_subdomains(
            "ejemplo.com", config=config, transport=httpx.MockTransport(handler)
        )

        self.assertEqual(len(capturados), 1)
        timeout = capturados[0]
        # connect y read son fases secuenciales: su suma es el peor caso y debe
        # caber en el presupuesto.
        self.assertLessEqual(timeout["connect"] + timeout["read"], 4.0 + 0.01)
        # La proporcion original 10:30 se conserva al escalar.
        self.assertAlmostEqual(timeout["read"] / timeout["connect"], 3.0, places=5)

    def test_sin_presupuesto_no_se_hace_la_peticion(self):
        llamadas = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            llamadas["n"] += 1
            return httpx.Response(200, json=[])

        config = SubdomainsScanConfig(total_timeout=0.0)
        result = scan_subdomains(
            "ejemplo.com", config=config, transport=httpx.MockTransport(handler)
        )

        self.assertEqual(llamadas["n"], 0)
        self.assertEqual(result.status, ScanStatus.TIMEOUT)
        self.assertFalse(result.is_conclusive)

    def test_los_reintentos_paran_al_agotarse_el_presupuesto(self):
        # Con 10 intentos permitidos pero presupuesto para pocos, el modulo debe
        # parar por tiempo y no por contador.
        llamadas = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            llamadas["n"] += 1
            raise httpx.ReadTimeout("lento")

        config = SubdomainsScanConfig(
            connect_timeout=1.0,
            read_timeout=1.0,
            total_timeout=0.6,
            max_attempts=10,
            retry_backoff=0.2,
        )
        result = scan_subdomains(
            "ejemplo.com", config=config, transport=httpx.MockTransport(handler)
        )

        self.assertLess(llamadas["n"], 10)
        self.assertEqual(result.status, ScanStatus.TIMEOUT)
        self.assertFalse(result.is_conclusive)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


class TestCli(unittest.TestCase):
    def _run_cli(self, argv, entries=None, **kwargs):
        buffer = io.StringIO()
        transport = _transport(entries if entries is not None else [], **kwargs)
        # El CLI no expone `transport`, asi que se inyecta envolviendo la funcion
        # publica. La ruta HTTP real se sigue ejercitando, contra el mock.
        with mock.patch(
            "subdomains_core.scan_subdomains",
            side_effect=lambda domain, **kw: scan_subdomains(
                domain, **{**kw, "transport": transport}
            ),
        ):
            with contextlib.redirect_stdout(buffer):
                code = main(argv)
        return code, buffer.getvalue()

    def test_salida_json_valida(self):
        code, salida = self._run_cli(
            ["ejemplo.com", "--json"], [_entry("www.ejemplo.com")]
        )
        payload = json.loads(salida)
        self.assertEqual(len(payload), 1)
        self.assertEqual(payload[0]["subdomains"], ["www.ejemplo.com"])
        self.assertEqual(code, 0)

    def test_el_texto_lista_los_subdominios(self):
        _, salida = self._run_cli(
            ["ejemplo.com"], [_entry("www.ejemplo.com\napi.ejemplo.com")]
        )
        self.assertIn("www.ejemplo.com", salida)
        self.assertIn("api.ejemplo.com", salida)
        self.assertIn("Certificate Transparency", salida)

    def test_codigo_uno_si_no_se_pudo_mapear(self):
        # Todos los hallazgos son INFO, asi que lo unico que puede fallar es no
        # haber podido consultar CT.
        code, _ = self._run_cli(["ejemplo.com"], status=503)
        self.assertEqual(code, 1)

    def test_codigo_cero_sin_subdominios(self):
        code, salida = self._run_cli(["ejemplo.com"], [])
        self.assertEqual(code, 0)
        self.assertIn("No se encontraron subdominios", salida)


if __name__ == "__main__":
    unittest.main(verbosity=2)
