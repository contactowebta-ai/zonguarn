"""
Pruebas del modulo ports_core.

Ninguna prueba abre un socket real: `socket.getaddrinfo` y
`socket.create_connection` se sustituyen por dobles, lo que permite simular
puertos abiertos, cerrados, filtrados y hosts caidos de forma determinista.

Estructura:

- `TestPortCatalog`: coherencia del catalogo y de los criterios de severidad.
- `TestPortRules`: el motor de reglas, como funcion pura.
- `TestProbeClassification`: traduccion de errores de socket a `PortState`.
- `TestScanFlow`: `scan_ports` de punta a punta con sockets simulados.
- `TestCli`: salida y codigo de retorno.

Ejecutar:  python -m unittest test_ports_core -v
"""

from __future__ import annotations

import contextlib
import io
import json
import socket
import unittest
from unittest import mock

from core_types import ScanStatus, Severity
from ports_core import (
    PORT_CATALOG,
    FindingCode,
    PortCategory,
    PortDefinition,
    PortObservation,
    PortsScanConfig,
    PortState,
    _parse_ports,
    _probe_port,
    evaluate_port_rules,
    main,
    scan_ports,
    scan_ports_batch,
)


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------


def _codes(findings) -> set[str]:
    return {getattr(f.code, "value", f.code) for f in findings}


def _observation(port: int, state: PortState = PortState.OPEN) -> PortObservation:
    """Observacion sintetica, tomando servicio y categoria del catalogo."""
    definition = next((d for d in PORT_CATALOG if d.port == port), None)
    return PortObservation(
        port=port,
        state=state,
        service=definition.service if definition else "desconocido",
        category=definition.category if definition else PortCategory.OTHER,
        latency_ms=12 if state == PortState.OPEN else None,
    )


@contextlib.contextmanager
def _fake_network(open_ports=(), closed_ports=(), ip="93.184.216.34", resolve_error=None):
    """Simula la red.

    Los puertos no listados se comportan como filtrados (sin respuesta), que es
    el caso por defecto de un firewall que descarta paquetes.
    """
    def fake_getaddrinfo(host, port, **kwargs):
        if resolve_error is not None:
            raise resolve_error
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))]

    def fake_create_connection(address, timeout=None, **kwargs):
        _, port = address
        if port in open_ports:
            sock = mock.MagicMock()
            sock.__enter__ = mock.Mock(return_value=sock)
            sock.__exit__ = mock.Mock(return_value=False)
            return sock
        if port in closed_ports:
            raise ConnectionRefusedError("conexion rechazada")
        raise socket.timeout("se agoto el tiempo")

    with mock.patch.object(socket, "getaddrinfo", side_effect=fake_getaddrinfo), \
         mock.patch.object(socket, "create_connection", side_effect=fake_create_connection):
        yield


# ---------------------------------------------------------------------------
# Catalogo
# ---------------------------------------------------------------------------


class TestPortCatalog(unittest.TestCase):
    def test_no_hay_puertos_duplicados(self):
        puertos = [d.port for d in PORT_CATALOG]
        self.assertEqual(len(puertos), len(set(puertos)))

    def test_todos_los_puertos_son_validos(self):
        for definition in PORT_CATALOG:
            with self.subTest(port=definition.port):
                self.assertTrue(1 <= definition.port <= 65535)

    def test_el_catalogo_es_ligero(self):
        # El alcance es un catalogo curado, no un barrido. Si crece mucho, el
        # presupuesto de tiempo del modulo deja de alcanzar.
        self.assertLess(len(PORT_CATALOG), 60)

    def test_cubre_los_puertos_que_pidio_el_negocio(self):
        esperados = {21: "FTP", 22: "SSH", 3306: "MySQL", 3389: "RDP", 27017: "MongoDB"}
        catalogo = {d.port: d for d in PORT_CATALOG}
        for port in esperados:
            with self.subTest(port=port):
                self.assertIn(port, catalogo)

    def test_toda_base_de_datos_expuesta_es_critical(self):
        # Requisito explicito: una base de datos alcanzable desde internet no
        # admite una severidad menor.
        for definition in PORT_CATALOG:
            if definition.category == PortCategory.DATABASE:
                with self.subTest(port=definition.port):
                    self.assertEqual(definition.severity, Severity.CRITICAL)

    def test_las_bases_de_datos_habituales_estan_cubiertas(self):
        db_ports = {
            d.port for d in PORT_CATALOG if d.category == PortCategory.DATABASE
        }
        for port in (1433, 3306, 5432, 6379, 9200, 27017):
            with self.subTest(port=port):
                self.assertIn(port, db_ports)

    def test_los_puertos_web_son_info(self):
        # 80 y 443 abiertos son lo esperado: no deben restar puntos.
        for definition in PORT_CATALOG:
            if definition.category == PortCategory.WEB:
                with self.subTest(port=definition.port):
                    self.assertEqual(definition.severity, Severity.INFO)

    def test_rdp_y_telnet_son_critical(self):
        catalogo = {d.port: d for d in PORT_CATALOG}
        self.assertEqual(catalogo[3389].severity, Severity.CRITICAL)
        self.assertEqual(catalogo[23].severity, Severity.CRITICAL)

    def test_ssh_no_es_critical(self):
        # SSH expuesto es frecuente y a menudo intencional; tratarlo como
        # critico generaria ruido en casi todos los clientes.
        catalogo = {d.port: d for d in PORT_CATALOG}
        self.assertEqual(catalogo[22].severity, Severity.MEDIUM)

    def test_todas_las_definiciones_explican_su_riesgo(self):
        for definition in PORT_CATALOG:
            with self.subTest(port=definition.port):
                self.assertTrue(definition.rationale.strip())
                self.assertTrue(definition.service.strip())


# ---------------------------------------------------------------------------
# Motor de reglas
# ---------------------------------------------------------------------------


class TestPortRules(unittest.TestCase):
    def test_sin_observaciones_no_hay_hallazgos(self):
        self.assertEqual(evaluate_port_rules([]), [])

    def test_los_puertos_cerrados_no_generan_hallazgo(self):
        observaciones = [_observation(p, PortState.CLOSED) for p in (22, 3306, 3389)]
        self.assertEqual(evaluate_port_rules(observaciones), [])

    def test_los_puertos_filtrados_no_generan_hallazgo(self):
        observaciones = [_observation(p, PortState.FILTERED) for p in (22, 3306)]
        self.assertEqual(evaluate_port_rules(observaciones), [])

    def test_una_base_de_datos_abierta_es_critical(self):
        for port in (3306, 5432, 27017, 6379, 1433):
            with self.subTest(port=port):
                findings = evaluate_port_rules([_observation(port)])
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0].severity, Severity.CRITICAL)
                self.assertEqual(
                    findings[0].code, FindingCode.DATABASE_EXPOSED
                )

    def test_rdp_abierto_es_critical(self):
        findings = evaluate_port_rules([_observation(3389)])
        self.assertEqual(findings[0].severity, Severity.CRITICAL)
        self.assertEqual(findings[0].code, FindingCode.REMOTE_ADMIN_EXPOSED)

    def test_ssh_abierto_es_medium(self):
        findings = evaluate_port_rules([_observation(22)])
        self.assertEqual(findings[0].severity, Severity.MEDIUM)
        self.assertEqual(findings[0].code, FindingCode.REMOTE_ADMIN_EXPOSED)

    def test_ftp_abierto_es_high(self):
        findings = evaluate_port_rules([_observation(21)])
        self.assertEqual(findings[0].severity, Severity.HIGH)
        self.assertEqual(findings[0].code, FindingCode.FILE_SHARING_EXPOSED)

    def test_los_puertos_web_son_informativos(self):
        findings = evaluate_port_rules([_observation(80), _observation(443)])
        self.assertEqual(len(findings), 2)
        for finding in findings:
            self.assertEqual(finding.severity, Severity.INFO)
            self.assertEqual(finding.code, FindingCode.WEB_SERVICE_DETECTED)
            # Al ser INFO no restan puntos al Security Score.
            self.assertEqual(finding.severity.penalty, 0)

    def test_un_puerto_fuera_del_catalogo_es_low(self):
        observacion = PortObservation(
            port=54321,
            state=PortState.OPEN,
            service="servicio no identificado",
            category=PortCategory.OTHER,
        )
        findings = evaluate_port_rules([observacion])
        self.assertEqual(findings[0].severity, Severity.LOW)
        self.assertEqual(findings[0].code, FindingCode.UNEXPECTED_SERVICE)

    def test_los_hallazgos_se_ordenan_por_puerto(self):
        observaciones = [_observation(p) for p in (3389, 22, 443)]
        findings = evaluate_port_rules(observaciones)
        self.assertEqual([f.evidence["port"] for f in findings], [22, 443, 3389])

    def test_todo_hallazgo_lleva_evidencia_util(self):
        findings = evaluate_port_rules([_observation(3306)])
        evidencia = findings[0].evidence
        self.assertEqual(evidencia["port"], 3306)
        self.assertIn("service", evidencia)
        self.assertIn("category", evidencia)
        self.assertTrue(evidencia["rationale"])

    def test_los_puertos_sin_sondear_se_declaran(self):
        observaciones = [_observation(22), _observation(3306, PortState.SKIPPED)]
        findings = evaluate_port_rules(observaciones)
        codes = _codes(findings)
        self.assertIn(FindingCode.SCAN_INCOMPLETE.value, codes)
        incompleto = [f for f in findings if f.code == FindingCode.SCAN_INCOMPLETE][0]
        self.assertEqual(incompleto.severity, Severity.INFO)
        self.assertEqual(incompleto.evidence["skipped_ports"], [3306])

    def test_las_reglas_son_reproducibles(self):
        observaciones = [_observation(p) for p in (22, 3306, 3389, 80)]
        primera = _codes(evaluate_port_rules(observaciones))
        for _ in range(5):
            self.assertEqual(_codes(evaluate_port_rules(observaciones)), primera)


# ---------------------------------------------------------------------------
# Clasificacion del sondeo
# ---------------------------------------------------------------------------


class TestProbeClassification(unittest.TestCase):
    """Un error de socket distinto significa un estado distinto del puerto."""

    def _probe_with(self, side_effect):
        with mock.patch.object(socket, "create_connection", side_effect=side_effect):
            return _probe_port("93.184.216.34", 3306, 1.0)

    def test_conexion_exitosa_es_abierto(self):
        sock = mock.MagicMock()
        sock.__enter__ = mock.Mock(return_value=sock)
        sock.__exit__ = mock.Mock(return_value=False)
        state, _ = self._probe_with(lambda *a, **k: sock)
        self.assertEqual(state, PortState.OPEN)

    def test_rechazo_es_cerrado(self):
        # RST recibido: el host esta vivo y confirma que no hay servicio.
        state, detail = self._probe_with(ConnectionRefusedError("rechazado"))
        self.assertEqual(state, PortState.CLOSED)
        self.assertIsNotNone(detail)

    def test_reinicio_es_cerrado(self):
        state, _ = self._probe_with(ConnectionResetError("reiniciado"))
        self.assertEqual(state, PortState.CLOSED)

    def test_timeout_es_filtrado(self):
        # Sin respuesta: no se puede afirmar que el host este vivo.
        state, detail = self._probe_with(socket.timeout("timeout"))
        self.assertEqual(state, PortState.FILTERED)
        self.assertIn("timeout", detail.lower())

    def test_red_inalcanzable_es_filtrado(self):
        state, _ = self._probe_with(OSError("red inalcanzable"))
        self.assertEqual(state, PortState.FILTERED)

    def test_el_sondeo_no_envia_datos(self):
        # "Cero friccion": abrir y cerrar, sin interactuar con el servicio.
        sock = mock.MagicMock()
        sock.__enter__ = mock.Mock(return_value=sock)
        sock.__exit__ = mock.Mock(return_value=False)
        with mock.patch.object(socket, "create_connection", return_value=sock):
            _probe_port("93.184.216.34", 3306, 1.0)
        sock.send.assert_not_called()
        sock.sendall.assert_not_called()
        sock.recv.assert_not_called()


# ---------------------------------------------------------------------------
# Flujo completo
# ---------------------------------------------------------------------------


class TestScanFlow(unittest.TestCase):
    def test_rechaza_ip_privada_antes_de_conectar(self):
        dns_private = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 0))
        ]
        with mock.patch.object(socket, "getaddrinfo", return_value=dns_private):
            with mock.patch.object(socket, "create_connection") as connector:
                result = scan_ports("ejemplo.com")

        connector.assert_not_called()
        self.assertEqual(result.status, ScanStatus.UNEXPECTED_ERROR)
        self.assertFalse(result.is_conclusive)

    def test_host_con_solo_web_abierto(self):
        with _fake_network(open_ports=(80, 443), closed_ports=(22, 3306)):
            result = scan_ports("ejemplo.com")

        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertTrue(result.is_conclusive)
        self.assertEqual(result.open_ports, [80, 443])
        self.assertEqual(result.resolved_ip, "93.184.216.34")
        # Solo hallazgos INFO: nada que reste puntos.
        self.assertTrue(all(f.severity == Severity.INFO for f in result.findings))

    def test_base_de_datos_expuesta(self):
        with _fake_network(open_ports=(443, 3306), closed_ports=(22,)):
            result = scan_ports("ejemplo.com")

        self.assertTrue(result.is_conclusive)
        self.assertIn(3306, result.open_ports)
        self.assertEqual(result.max_severity, Severity.CRITICAL)
        self.assertIn(FindingCode.DATABASE_EXPOSED.value, _codes(result.findings))

    def test_varios_servicios_expuestos(self):
        with _fake_network(open_ports=(21, 3389, 27017, 443), closed_ports=(80,)):
            result = scan_ports("ejemplo.com")

        codes = _codes(result.findings)
        self.assertIn(FindingCode.FILE_SHARING_EXPOSED.value, codes)
        self.assertIn(FindingCode.REMOTE_ADMIN_EXPOSED.value, codes)
        self.assertIn(FindingCode.DATABASE_EXPOSED.value, codes)
        self.assertEqual(result.open_ports, [21, 443, 3389, 27017])

    def test_host_bien_cerrado_es_concluyente(self):
        # Todos rechazados: el host esta vivo y no expone nada. Es el mejor caso
        # posible y debe poder afirmarse.
        todos = tuple(d.port for d in PORT_CATALOG)
        with _fake_network(closed_ports=todos):
            result = scan_ports("ejemplo.com")

        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertTrue(result.host_responded)
        self.assertTrue(result.is_conclusive)
        self.assertEqual(result.open_ports, [])
        self.assertEqual(result.findings, [])

    def test_host_que_filtra_todo_no_es_concluyente(self):
        # Sin una sola respuesta TCP no se puede distinguir un firewall bien
        # configurado de un host caido, asi que no se afirma que este limpio.
        with _fake_network():
            result = scan_ports("ejemplo.com")

        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertFalse(result.host_responded)
        self.assertFalse(result.is_conclusive)
        self.assertEqual(result.open_ports, [])
        self.assertIn(FindingCode.HOST_UNRESPONSIVE.value, _codes(result.findings))

    def test_un_solo_puerto_cerrado_hace_concluyente_el_escaneo(self):
        with _fake_network(closed_ports=(22,)):
            result = scan_ports("ejemplo.com")
        self.assertTrue(result.host_responded)
        self.assertTrue(result.is_conclusive)

    def test_dns_inexistente(self):
        with _fake_network(resolve_error=socket.gaierror("getaddrinfo failed")):
            result = scan_ports("dominio-inexistente.com")

        self.assertEqual(result.status, ScanStatus.DNS_ERROR)
        self.assertFalse(result.is_conclusive)
        self.assertIsNotNone(result.error_detail)
        self.assertEqual(result.observations, [])
        self.assertIn(FindingCode.SCAN_INCONCLUSIVE.value, _codes(result.findings))

    def test_dominio_invalido_no_lanza_excepcion(self):
        result = scan_ports("   ")
        self.assertEqual(result.status, ScanStatus.UNEXPECTED_ERROR)
        self.assertFalse(result.is_conclusive)

    def test_un_error_inesperado_al_resolver_no_lanza_excepcion(self):
        with _fake_network(resolve_error=RuntimeError("fallo raro")):
            result = scan_ports("ejemplo.com")
        self.assertEqual(result.status, ScanStatus.UNEXPECTED_ERROR)
        self.assertFalse(result.is_conclusive)

    def test_normaliza_la_entrada(self):
        with _fake_network(closed_ports=(443,)):
            result = scan_ports("HTTPS://Ejemplo.com/ruta?x=1")
        self.assertEqual(result.domain, "ejemplo.com")

    def test_lista_de_puertos_personalizada(self):
        config = PortsScanConfig(ports=(22, 3306))
        with _fake_network(open_ports=(3306,), closed_ports=(22,)):
            result = scan_ports("ejemplo.com", config=config)

        self.assertEqual([o.port for o in result.observations], [22, 3306])
        self.assertEqual(result.open_ports, [3306])

    def test_el_puerto_del_dominio_se_agrega_al_sondeo(self):
        config = PortsScanConfig(ports=(22,))
        with _fake_network(open_ports=(8999,), closed_ports=(22,)):
            result = scan_ports("ejemplo.com:8999", config=config)

        self.assertIn(8999, [o.port for o in result.observations])
        self.assertIn(8999, result.open_ports)
        self.assertIn(FindingCode.UNEXPECTED_SERVICE.value, _codes(result.findings))

    def test_usa_una_sola_resolucion_dns_para_todos_los_puertos(self):
        # Resolver por puerto seria lento y, con DNS round-robin, repartiria los
        # sondeos entre servidores distintos.
        config = PortsScanConfig(ports=(22, 80, 443, 3306))
        with _fake_network(closed_ports=(22, 80, 443, 3306)):
            with mock.patch.object(
                socket,
                "getaddrinfo",
                return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
            ) as resolver:
                scan_ports("ejemplo.com", config=config)

        self.assertEqual(resolver.call_count, 1)

    def test_propaga_el_contexto_multi_tenant(self):
        with _fake_network(closed_ports=(443,)):
            result = scan_ports(
                "ejemplo.com", tenant_id="agencia-01", domain_id="d-42", scan_id="s-99"
            )
        self.assertEqual(result.tenant_id, "agencia-01")
        self.assertEqual(result.domain_id, "d-42")
        self.assertEqual(result.scan_id, "s-99")

    def test_el_resultado_es_serializable(self):
        with _fake_network(open_ports=(3306, 443), closed_ports=(22,)):
            result = scan_ports("ejemplo.com")

        payload = json.loads(result.to_json())
        self.assertEqual(payload["module"], "exposed_ports")
        self.assertEqual(payload["domain"], "ejemplo.com")
        self.assertIn(3306, payload["open_ports"])
        self.assertTrue(payload["host_responded"])
        for finding in payload["findings"]:
            self.assertTrue(finding["code"].startswith("PORT_"))
            self.assertIn("severity_penalty", finding)

    def test_el_lote_preserva_el_orden(self):
        with _fake_network(closed_ports=(443,)):
            results = scan_ports_batch(["uno.com", "dos.com", "tres.com"])
        self.assertEqual(
            [r.domain for r in results], ["uno.com", "dos.com", "tres.com"]
        )

    def test_lote_vacio(self):
        self.assertEqual(scan_ports_batch([]), [])

    def test_cumple_el_contrato_que_espera_el_orquestador(self):
        with _fake_network(closed_ports=(443,)):
            result = scan_ports("ejemplo.com")

        for atributo in ("status", "findings", "is_conclusive", "max_severity", "duration_ms"):
            with self.subTest(atributo=atributo):
                self.assertTrue(hasattr(result, atributo))
        self.assertIsInstance(result.to_dict(), dict)


class TestTimeBudget(unittest.TestCase):
    """El presupuesto debe cortar el escaneo, no dejarlo crecer con los puertos."""

    def test_sin_presupuesto_los_puertos_quedan_sin_sondear(self):
        # Presupuesto ya agotado al arrancar: nada se sondea, pero se declara.
        config = PortsScanConfig(total_timeout=0.0, ports=(22, 80, 3306))
        with _fake_network(closed_ports=(22, 80, 3306)):
            result = scan_ports("ejemplo.com", config=config)

        self.assertEqual(len(result.skipped_ports), 3)
        self.assertEqual(result.open_ports, [])
        self.assertIn(FindingCode.SCAN_INCOMPLETE.value, _codes(result.findings))
        # No se puede afirmar nada sobre un host que no se sondeo.
        self.assertFalse(result.is_conclusive)

    def test_el_timeout_por_puerto_se_acota_al_presupuesto(self):
        capturados = []

        def fake_create_connection(address, timeout=None, **kwargs):
            capturados.append(timeout)
            raise ConnectionRefusedError("rechazado")

        config = PortsScanConfig(
            connect_timeout=10.0, total_timeout=1.0, ports=(22,), max_workers=1
        )
        with mock.patch.object(
            socket,
            "getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
        ):
            with mock.patch.object(
                socket, "create_connection", side_effect=fake_create_connection
            ):
                scan_ports("ejemplo.com", config=config)

        self.assertEqual(len(capturados), 1)
        self.assertLessEqual(capturados[0], 1.0)

    def test_el_timeout_por_defecto_es_corto(self):
        # Requisito explicito: un firewall silencioso no debe frenar el pool.
        self.assertLessEqual(PortsScanConfig().connect_timeout, 2.0)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


class TestParsePorts(unittest.TestCase):
    def test_lista_simple(self):
        self.assertEqual(_parse_ports("22,80,443"), (22, 80, 443))

    def test_rango(self):
        self.assertEqual(_parse_ports("8000-8003"), (8000, 8001, 8002, 8003))

    def test_mezcla_y_deduplica(self):
        self.assertEqual(_parse_ports("22, 80-82, 22"), (22, 80, 81, 82))

    def test_rechaza_puertos_fuera_de_rango(self):
        for entrada in ("0", "65536", "70000"):
            with self.subTest(entrada=entrada):
                with self.assertRaises(Exception):
                    _parse_ports(entrada)


class TestCli(unittest.TestCase):
    def _run_cli(self, argv, **red):
        buffer = io.StringIO()
        with _fake_network(**red):
            with contextlib.redirect_stdout(buffer):
                code = main(argv)
        return code, buffer.getvalue()

    def test_salida_json_valida(self):
        code, salida = self._run_cli(
            ["ejemplo.com", "--ports", "22,3306", "--json"],
            open_ports=(3306,),
            closed_ports=(22,),
        )
        payload = json.loads(salida)
        self.assertEqual(len(payload), 1)
        self.assertEqual(payload[0]["open_ports"], [3306])
        self.assertEqual(code, 1)

    def test_codigo_cero_sin_exposicion(self):
        code, salida = self._run_cli(
            ["ejemplo.com", "--ports", "22,3306"], closed_ports=(22, 3306)
        )
        self.assertEqual(code, 0)
        self.assertIn("Hallazgos: ninguno", salida)

    def test_codigo_cero_con_solo_puertos_web(self):
        # 80 y 443 abiertos son lo esperado: no deben marcar el escaneo como fallido.
        code, _ = self._run_cli(
            ["ejemplo.com", "--ports", "80,443,3306"],
            open_ports=(80, 443),
            closed_ports=(3306,),
        )
        self.assertEqual(code, 0)

    def test_el_texto_lista_los_puertos_abiertos(self):
        _, salida = self._run_cli(
            ["ejemplo.com", "--ports", "3389"], open_ports=(3389,)
        )
        self.assertIn("3389", salida)
        self.assertIn("RDP", salida)


if __name__ == "__main__":
    unittest.main(verbosity=2)
