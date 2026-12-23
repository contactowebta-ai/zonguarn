"""Pruebas del worker de monitoreo semanal y de las alertas por correo.

Todo lo externo está aislado con `unittest.mock`:

- Firestore: un doble en memoria de solo lectura. Cualquier intento de
  escritura directa falla la prueba; las escrituras legítimas pasan por
  `record_scan`, que se sustituye por un mock.
- Motor de escaneo: `scan_domain` devuelve reportes fabricados.
- SMTP: `smtplib.SMTP` / `SMTP_SSL` se sustituyen; nunca se abre un socket.

Ejecutar desde la raíz: python -m unittest tests.test_weekly_monitoring -v
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import email_alerts  # noqa: E402
from email_alerts import (  # noqa: E402
    AlertFinding,
    EmailConfigError,
    RegressionAlert,
    SmtpSettings,
    render_alert_html,
    render_alert_text,
    send_alert,
)

# El script no es un paquete importable: se carga por ruta y se registra en
# sys.modules antes de ejecutarlo para que `dataclass` resuelva sus anotaciones.
_SCRIPT = ROOT / "scripts" / "run_weekly_monitoring.py"
_spec = importlib.util.spec_from_file_location("run_weekly_monitoring", _SCRIPT)
monitor = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
sys.modules[_spec.name] = monitor
_spec.loader.exec_module(monitor)

NOW = datetime(2026, 10, 25, 12, 0, tzinfo=timezone.utc)
SMTP_ENV = {
    "ZONGUARN_SMTP_SERVER": "smtp.zonguarn.test",
    "ZONGUARN_SMTP_PORT": "587",
    "ZONGUARN_SMTP_USER": "alertas@zonguarn.test",
    "ZONGUARN_SMTP_PASSWORD": "s3cr3t",
}
SETTINGS = SmtpSettings.from_env(SMTP_ENV)


# ---------------------------------------------------------------------------
# Dobles
# ---------------------------------------------------------------------------


class _WriteForbidden(AssertionError):
    pass


class _Snap:
    def __init__(self, doc_id: str, data: dict) -> None:
        self.id = doc_id
        self._data = data

    def to_dict(self) -> dict:
        return dict(self._data)


class _ReadOnly:
    """Cualquier método de escritura de Firestore hace fallar la prueba."""

    def _forbidden(self, *args, **kwargs):
        raise _WriteForbidden("escritura directa en Firestore")

    set = update = delete = add = create = _forbidden


class _DomainsRef(_ReadOnly):
    def __init__(self, domains: dict[str, dict]) -> None:
        self._domains = domains

    def stream(self):
        return iter([_Snap(doc_id, data) for doc_id, data in self._domains.items()])

    def document(self, doc_id: str):
        raise _WriteForbidden("el worker no debe tocar documentos de dominio directamente")


class _UserDoc(_ReadOnly):
    def __init__(self, domains: dict[str, dict]) -> None:
        self._domains = domains

    def collection(self, name: str) -> _DomainsRef:
        assert name == "domains"
        return _DomainsRef(self._domains)


class _UsersQuery:
    def __init__(self, users: dict[str, dict], field: str, op: str, value) -> None:
        assert (field, op) == ("plan", "in")
        self._matches = [
            _Snap(uid, data) for uid, data in users.items() if data.get("plan") in value
        ]
        self.value = value

    def stream(self):
        return iter(self._matches)


class _Users(_ReadOnly):
    def __init__(self, db: "FakeDb") -> None:
        self._db = db

    def where(self, field: str, op: str, value) -> _UsersQuery:
        self._db.queries.append((field, op, list(value)))
        return _UsersQuery(self._db.users, field, op, value)

    def document(self, uid: str) -> _UserDoc:
        return _UserDoc(self._db.domains.get(uid, {}))


class FakeDb:
    def __init__(self, users: dict[str, dict], domains: dict[str, dict[str, dict]]) -> None:
        self.users = users
        self.domains = domains
        self.queries: list = []

    def collection(self, name: str) -> _Users:
        assert name == "users"
        return _Users(self)

    def batch(self):
        raise _WriteForbidden("batch")

    def transaction(self):
        raise _WriteForbidden("transaction")


class FakeReport:
    def __init__(self, data: dict) -> None:
        self._data = data

    def to_dict(self) -> dict:
        return dict(self._data)


BUSINESS = {"plan": "business", "subscriptionStatus": "active", "email": "owner@acme.com"}
AGENCIA = {"plan": "agencia", "subscriptionStatus": "trialing", "email": "msp@agencia.com"}


def _domain(name: str, *, days_ago: float = 8, created_days_ago: float = 60) -> dict:
    return {
        "domain": name,
        "scanCount": 3,
        "lastScanAt": NOW - timedelta(days=days_ago),
        "createdAt": NOW - timedelta(days=created_days_ago),
    }


def _scan(score, *findings, complete=True, module_status=None, domain="acme.com") -> dict:
    """Escaneo en la forma del historial. `findings`: (code, severity[, module])."""
    data = {
        "domain": domain,
        "scanned_at": "2026-10-18T12:00:00+00:00",
        "security_score": score,
        "coverage": {
            "modules_total": 4,
            "modules_conclusive": 4 if complete else 3,
            "is_complete": complete,
        },
        "findings": [
            {
                "module": item[2] if len(item) > 2 else "security_headers",
                "code": item[0],
                "severity": item[1],
                "title": f"Titulo de {item[0]}",
            }
            for item in findings
        ],
    }
    if module_status is not None:
        data["module_status"] = module_status
    return data


def _fresh(score, *findings, complete=True, modules=None) -> dict:
    """Reporte recién salido del motor: trae `modules` con `is_conclusive`."""
    data = _scan(score, *findings, complete=complete)
    data["scanned_at"] = NOW.isoformat()
    data["modules"] = modules or {
        name: {"status": "completed", "is_conclusive": True}
        for name in ("ssl_tls", "security_headers", "ports", "subdomains")
    }
    return data


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


class TestArguments(unittest.TestCase):
    def test_valores_por_defecto(self):
        args = monitor.build_parser().parse_args([])
        self.assertFalse(args.dry_run)
        self.assertEqual(args.interval_days, 7)

    def test_acepta_dry_run_e_intervalo(self):
        args = monitor.build_parser().parse_args(["--dry-run", "--interval-days", "3"])
        self.assertTrue(args.dry_run)
        self.assertEqual(args.interval_days, 3)

    def test_intervalo_invalido(self):
        for raw in ("0", "-2", "siete"):
            with self.subTest(raw=raw), mock.patch("sys.stderr"):
                with self.assertRaises(SystemExit):
                    monitor.build_parser().parse_args(["--interval-days", raw])

    def test_firebase_no_disponible_sale_con_2(self):
        with mock.patch.object(
            monitor, "init_firebase_admin", side_effect=RuntimeError("ADC missing")
        ), self.assertLogs("zonguarn.monitoring", level="ERROR"):
            self.assertEqual(monitor.main([]), 2)


# ---------------------------------------------------------------------------
# Antigüedad de lastScanAt
# ---------------------------------------------------------------------------


class TestIsDue(unittest.TestCase):
    def _due(self, last, days=7):
        return monitor.is_due({"lastScanAt": last}, now=NOW, interval_days=days)

    def test_igual_al_intervalo_es_vencido(self):
        self.assertTrue(self._due(NOW - timedelta(days=7)))

    def test_menor_al_intervalo_no_vence(self):
        self.assertFalse(self._due(NOW - timedelta(days=6, hours=23, minutes=59)))

    def test_respeta_interval_days(self):
        self.assertTrue(self._due(NOW - timedelta(days=3), days=3))
        self.assertFalse(self._due(NOW - timedelta(days=3), days=4))

    def test_sin_fecha_se_escanea(self):
        self.assertTrue(monitor.is_due({}, now=NOW, interval_days=7))
        self.assertTrue(self._due("no-es-fecha"))

    def test_naive_e_iso_se_tratan_como_utc(self):
        self.assertTrue(self._due((NOW - timedelta(days=8)).replace(tzinfo=None)))
        self.assertFalse(self._due("2026-10-24T12:00:00Z"))


# ---------------------------------------------------------------------------
# Detección de regresiones
# ---------------------------------------------------------------------------


class TestDetectRegression(unittest.TestCase):
    def _detect(self, previous, current):
        return monitor.detect_regression("acme.com", previous, current)

    def test_caida_de_5_puntos_alerta(self):
        alert = self._detect(_scan(80), _fresh(75))
        self.assertIsNotNone(alert)
        self.assertTrue(alert.score_dropped)
        self.assertEqual(alert.score_delta, -5)
        self.assertEqual(alert.new_findings, ())

    def test_caida_de_4_puntos_no_alerta(self):
        self.assertIsNone(self._detect(_scan(80), _fresh(76)))

    def test_subida_no_alerta(self):
        self.assertIsNone(self._detect(_scan(60), _fresh(90)))

    def test_nuevo_critical_o_high_alerta(self):
        for severity in ("critical", "high", "HIGH"):
            with self.subTest(severity=severity):
                alert = self._detect(
                    _scan(80, ("HDR_CSP_MISSING", "medium")),
                    _fresh(80, ("HDR_CSP_MISSING", "medium"), ("SSL_CERT_EXPIRED", severity, "ssl_tls")),
                )
                self.assertIsNotNone(alert)
                self.assertFalse(alert.score_dropped)
                self.assertEqual([f.code for f in alert.new_findings], ["SSL_CERT_EXPIRED"])
                self.assertEqual(alert.new_findings[0].severity, severity.lower())

    def test_nuevos_medium_low_info_no_alertan(self):
        current = _fresh(80, ("A", "medium"), ("B", "low"), ("C", "info"))
        self.assertIsNone(self._detect(_scan(80), current))

    def test_hallazgo_ya_presente_no_es_nuevo(self):
        previous = _scan(70, ("PORT_RDP_OPEN", "critical", "ports"))
        self.assertIsNone(self._detect(previous, _fresh(70, ("PORT_RDP_OPEN", "critical", "ports"))))

    def test_codigo_repetido_se_lista_una_vez(self):
        current = _fresh(80, ("SUB_TAKEOVER", "high", "subdomains"), ("SUB_TAKEOVER", "high", "subdomains"))
        alert = self._detect(_scan(80), current)
        self.assertEqual(len(alert.new_findings), 1)

    def test_sin_escaneo_previo_no_hay_linea_base(self):
        self.assertIsNone(self._detect(None, _fresh(10, ("SSL_CERT_EXPIRED", "critical", "ssl_tls"))))

    def test_ambas_condiciones_a_la_vez(self):
        alert = self._detect(_scan(90), _fresh(60, ("SSL_CERT_EXPIRED", "critical", "ssl_tls")))
        self.assertTrue(alert.score_dropped)
        self.assertEqual(len(alert.new_findings), 1)

    def test_modulo_no_concluyente_antes_no_genera_nuevos(self):
        # La semana pasada subdomains falló: sus hallazgos de hoy no son "nuevos".
        previous = _scan(
            80,
            complete=False,
            module_status={
                "ssl_tls": {"is_conclusive": True},
                "security_headers": {"is_conclusive": True},
                "ports": {"is_conclusive": True},
                "subdomains": {"is_conclusive": False},
            },
        )
        current = _fresh(
            80,
            ("SUB_TAKEOVER", "high", "subdomains"),
            ("PORT_RDP_OPEN", "critical", "ports"),
        )
        alert = self._detect(previous, current)
        self.assertEqual([f.code for f in alert.new_findings], ["PORT_RDP_OPEN"])

    def test_escaneo_previo_parcial_sin_detalle_no_genera_nuevos(self):
        previous = _scan(80, complete=False)
        self.assertIsNone(self._detect(previous, _fresh(80, ("SSL_CERT_EXPIRED", "critical", "ssl_tls"))))

    def test_score_con_cobertura_distinta_no_se_compara(self):
        # Ahora mide un módulo más que antes: la caída no es una regresión probada.
        self.assertIsNone(self._detect(_scan(90, complete=False), _fresh(70)))

    def test_score_con_mismos_modulos_parciales_se_compara(self):
        status = {
            "ssl_tls": {"is_conclusive": True},
            "security_headers": {"is_conclusive": True},
            "ports": {"is_conclusive": True},
            "subdomains": {"is_conclusive": False},
        }
        current = _fresh(70, complete=False, modules=status)
        alert = self._detect(_scan(90, complete=False, module_status=status), current)
        self.assertTrue(alert.score_dropped)

    def test_score_no_disponible_no_se_compara(self):
        self.assertIsNone(self._detect(_scan(None), _fresh(40)))
        self.assertIsNone(self._detect(_scan(90), _fresh(None)))

    def test_admite_finding_code_como_clave(self):
        previous = _scan(80)
        current = _fresh(80)
        current["findings"] = [{"finding_code": "SSL_CERT_EXPIRED", "severity": "critical", "module": "ssl_tls"}]
        alert = self._detect(previous, current)
        self.assertEqual(alert.new_findings[0].title, "SSL_CERT_EXPIRED")


# ---------------------------------------------------------------------------
# Selección de usuarios y dominios
# ---------------------------------------------------------------------------


class TestSelection(unittest.TestCase):
    def test_solo_business_y_agencia_con_suscripcion_vigente(self):
        db = FakeDb(
            users={
                "u-business": BUSINESS,
                "u-agencia": AGENCIA,
                "u-cancelado": {"plan": "business", "subscriptionStatus": "canceled"},
                "u-past-due": {"plan": "agencia", "subscriptionStatus": "past_due"},
                "u-starter": {"plan": "starter", "paidAt": "2026-01-01"},
                "u-free": {"plan": "free"},
            },
            domains={},
        )
        with self.assertLogs("zonguarn.monitoring", level="INFO"):
            uids = [uid for uid, _ in monitor.iter_monitored_users(db)]
        self.assertEqual(sorted(uids), ["u-agencia", "u-business"])
        # El filtro grueso se hace en la consulta; el fino, con plan_grants_access.
        self.assertEqual(db.queries, [("plan", "in", ["agencia", "business"])])

    def test_cuota_business_monitorea_solo_el_mas_antiguo(self):
        db = FakeDb(
            users={},
            domains={
                "u1": {
                    "nuevo.com": _domain("nuevo.com", created_days_ago=1),
                    "viejo.com": _domain("viejo.com", created_days_ago=300),
                    "medio.com": _domain("medio.com", created_days_ago=30),
                }
            },
        )
        selected, skipped = monitor.select_domains(db, "u1", "business")
        self.assertEqual([name for name, _ in selected], ["viejo.com"])
        self.assertEqual(skipped, 2)

    def test_cuota_agencia_admite_25(self):
        domains = {f"d{i:02d}.com": _domain(f"d{i:02d}.com", created_days_ago=100 - i) for i in range(27)}
        selected, skipped = monitor.select_domains(FakeDb({}, {"u1": domains}), "u1", "agencia")
        self.assertEqual(len(selected), 25)
        self.assertEqual(skipped, 2)
        self.assertEqual(selected[0][0], "d00.com")


# ---------------------------------------------------------------------------
# Ejecución completa
# ---------------------------------------------------------------------------


class _RunCase(unittest.TestCase):
    def setUp(self) -> None:
        self.latest = self._patch(monitor, "get_latest_scan", return_value=_scan(80))
        self.record = self._patch(monitor, "record_scan")
        self.from_env = self._patch(monitor.SmtpSettings, "from_env", return_value=SETTINGS)
        self.scanner = mock.Mock(return_value=FakeReport(_fresh(80)))
        self.notifier = mock.Mock()

    def _patch(self, target, name, **kwargs):
        patcher = mock.patch.object(target, name, **kwargs)
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked

    def _run(self, db, *, dry_run=False, interval_days=7):
        with self.assertLogs("zonguarn.monitoring", level="INFO") as logs:
            summary = monitor.MonitoringRun(
                db,
                interval_days=interval_days,
                dry_run=dry_run,
                now=NOW,
                scanner=self.scanner,
                notifier=self.notifier,
            ).run()
        return summary, logs.output


class TestMonitoringRun(_RunCase):
    def test_escanea_y_registra_como_scheduler(self):
        db = FakeDb({"u1": BUSINESS}, {"u1": {"acme.com": _domain("acme.com", days_ago=7)}})
        summary, _ = self._run(db)

        self.scanner.assert_called_once_with("acme.com", tenant_id="u1", domain_id="acme.com")
        self.record.assert_called_once()
        args, kwargs = self.record.call_args
        self.assertEqual(args[:2], ("u1", "acme.com"))
        self.assertEqual(args[2]["security_score"], 80)
        self.assertEqual(kwargs, {"recorded_by": "scheduler"})
        self.assertEqual((summary.scans, summary.recorded, summary.errors), (1, 1, 0))
        self.notifier.assert_not_called()

    def test_lee_el_anterior_antes_de_registrar_el_nuevo(self):
        order = mock.Mock()
        order.attach_mock(self.latest, "get_latest_scan")
        order.attach_mock(self.record, "record_scan")
        db = FakeDb({"u1": BUSINESS}, {"u1": {"acme.com": _domain("acme.com")}})
        self._run(db)
        self.assertEqual(
            [call[0] for call in order.mock_calls],
            ["get_latest_scan", "record_scan"],
        )

    def test_dominio_reciente_no_se_escanea(self):
        db = FakeDb({"u1": BUSINESS}, {"u1": {"acme.com": _domain("acme.com", days_ago=2)}})
        summary, _ = self._run(db)
        self.scanner.assert_not_called()
        self.record.assert_not_called()
        self.latest.assert_not_called()
        self.assertEqual((summary.domains_checked, summary.scans), (1, 0))

    def test_interval_days_personalizado(self):
        db = FakeDb({"u1": BUSINESS}, {"u1": {"acme.com": _domain("acme.com", days_ago=2)}})
        self._run(db, interval_days=2)
        self.scanner.assert_called_once()

    def test_regresion_envia_alerta_al_titular(self):
        self.scanner.return_value = FakeReport(_fresh(60, ("SSL_CERT_EXPIRED", "critical", "ssl_tls")))
        db = FakeDb({"u1": BUSINESS}, {"u1": {"acme.com": _domain("acme.com")}})
        summary, _ = self._run(db)

        self.notifier.assert_called_once()
        alert, recipient = self.notifier.call_args.args
        self.assertEqual(recipient, "owner@acme.com")
        self.assertEqual(self.notifier.call_args.kwargs, {"settings": SETTINGS})
        self.assertEqual((alert.previous_score, alert.current_score), (80, 60))
        self.assertEqual((summary.regressions, summary.alerts_sent), (1, 1))

    def test_sin_regresion_no_hay_correo(self):
        self.scanner.return_value = FakeReport(_fresh(78))
        db = FakeDb({"u1": BUSINESS}, {"u1": {"acme.com": _domain("acme.com")}})
        self._run(db)
        self.notifier.assert_not_called()

    def test_respeta_la_cuota_del_plan(self):
        db = FakeDb(
            {"u1": BUSINESS},
            {
                "u1": {
                    "viejo.com": _domain("viejo.com", created_days_ago=300),
                    "nuevo.com": _domain("nuevo.com", created_days_ago=5),
                }
            },
        )
        summary, logs = self._run(db)
        self.scanner.assert_called_once()
        self.assertEqual(self.scanner.call_args.args[0], "viejo.com")
        self.assertEqual(summary.domains_over_quota, 1)
        self.assertTrue(any("excede la cuota" in line for line in logs))

    def test_usuarios_sin_suscripcion_no_se_escanean(self):
        db = FakeDb(
            {"u1": {"plan": "business", "subscriptionStatus": "canceled"}},
            {"u1": {"acme.com": _domain("acme.com")}},
        )
        summary, _ = self._run(db)
        self.scanner.assert_not_called()
        self.assertEqual(summary.users, 0)

    def test_un_dominio_que_falla_no_detiene_los_demas(self):
        self.scanner.side_effect = [
            RuntimeError("motor caido"),
            FakeReport(_fresh(80)),
        ]
        db = FakeDb(
            {"u1": AGENCIA},
            {
                "u1": {
                    "falla.com": _domain("falla.com", created_days_ago=10),
                    "bien.com": _domain("bien.com", created_days_ago=5),
                }
            },
        )
        summary, _ = self._run(db)
        self.assertEqual(self.scanner.call_count, 2)
        self.record.assert_called_once()
        self.assertEqual(self.record.call_args.args[1], "bien.com")
        self.assertEqual(summary.errors, 1)

    def test_fallo_al_registrar_no_impide_la_alerta(self):
        self.record.side_effect = RuntimeError("deadline")
        self.scanner.return_value = FakeReport(_fresh(50))
        db = FakeDb({"u1": BUSINESS}, {"u1": {"acme.com": _domain("acme.com")}})
        summary, _ = self._run(db)
        self.notifier.assert_called_once()
        self.assertEqual((summary.recorded, summary.errors, summary.alerts_sent), (0, 1, 1))

    def test_fallo_leyendo_el_anterior_no_alerta_ni_detiene(self):
        self.latest.side_effect = RuntimeError("deadline")
        self.scanner.return_value = FakeReport(_fresh(10))
        db = FakeDb({"u1": BUSINESS}, {"u1": {"acme.com": _domain("acme.com")}})
        summary, _ = self._run(db)
        self.record.assert_called_once()
        self.notifier.assert_not_called()
        self.assertEqual(summary.errors, 0)

    def test_fallo_smtp_se_cuenta_y_continua(self):
        self.notifier.side_effect = OSError("connection refused")
        self.scanner.return_value = FakeReport(_fresh(50))
        db = FakeDb(
            {"u1": BUSINESS, "u2": AGENCIA},
            {"u1": {"a.com": _domain("a.com")}, "u2": {"b.com": _domain("b.com")}},
        )
        summary, _ = self._run(db)
        self.assertEqual(self.notifier.call_count, 2)
        self.assertEqual((summary.alerts_sent, summary.errors, summary.recorded), (0, 2, 2))

    def test_smtp_sin_configurar_se_reporta_una_vez(self):
        self.from_env.side_effect = EmailConfigError("Faltan variables SMTP")
        self.scanner.return_value = FakeReport(_fresh(50))
        db = FakeDb({"u1": AGENCIA}, {"u1": {"a.com": _domain("a.com"), "b.com": _domain("b.com")}})
        summary, logs = self._run(db)
        self.notifier.assert_not_called()
        self.from_env.assert_called_once()
        self.assertEqual(summary.recorded, 2)
        self.assertEqual(sum("Alertas por correo deshabilitadas" in line for line in logs), 1)

    def test_perfil_sin_email_no_envia(self):
        self.scanner.return_value = FakeReport(_fresh(50))
        db = FakeDb({"u1": {**BUSINESS, "email": ""}}, {"u1": {"a.com": _domain("a.com")}})
        self._run(db)
        self.notifier.assert_not_called()


class TestDryRun(_RunCase):
    def _db(self):
        return FakeDb(
            {"u1": BUSINESS},
            {"u1": {"acme.com": _domain("acme.com")}},
        )

    def test_no_escanea_no_escribe_ni_envia_solo_registra_logs(self):
        summary, logs = self._run(self._db(), dry_run=True)

        self.scanner.assert_not_called()
        self.latest.assert_not_called()
        self.record.assert_not_called()
        self.notifier.assert_not_called()
        self.from_env.assert_not_called()
        self.assertEqual((summary.scans, summary.recorded, summary.alerts_sent), (1, 0, 0))
        dry = [line for line in logs if "[DRY-RUN]" in line]
        self.assertTrue(any("acme.com: se re-escanearía" in line for line in dry))

    def test_dominio_reciente_tampoco_aparece_en_dry_run(self):
        db = FakeDb({"u1": BUSINESS}, {"u1": {"acme.com": _domain("acme.com", days_ago=1)}})
        summary, logs = self._run(db, dry_run=True)
        self.assertEqual(summary.scans, 0)
        self.assertFalse(any("se re-escanearía" in line for line in logs))

    def test_cli_dry_run_sin_red_firestore_ni_smtp(self):
        # De punta a punta por main(): el Firestore falso revienta ante
        # cualquier escritura, el motor no se invoca y SMTP no se instancia.
        db = self._db()
        scanner = mock.Mock(side_effect=AssertionError("dry-run no debe escanear"))
        with mock.patch.object(monitor, "init_firebase_admin", return_value=db), \
             mock.patch.object(monitor, "scan_domain", scanner), \
             mock.patch.dict("os.environ", SMTP_ENV), \
             mock.patch.object(email_alerts.smtplib, "SMTP") as smtp, \
             mock.patch.object(email_alerts.smtplib, "SMTP_SSL") as smtp_ssl, \
             mock.patch.object(monitor.logging, "basicConfig"), \
             self.assertLogs("zonguarn.monitoring", level="INFO") as logs:
            code = monitor.main(["--dry-run"])

        self.assertEqual(code, 0)
        scanner.assert_not_called()
        self.latest.assert_not_called()
        self.record.assert_not_called()
        smtp.assert_not_called()
        smtp_ssl.assert_not_called()
        self.assertTrue(any("[DRY-RUN]" in line and "Firestore" in line for line in logs.output))
        self.assertTrue(any("se re-escanearía" in line for line in logs.output))

    def test_cli_real_usa_record_scan_y_smtp(self):
        # Contraprueba: sin --dry-run, las mismas condiciones sí escriben y envían.
        db = self._db()
        scanner = mock.Mock(
            return_value=FakeReport(_fresh(40, ("SSL_CERT_EXPIRED", "critical", "ssl_tls")))
        )
        self.from_env.side_effect = None
        with mock.patch.object(monitor, "init_firebase_admin", return_value=db), \
             mock.patch.object(monitor, "scan_domain", scanner), \
             mock.patch.object(email_alerts.smtplib, "SMTP") as smtp, \
             mock.patch.object(monitor.logging, "basicConfig"), \
             self.assertLogs("zonguarn.monitoring", level="INFO"):
            code = monitor.main([])

        self.assertEqual(code, 0)
        self.record.assert_called_once()
        self.assertEqual(self.record.call_args.kwargs, {"recorded_by": "scheduler"})
        smtp.return_value.__enter__.return_value.send_message.assert_called_once()

    def test_errores_dan_codigo_de_salida_1(self):
        scanner = mock.Mock(side_effect=RuntimeError("motor caido"))
        with mock.patch.object(monitor, "init_firebase_admin", return_value=self._db()), \
             mock.patch.object(monitor, "scan_domain", scanner), \
             mock.patch.object(monitor.logging, "basicConfig"), \
             self.assertLogs("zonguarn.monitoring", level="INFO"):
            self.assertEqual(monitor.main([]), 1)


# ---------------------------------------------------------------------------
# Correo
# ---------------------------------------------------------------------------


def _alert(**overrides) -> RegressionAlert:
    data = dict(
        domain="acme.com",
        previous_score=72,
        current_score=64,
        score_dropped=True,
        new_findings=(
            AlertFinding("SSL_CERT_EXPIRED", "critical", "Certificado expirado", "ssl_tls"),
            AlertFinding("PORT_RDP_OPEN", "high", "Escritorio remoto expuesto", "ports"),
        ),
    )
    data.update(overrides)
    return RegressionAlert(**data)


class TestSmtpSettings(unittest.TestCase):
    def test_lee_las_variables_de_entorno(self):
        settings = SmtpSettings.from_env(SMTP_ENV)
        self.assertEqual(
            (settings.server, settings.port, settings.user, settings.sender),
            ("smtp.zonguarn.test", 587, "alertas@zonguarn.test", "alertas@zonguarn.test"),
        )
        self.assertNotIn("s3cr3t", repr(settings))

    def test_puerto_por_defecto_587(self):
        env = {k: v for k, v in SMTP_ENV.items() if k != "ZONGUARN_SMTP_PORT"}
        self.assertEqual(SmtpSettings.from_env(env).port, 587)

    def test_remitente_opcional(self):
        env = {**SMTP_ENV, "ZONGUARN_SMTP_FROM": "Zonguarn <no-reply@zonguarn.test>"}
        self.assertEqual(SmtpSettings.from_env(env).sender, "Zonguarn <no-reply@zonguarn.test>")

    def test_faltan_variables(self):
        for missing in ("ZONGUARN_SMTP_SERVER", "ZONGUARN_SMTP_USER", "ZONGUARN_SMTP_PASSWORD"):
            with self.subTest(missing=missing):
                env = {k: v for k, v in SMTP_ENV.items() if k != missing}
                with self.assertRaisesRegex(EmailConfigError, missing):
                    SmtpSettings.from_env(env)

    def test_puerto_invalido(self):
        for port in ("smtp", "0", "70000"):
            with self.subTest(port=port):
                with self.assertRaises(EmailConfigError):
                    SmtpSettings.from_env({**SMTP_ENV, "ZONGUARN_SMTP_PORT": port})


class TestAlertBody(unittest.TestCase):
    def test_html_incluye_dominio_variacion_y_vinetas(self):
        body = render_alert_html(_alert())
        self.assertIn("acme.com", body)
        self.assertIn(">72<", body)
        self.assertIn(">64<", body)
        self.assertIn("−8 puntos", body)
        self.assertEqual(body.count("<li"), 2)
        self.assertIn("Certificado expirado", body)
        self.assertIn("SSL_CERT_EXPIRED", body)
        self.assertIn("CRÍTICO", body)
        self.assertIn("ALTO", body)

    def test_html_escapa_contenido(self):
        alert = _alert(
            domain="acme.com<script>",
            new_findings=(AlertFinding("X", "high", '<img src=x onerror="alert(1)">'),),
        )
        body = render_alert_html(alert)
        self.assertNotIn("<script>", body)
        self.assertNotIn("<img", body)
        self.assertIn("&lt;img", body)

    def test_solo_caida_de_score(self):
        body = render_alert_html(_alert(new_findings=()))
        self.assertNotIn("<li", body)
        self.assertIn("No aparecieron hallazgos", body)

    def test_texto_plano(self):
        text = render_alert_text(_alert())
        self.assertIn("72 -> 64 (−8 puntos)", text)
        self.assertIn("- [CRÍTICO] Certificado expirado (SSL_CERT_EXPIRED)", text)

    def test_sin_score_comparable(self):
        self.assertIn("sin comparación", render_alert_text(_alert(previous_score=None)))


class TestSendAlert(unittest.TestCase):
    def test_starttls_antes_de_autenticar(self):
        with mock.patch.object(email_alerts.smtplib, "SMTP") as smtp_cls, \
             mock.patch.object(email_alerts.smtplib, "SMTP_SSL") as ssl_cls:
            send_alert(_alert(), "owner@acme.com", settings=SETTINGS)

        smtp_cls.assert_called_once_with("smtp.zonguarn.test", 587, timeout=email_alerts.SMTP_TIMEOUT_SECONDS)
        ssl_cls.assert_not_called()
        client = smtp_cls.return_value.__enter__.return_value
        names = [call[0] for call in client.method_calls]
        self.assertLess(names.index("starttls"), names.index("login"))
        client.login.assert_called_once_with("alertas@zonguarn.test", "s3cr3t")

        message = client.send_message.call_args.args[0]
        self.assertIsInstance(message, EmailMessage)
        self.assertEqual(message["To"], "owner@acme.com")
        self.assertEqual(message["From"], "alertas@zonguarn.test")
        self.assertIn("acme.com", message["Subject"])
        html_part = message.get_body(preferencelist=("html",))
        self.assertIn("SSL_CERT_EXPIRED", html_part.get_content())
        self.assertIsNotNone(message.get_body(preferencelist=("plain",)))

    def test_puerto_465_usa_tls_implicito(self):
        settings = SmtpSettings.from_env({**SMTP_ENV, "ZONGUARN_SMTP_PORT": "465"})
        with mock.patch.object(email_alerts.smtplib, "SMTP") as smtp_cls, \
             mock.patch.object(email_alerts.smtplib, "SMTP_SSL") as ssl_cls:
            send_alert(_alert(), "owner@acme.com", settings=settings)
        smtp_cls.assert_not_called()
        self.assertEqual(ssl_cls.call_args.args, ("smtp.zonguarn.test", 465))
        self.assertIn("context", ssl_cls.call_args.kwargs)
        ssl_cls.return_value.__enter__.return_value.send_message.assert_called_once()

    def test_lee_la_configuracion_del_entorno(self):
        with mock.patch.dict("os.environ", SMTP_ENV), \
             mock.patch.object(email_alerts.smtplib, "SMTP") as smtp_cls:
            send_alert(_alert(), "owner@acme.com")
        smtp_cls.assert_called_once()

    def test_destinatario_invalido_no_conecta(self):
        with mock.patch.object(email_alerts.smtplib, "SMTP") as smtp_cls:
            for recipient in ("", "sin-arroba", "a@b.com\r\nBcc: x@y.com"):
                with self.subTest(recipient=recipient):
                    with self.assertRaises(ValueError):
                        send_alert(_alert(), recipient, settings=SETTINGS)
        smtp_cls.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
