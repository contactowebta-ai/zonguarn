"""Pruebas de `scripts/seed_ui_test.py`.

Firestore y Firebase Admin se sustituyen por dobles: ninguna prueba escribe
en la nube. Lo que se verifica es la forma de la semilla (plan Agencia, CRM,
escaneo A sin Markdown y B con él) y que un destino de producción no se toca
sin un "y" explícito en consola.

Ejecutar: python -m unittest tests.test_seed_ui_test -v
"""

from __future__ import annotations

import importlib.util
import io
import json
import logging
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "seed_ui_test.py"
_spec = importlib.util.spec_from_file_location("seed_ui_test", _SCRIPT)
seed = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
sys.modules[_spec.name] = seed
_spec.loader.exec_module(seed)

logging.getLogger("zonguarn.seed").setLevel(logging.CRITICAL)


class _Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


class _Doc:
    def __init__(self, store: dict, path: str) -> None:
        self.store = store
        self.path = path

    def collection(self, name: str) -> "_Col":
        return _Col(self.store, f"{self.path}/{name}")

    def get(self) -> SimpleNamespace:
        return SimpleNamespace(exists=self.path in self.store)


class _Col:
    def __init__(self, store: dict, prefix: str) -> None:
        self.store = store
        self.prefix = prefix

    def document(self, doc_id: str) -> _Doc:
        return _Doc(self.store, f"{self.prefix}/{doc_id}")

    def list_documents(self) -> list[_Doc]:
        return [
            _Doc(self.store, path)
            for path in self.store
            if path.rpartition("/")[0] == self.prefix
        ]


class _Batch:
    def __init__(self, store: dict) -> None:
        self.store = store
        self.ops: list[tuple[str, dict, bool]] = []
        self.deletes: list[str] = []

    def set(self, ref: _Doc, data: dict, merge: bool = False) -> None:
        self.ops.append((ref.path, dict(data), merge))

    def delete(self, ref: _Doc) -> None:
        self.deletes.append(ref.path)

    def commit(self) -> None:
        for path in self.deletes:
            self.store.pop(path, None)
        for path, data, merge in self.ops:
            current = dict(self.store.get(path) or {}) if merge else {}
            current.update(data)
            self.store[path] = current


class FakeDb:
    def __init__(self, store: dict | None = None, project: str = "zonguarn-dev") -> None:
        self.store = store if store is not None else {}
        self.project = project
        self.last_batch: _Batch | None = None

    def collection(self, name: str) -> _Col:
        return _Col(self.store, name)

    def batch(self) -> _Batch:
        self.last_batch = _Batch(self.store)
        return self.last_batch


NOW = datetime(2026, 11, 2, 18, 0, tzinfo=timezone.utc)


class TestProductionGuard(unittest.TestCase):
    def test_proyecto_zonguarn_es_produccion(self):
        signal = seed.detect_production({}, project_id="zonguarn")
        self.assertIsNotNone(signal)
        self.assertIn("zonguarn", signal.reason)

    def test_proyecto_con_token_prod_es_produccion(self):
        self.assertIsNotNone(seed.detect_production({}, project_id="zonguarn-prod"))
        self.assertIsNotNone(seed.detect_production({}, project_id="zonguarn-production"))

    def test_proyecto_dev_no_es_produccion(self):
        self.assertIsNone(seed.detect_production({}, project_id="zonguarn-dev"))
        self.assertIsNone(seed.detect_production({}, project_id="demo-zonguarn"))

    def test_variable_de_entorno_marca_produccion(self):
        signal = seed.detect_production(
            {"ZONGUARN_ENV": "production"}, project_id="zonguarn-dev"
        )
        self.assertEqual(signal.reason, "ZONGUARN_ENV=production")

    def test_sin_tty_aborta(self):
        signal = seed.ProductionSignal(reason="proyecto Firebase «zonguarn»", project_id="zonguarn")
        out = io.StringIO()
        self.assertFalse(seed.confirm_production(signal, stdin=io.StringIO("y\n"), stdout=out))
        self.assertIn("no hay consola", out.getvalue())

    def test_y_confirma_y_n_cancela(self):
        signal = seed.ProductionSignal(reason="ENV=prod", project_id="zonguarn")
        self.assertTrue(
            seed.confirm_production(signal, stdin=_Tty("y\n"), stdout=io.StringIO())
        )
        self.assertFalse(
            seed.confirm_production(signal, stdin=_Tty("n\n"), stdout=io.StringIO())
        )


class TestProjectIdResolution(unittest.TestCase):
    def test_lee_json_de_cuenta_de_servicio(self):
        raw = json.dumps({"project_id": "zonguarn", "type": "service_account"})
        self.assertEqual(seed.project_id_from_environ({"FIREBASE_SERVICE_ACCOUNT_JSON": raw}), "zonguarn")

    def test_lee_archivo_de_credenciales(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
            handle.write(json.dumps({"project_id": "acme-dev"}))
            path = handle.name
        try:
            self.assertEqual(
                seed.project_id_from_environ({"GOOGLE_APPLICATION_CREDENTIALS": path}),
                "acme-dev",
            )
        finally:
            Path(path).unlink(missing_ok=True)


class TestBuildSeed(unittest.TestCase):
    def setUp(self) -> None:
        self.docs = seed.build_seed("uid-1", now=NOW)

    def test_fuerza_plan_agencia_activo(self):
        user = self.docs["users/uid-1"]
        self.assertEqual(user["plan"], "agencia")
        self.assertEqual(user["subscriptionStatus"], "active")
        self.assertEqual(user["paidAt"], NOW)

    def test_crea_dos_clientes_crm(self):
        acme = self.docs["users/uid-1/clients/seed-acme"]
        norte = self.docs["users/uid-1/clients/seed-norte"]
        self.assertEqual(acme["name"], "Acme Industrial")
        self.assertEqual(norte["company"], "Clínica Norte")

    def test_escaneo_a_tiene_hallazgos_y_no_plan_ia(self):
        scan = self.docs[f"users/uid-1/domains/{seed.SEED_DOMAIN}/scans/{seed.SCAN_A_ID}"]
        self.assertNotIn("ai_remediation_md", scan)
        summary = scan["findings_summary"]
        self.assertEqual(summary["critical"], 2)
        self.assertEqual(summary["high"], 1)
        self.assertEqual(summary["total"], 3)
        self.assertEqual(scan["scan_id"], seed.SCAN_A_ID)

    def test_escaneo_b_trae_markdown_simulado(self):
        scan = self.docs[f"users/uid-1/domains/{seed.SEED_DOMAIN}/scans/{seed.SCAN_B_ID}"]
        self.assertIn("SSL_CERT_EXPIRED", scan["ai_remediation_md"])
        self.assertIn("Plan de Acción Ejecutivo", scan["ai_remediation_md"])

    def test_escaneo_a_es_el_mas_reciente_del_dominio(self):
        domain = self.docs[f"users/uid-1/domains/{seed.SEED_DOMAIN}"]
        scan_a = self.docs[f"users/uid-1/domains/{seed.SEED_DOMAIN}/scans/{seed.SCAN_A_ID}"]
        scan_b = self.docs[f"users/uid-1/domains/{seed.SEED_DOMAIN}/scans/{seed.SCAN_B_ID}"]
        self.assertEqual(domain["lastScanId"], seed.SCAN_A_ID)
        self.assertGreater(scan_a["scanned_at"], scan_b["scanned_at"])
        self.assertEqual(domain["clientId"], seed.CLIENT_ACME_ID)

    def test_carga_inicial_copia_el_escaneo_cacheado(self):
        self.assertEqual(self.docs["escaneos/uid-1"]["scan_id"], seed.SCAN_B_ID)
        self.assertIn("ai_remediation_md", self.docs["escaneos/uid-1"])


class TestApplySeed(unittest.TestCase):
    def test_escribe_todas_las_rutas(self):
        db = FakeDb({"users/uid-1": {"email": "msp@acme.test", "plan": "free"}})
        seed.apply_seed(db, "uid-1", now=NOW)
        self.assertEqual(db.store["users/uid-1"]["plan"], "agencia")
        self.assertEqual(db.store["users/uid-1"]["email"], "msp@acme.test")
        self.assertIn(f"users/uid-1/domains/{seed.SEED_DOMAIN}/scans/{seed.SCAN_A_ID}", db.store)
        self.assertIn("users/uid-1/clients/seed-acme", db.store)


class TestMain(unittest.TestCase):
    def _run(self, argv, *, db=None, env=None, stdin=None):
        fake = db if db is not None else FakeDb()
        stdout = io.StringIO()
        with mock.patch.object(seed, "init_firebase_admin", return_value=fake), \
             redirect_stdout(stdout):
            code = seed.main(argv, environ=env or {"ZONGUARN_ENV": "dev"}, stdin=stdin, stdout=stdout)
        return code, fake, stdout.getvalue()

    def test_uid_invalido_es_error_de_uso(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            seed.build_parser().parse_args(["../nope"])

    def test_destino_de_prueba_escribe_sin_preguntar(self):
        db = FakeDb(project="zonguarn-dev")
        code, fake, out = self._run(["uid-demo"], db=db)
        self.assertEqual(code, 0)
        self.assertEqual(fake.store["users/uid-demo"]["plan"], "agencia")
        self.assertIn("Escritura confirmada", out)

    def test_dry_run_no_escribe(self):
        db = FakeDb()
        code, fake, out = self._run(["uid-1", "--dry-run"], db=db)
        self.assertEqual(code, 0)
        self.assertEqual(fake.store, {})
        self.assertIn("[DRY-RUN]", out)

    def test_produccion_sin_confirmacion_no_escribe(self):
        db = FakeDb(project="zonguarn")
        code, fake, out = self._run(
            ["uid-1"], db=db, env={"ZONGUARN_ENV": "production"}, stdin=io.StringIO("y\n")
        )
        self.assertEqual(code, 1)
        self.assertEqual(fake.store, {})
        self.assertIn("Abortado", out)

    def test_produccion_con_y_escribe(self):
        db = FakeDb(project="zonguarn")
        code, fake, _out = self._run(
            ["uid-1"],
            db=db,
            env={"ZONGUARN_ENV": "production"},
            stdin=_Tty("y\n"),
        )
        self.assertEqual(code, 0)
        self.assertEqual(fake.store["users/uid-1"]["plan"], "agencia")

    def test_firebase_caido_es_2(self):
        stdout = io.StringIO()
        with mock.patch.object(
            seed, "init_firebase_admin", side_effect=RuntimeError("ADC missing")
        ), redirect_stdout(stdout):
            code = seed.main(
                ["uid-1"], environ={"ZONGUARN_ENV": "dev"}, stdin=io.StringIO(), stdout=stdout
            )
        self.assertEqual(code, 2)


class TestClean(unittest.TestCase):
    """`--clean` borra la semilla y nada más."""

    AJENOS = {
        "users/uid-1/clients/cliente-real": {"name": "Real"},
        "users/uid-1/clients/seed-otro": {"name": "Creado por el usuario"},
        "users/uid-1/domains/real.com": {"clientId": "cliente-real"},
        "users/uid-1/domains/real.com/scans/s1": {"scan_id": "s1"},
        "users/uid-2/clients/seed-acme": {"name": "Semilla de otra cuenta"},
        f"users/uid-2/domains/{seed.SEED_DOMAIN}": {"domain": seed.SEED_DOMAIN},
    }

    def setUp(self) -> None:
        self.db = FakeDb({path: dict(data) for path, data in self.AJENOS.items()})
        seed.apply_seed(self.db, "uid-1", now=NOW)
        # Re-escaneo hecho desde el panel sobre el dominio de prueba.
        self.db.store[f"users/uid-1/domains/{seed.SEED_DOMAIN}/scans/manual"] = {"scan_id": "x"}

    def _run(self, *flags, env=None, stdin=None):
        out = io.StringIO()
        with mock.patch.object(seed, "init_firebase_admin", return_value=self.db), \
             redirect_stdout(out):
            code = seed.main(
                ["uid-1", "--clean", *flags],
                environ=env or {"ZONGUARN_ENV": "dev"},
                stdin=stdin,
                stdout=out,
            )
        return code, out.getvalue()

    def test_elimina_solo_la_semilla(self):
        user = dict(self.db.store["users/uid-1"])
        ultimo = dict(self.db.store["escaneos/uid-1"])
        code, _out = self._run()
        self.assertEqual(code, 0)
        self.assertEqual(
            self.db.store,
            {**self.AJENOS, "users/uid-1": user, "escaneos/uid-1": ultimo},
        )

    def test_borra_scans_huerfanos_sin_documento_de_dominio(self):
        del self.db.store[f"users/uid-1/domains/{seed.SEED_DOMAIN}"]
        self._run()
        self.assertFalse(
            [p for p in self.db.store if p.startswith(f"users/uid-1/domains/{seed.SEED_DOMAIN}")]
        )

    def test_repetir_la_limpieza_no_falla(self):
        self._run()
        code, out = self._run()
        self.assertEqual(code, 0)
        self.assertIn("No hay documentos de prueba", out)

    def test_dry_run_lista_y_no_elimina(self):
        antes = dict(self.db.store)
        code, out = self._run("--dry-run")
        self.assertEqual(code, 0)
        self.assertEqual(self.db.store, antes)
        self.assertIn("users/uid-1/clients/seed-acme", out)

    def test_produccion_sin_confirmar_no_elimina(self):
        antes = dict(self.db.store)
        code, out = self._run(env={"ZONGUARN_ENV": "production"}, stdin=_Tty("n\n"))
        self.assertEqual(code, 1)
        self.assertEqual(self.db.store, antes)
        self.assertIn("eliminará datos de prueba", out)

    def test_reparte_en_lotes(self):
        with mock.patch.object(seed, "DELETE_BATCH_SIZE", 2), \
             mock.patch.object(self.db, "batch", wraps=self.db.batch) as batch:
            self._run()
        self.assertEqual(batch.call_count, 3)  # 3 scans + dominio + 2 clientes
        self.assertNotIn("users/uid-1/clients/seed-norte", self.db.store)


if __name__ == "__main__":
    unittest.main(verbosity=2)
