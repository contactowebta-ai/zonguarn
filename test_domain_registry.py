"""Pruebas de `domain_registry.py`: cuota de dominios aplicada en el servidor."""

from __future__ import annotations

import unittest
from unittest import mock

import domain_registry
from domain_registry import (
    RESCAN_PLANS,
    ClientNotFound,
    DomainQuotaExceeded,
    ScanAlreadyRecorded,
    _adopt_in_transaction,
    _register_in_transaction,
    adopt_scan,
    domain_limit_for,
    get_domain_status,
    get_latest_scan,
    over_quota_message,
    quota_message,
    record_scan,
    register_domain,
)


# --- Dobles de Firestore (solo lo que usa el modulo) --------------------------


class _Snap:
    def __init__(self, doc_id, data=None):
        self.id = doc_id
        self.exists = data is not None
        self._data = data

    def to_dict(self):
        return dict(self._data or {})


class _DocRef:
    def __init__(self, store, path):
        self.store, self.path = store, path
        self.id = path.rsplit("/", 1)[-1]

    def get(self, transaction=None):
        # Fuera de transaccion (get_domain_status, record_scan) no hay registro.
        if transaction is not None:
            transaction.reads.append(self.path)
        return _Snap(self.id, self.store.get(self.path))

    def collection(self, name):
        return _CollectionRef(self.store, f"{self.path}/{name}")


_AUTO_IDS = iter(f"auto-{n}" for n in range(1, 10_000))


class _CollectionRef:
    def __init__(self, store, prefix):
        self.store, self.prefix = store, prefix

    def document(self, doc_id=None):
        return _DocRef(self.store, f"{self.prefix}/{doc_id or next(_AUTO_IDS)}")

    def get(self, transaction=None):
        if transaction is not None:
            transaction.reads.append(self.prefix + "/*")
        docs = [
            _Snap(path.rsplit("/", 1)[-1], data)
            for path, data in self.store.items()
            if path.rpartition("/")[0] == self.prefix
        ]
        if getattr(self, "_order", None):
            field, direction = self._order
            reverse = str(direction).upper() == "DESCENDING"
            docs.sort(key=lambda snap: str((snap.to_dict() or {}).get(field) or ""), reverse=reverse)
        if getattr(self, "_limit", None):
            docs = docs[: self._limit]
        return docs

    def order_by(self, field, direction="ASCENDING"):
        self._order = (field, direction)
        return self

    def limit(self, n):
        self._limit = n
        return self


class _Increment:
    """Marca que el fake aplica como lo haria Firestore: suma sobre lo existente."""

    def __init__(self, value):
        self.value = value


class _Batch:
    def __init__(self, store):
        self.store = store
        self.ops = []
        self.committed = False

    def set(self, ref, data, merge=False):
        self.ops.append((ref.path, dict(data), merge))

    def commit(self):
        for path, data, merge in self.ops:
            current = dict(self.store.get(path, {})) if merge else {}
            for key, value in data.items():
                if isinstance(value, _Increment):
                    current[key] = int(current.get(key) or 0) + value.value
                else:
                    current[key] = value
            self.store[path] = current
        self.committed = True


class _Transaction:
    def __init__(self, store):
        self.store = store
        self.reads = []
        self.writes = []

    def set(self, ref, data, merge=False):
        # Regla de Firestore: en una transaccion, lecturas antes que escrituras.
        assert self.reads, "set() antes de leer rompe el contrato transaccional"
        self.writes.append(ref.path)
        if merge and ref.path in self.store:
            current = dict(self.store[ref.path])
            current.update(data)
            self.store[ref.path] = current
        else:
            self.store[ref.path] = dict(data)


class _Db:
    def __init__(self, store):
        self.store = store

    def collection(self, name):
        return _CollectionRef(self.store, name)

    def transaction(self):
        return _Transaction(self.store)

    def batch(self):
        self.last_batch = _Batch(self.store)
        return self.last_batch


def _domains(uid, *names, scan_count=1):
    return {
        f"users/{uid}/domains/{d}": {"domain": d, "scanCount": scan_count} for d in names
    }


def _report(domain="empresa.com", **extra):
    base = {
        "domain": domain,
        "scanned_at": "2026-10-24T20:00:00+00:00",
        "duration_ms": 8000,
        "tenant_id": None,
        "domain_id": None,
        "scan_id": None,
        "security_score": 61,
        "score_available": True,
        "max_severity": "high",
        "coverage": {"modules_total": 4, "modules_conclusive": 4, "is_complete": True},
        "modules": {"ssl_tls": {"status": "completed", "detail": {"raw": "pesado"}}},
        "findings_summary": {"critical": 0, "high": 1, "total": 1},
        "findings": [{"module": "security_headers", "code": "HDR_HSTS_MISSING"}],
    }
    base.update(extra)
    return base


# --- Limites --------------------------------------------------------------------


class TestLimits(unittest.TestCase):
    def test_tabla_de_limites(self):
        self.assertEqual(domain_limit_for("free"), 1)
        self.assertEqual(domain_limit_for("starter"), 1)
        self.assertEqual(domain_limit_for("business"), 1)
        self.assertEqual(domain_limit_for("agencia"), 25)

    def test_plan_desconocido_o_vacio_es_free(self):
        for plan in ("", None, "enterprise", "  AGENCIA  "):
            with self.subTest(plan=plan):
                esperado = 25 if str(plan or "").strip().lower() == "agencia" else 1
                self.assertEqual(domain_limit_for(plan), esperado)

    def test_coincide_con_permissions_js(self):
        import re
        from pathlib import Path

        js = Path(__file__).with_name("permissions.js").read_text(encoding="utf-8")
        bloque = re.search(r"PLAN_DOMAIN_LIMIT = Object\.freeze\(\{(.*?)\}\)", js, re.S)
        self.assertIsNotNone(bloque, "PLAN_DOMAIN_LIMIT no encontrado en permissions.js")
        en_js = dict(re.findall(r"(\w+):\s*(\d+)", bloque.group(1)))
        self.assertEqual(
            {k: int(v) for k, v in en_js.items()},
            domain_registry.PLAN_DOMAIN_LIMIT,
            "permissions.js y domain_registry.py deben declarar los mismos limites",
        )

    def test_mensaje_de_cuota(self):
        self.assertIn("Starter", quota_message("starter", 1))
        self.assertIn("Agencia", quota_message("starter", 1))
        self.assertIn("25", quota_message("agencia", 25))

    def test_mensaje_sobre_cuota(self):
        texto = over_quota_message("business", 25, 1)
        self.assertIn("25 dominios", texto)
        self.assertIn("Business", texto)

    def test_planes_con_reescaneo_coinciden_con_permissions_js(self):
        import re
        from pathlib import Path

        self.assertEqual(RESCAN_PLANS, {"business", "agencia"})
        js = Path(__file__).with_name("permissions.js").read_text(encoding="utf-8")
        bloque = re.search(r"RESCAN_PLANS = Object\.freeze\(\[(.*?)\]\)", js, re.S)
        self.assertIsNotNone(bloque, "RESCAN_PLANS no encontrado en permissions.js")
        en_js = set(re.findall(r"\"(\w+)\"", bloque.group(1)))
        self.assertEqual(en_js, set(RESCAN_PLANS))


# --- Estado de un dominio -------------------------------------------------------


class TestGetDomainStatus(unittest.TestCase):
    def _status(self, store, uid, domain, plan):
        with mock.patch.object(domain_registry, "init_firebase_admin", return_value=_Db(store)):
            return get_domain_status(uid, domain, plan)

    def test_dominio_registrado_con_sus_escaneos(self):
        store = _domains("u1", "empresa.com", scan_count=3)
        status = self._status(store, "u1", "  Empresa.COM ", "starter")
        self.assertTrue(status.registered)
        self.assertEqual(status.domain, "empresa.com")
        self.assertEqual((status.count, status.limit, status.scan_count), (1, 1, 3))
        self.assertEqual(status.plan, "starter")
        self.assertFalse(status.over_quota)

    def test_dominio_ajeno_no_registrado(self):
        store = {**_domains("u1", "empresa.com"), **_domains("u2", "otra.com")}
        status = self._status(store, "u1", "otra.com", "starter")
        self.assertFalse(status.registered)
        self.assertEqual(status.count, 1)
        self.assertEqual(status.scan_count, 0)

    def test_sobre_cuota_tras_bajar_de_plan(self):
        store = _domains("msp", *(f"d{i}.com" for i in range(25)))
        status = self._status(store, "msp", "d0.com", "business")
        self.assertTrue(status.registered)
        self.assertEqual((status.count, status.limit), (25, 1))
        self.assertTrue(status.over_quota)

    def test_scan_count_corrupto_cuenta_como_cero(self):
        store = {"users/u1/domains/a.com": {"domain": "a.com", "scanCount": "muchos"}}
        self.assertEqual(self._status(store, "u1", "a.com", "free").scan_count, 0)
        store["users/u1/domains/a.com"]["scanCount"] = -4
        self.assertEqual(self._status(store, "u1", "a.com", "free").scan_count, 0)

    def test_uid_o_dominio_vacios(self):
        with self.assertRaises(ValueError):
            self._status({}, "", "a.com", "free")
        with self.assertRaises(ValueError):
            self._status({}, "u1", " ", "free")

    def test_un_fallo_de_firestore_se_propaga(self):
        with mock.patch.object(
            domain_registry, "init_firebase_admin", side_effect=RuntimeError("ADC missing")
        ):
            with self.assertRaises(RuntimeError):
                get_domain_status("u1", "a.com", "free")


# --- Registro de escaneos desde el servidor ---------------------------------------


class TestRecordScan(unittest.TestCase):
    def _record(self, store, uid, domain, report):
        db = _Db(store)
        patches = (
            mock.patch.object(domain_registry, "init_firebase_admin", return_value=db),
            mock.patch.object(domain_registry.firestore, "Increment", _Increment),
        )
        with patches[0], patches[1]:
            return db, record_scan(uid, domain, report)

    def test_crea_el_historial_e_incrementa_scan_count(self):
        store = _domains("u1", "empresa.com", scan_count=0)
        db, record = self._record(store, "u1", "empresa.com", _report())

        self.assertTrue(db.last_batch.committed)
        self.assertEqual(record.scan_count, 1)
        self.assertEqual(record.to_dict(), {"recorded": True, "scan_id": record.scan_id, "scan_count": 1})

        summary = store["users/u1/domains/empresa.com"]
        self.assertEqual(summary["scanCount"], 1)
        self.assertEqual(summary["lastScore"], 61)
        self.assertEqual(summary["lastMaxSeverity"], "high")
        self.assertEqual(summary["lastScanId"], record.scan_id)
        # El documento existente no se pisa: `domain` y demas se conservan.
        self.assertEqual(summary["domain"], "empresa.com")

        scan = store[f"users/u1/domains/empresa.com/scans/{record.scan_id}"]
        self.assertEqual(scan["security_score"], 61)
        self.assertEqual(scan["findings"][0]["code"], "HDR_HSTS_MISSING")
        self.assertEqual(scan["recordedBy"], "api")
        self.assertEqual(scan["uid"], "u1")
        # Los detalles crudos de cada modulo no van al historial.
        self.assertNotIn("modules", scan)

    def test_cada_escaneo_suma_uno(self):
        store = _domains("u1", "empresa.com", scan_count=4)
        _, record = self._record(store, "u1", "empresa.com", _report())
        self.assertEqual(record.scan_count, 5)
        self.assertEqual(store["users/u1/domains/empresa.com"]["scanCount"], 5)

    def test_respeta_el_scan_id_pedido(self):
        store = _domains("u1", "empresa.com", scan_count=0)
        _, record = self._record(store, "u1", "empresa.com", _report(scan_id="s-99"))
        self.assertEqual(record.scan_id, "s-99")
        self.assertIn("users/u1/domains/empresa.com/scans/s-99", store)

    def test_dos_escaneos_sin_id_no_se_pisan(self):
        store = _domains("u1", "empresa.com", scan_count=0)
        _, primero = self._record(store, "u1", "empresa.com", _report())
        _, segundo = self._record(store, "u1", "empresa.com", _report())
        self.assertNotEqual(primero.scan_id, segundo.scan_id)
        self.assertEqual(
            len([p for p in store if p.startswith("users/u1/domains/empresa.com/scans/")]), 2
        )

    def test_uid_o_dominio_vacios(self):
        with self.assertRaises(ValueError):
            record_scan("", "a.com", _report())
        with self.assertRaises(ValueError):
            record_scan("u1", "", _report())

    def test_un_fallo_de_firestore_se_propaga(self):
        with mock.patch.object(
            domain_registry, "init_firebase_admin", side_effect=RuntimeError("ADC missing")
        ):
            with self.assertRaises(RuntimeError):
                record_scan("u1", "a.com", _report())


# --- Cuerpo transaccional --------------------------------------------------------


class TestRegisterInTransaction(unittest.TestCase):
    def _run(self, store, uid, domain, plan):
        db = _Db(store)
        tx = db.transaction()
        domains_ref = db.collection("users").document(uid).collection("domains")
        return tx, _register_in_transaction(
            tx, domains_ref, domains_ref.document(domain),
            domain=domain, plan=plan, limit=domain_limit_for(plan),
        )

    def test_primer_dominio_se_crea(self):
        store = {}
        tx, result = self._run(store, "u1", "empresa.com", "free")
        self.assertTrue(result.created)
        self.assertEqual((result.count, result.limit), (1, 1))
        doc = store["users/u1/domains/empresa.com"]
        self.assertEqual(doc["domain"], "empresa.com")
        self.assertEqual(doc["scanCount"], 0)
        self.assertEqual(doc["createdBy"], "api")
        # lastScanAt se fija para que el cliente, que ordena por el, lo vea.
        self.assertIn("lastScanAt", doc)
        self.assertEqual(tx.writes, ["users/u1/domains/empresa.com"])

    def test_segundo_dominio_en_starter_es_rechazado(self):
        store = _domains("u1", "empresa.com")
        with self.assertRaises(DomainQuotaExceeded) as ctx:
            self._run(store, "u1", "otra.com", "starter")
        self.assertEqual((ctx.exception.count, ctx.exception.limit), (1, 1))
        self.assertNotIn("users/u1/domains/otra.com", store)

    def test_dominio_existente_es_idempotente_y_no_consume_cuota(self):
        store = _domains("u1", "empresa.com")
        tx, result = self._run(store, "u1", "empresa.com", "starter")
        self.assertFalse(result.created)
        self.assertEqual(result.count, 1)
        self.assertEqual(tx.writes, [])
        # No se pisa el documento existente (scanCount se conserva).
        self.assertEqual(store["users/u1/domains/empresa.com"]["scanCount"], 1)

    def test_agencia_admite_25_y_rechaza_el_26(self):
        store = _domains("msp", *(f"d{i}.com" for i in range(24)))
        _, result = self._run(store, "msp", "d24.com", "agencia")
        self.assertTrue(result.created)
        self.assertEqual(result.count, 25)
        with self.assertRaises(DomainQuotaExceeded):
            self._run(store, "msp", "d25.com", "agencia")

    def test_la_cuota_es_por_usuario(self):
        store = {**_domains("u1", "a.com"), **_domains("u2", "b.com")}
        _, result = self._run(store, "u3", "c.com", "free")
        self.assertTrue(result.created)

    def test_las_lecturas_preceden_a_la_escritura(self):
        tx, _ = self._run({}, "u1", "empresa.com", "free")
        self.assertEqual(tx.reads[-1], "users/u1/domains/*")

    def test_asocia_client_id_si_el_cliente_existe(self):
        store = {"users/u1/clients/cli-1": {"name": "Ferretería"}}
        db = _Db(store)
        tx = db.transaction()
        user = db.collection("users").document("u1")
        result = _register_in_transaction(
            tx,
            user.collection("domains"),
            user.collection("domains").document("empresa.com"),
            domain="empresa.com",
            plan="agencia",
            limit=25,
            client_ref=user.collection("clients").document("cli-1"),
            client_id="cli-1",
        )
        self.assertTrue(result.created)
        self.assertEqual(result.client_id, "cli-1")
        self.assertEqual(store["users/u1/domains/empresa.com"]["clientId"], "cli-1")

    def test_client_id_inexistente_se_rechaza(self):
        db = _Db({})
        tx = db.transaction()
        user = db.collection("users").document("u1")
        with self.assertRaises(ClientNotFound) as ctx:
            _register_in_transaction(
                tx,
                user.collection("domains"),
                user.collection("domains").document("empresa.com"),
                domain="empresa.com",
                plan="agencia",
                limit=25,
                client_ref=user.collection("clients").document("cli-404"),
                client_id="cli-404",
            )
        self.assertEqual(ctx.exception.client_id, "cli-404")
        self.assertNotIn("users/u1/domains/empresa.com", db.store)

    def test_reasocia_un_dominio_existente(self):
        store = {
            **_domains("u1", "empresa.com"),
            "users/u1/clients/cli-2": {"name": "Otro"},
        }
        db = _Db(store)
        tx = db.transaction()
        user = db.collection("users").document("u1")
        result = _register_in_transaction(
            tx,
            user.collection("domains"),
            user.collection("domains").document("empresa.com"),
            domain="empresa.com",
            plan="agencia",
            limit=25,
            client_ref=user.collection("clients").document("cli-2"),
            client_id="cli-2",
        )
        self.assertFalse(result.created)
        self.assertEqual(result.client_id, "cli-2")
        self.assertEqual(store["users/u1/domains/empresa.com"]["clientId"], "cli-2")
        self.assertEqual(store["users/u1/domains/empresa.com"]["scanCount"], 1)


# --- Envoltura publica -----------------------------------------------------------


class TestRegisterDomain(unittest.TestCase):
    def _patched(self, store):
        return (
            mock.patch.object(domain_registry, "init_firebase_admin", return_value=_Db(store)),
            # El decorador real necesita un cliente de Firestore; aqui basta
            # con ejecutar la funcion con la transaccion falsa.
            mock.patch.object(domain_registry, "_transactional", lambda fn: fn),
        )

    def test_normaliza_y_registra(self):
        store = {}
        p1, p2 = self._patched(store)
        with p1, p2:
            result = register_domain("u1", "  Empresa.COM ", "starter")
        self.assertEqual(result.domain, "empresa.com")
        self.assertTrue(result.created)
        self.assertEqual(result.plan, "starter")

    def test_plan_desconocido_cuenta_como_free(self):
        store = _domains("u1", "a.com")
        p1, p2 = self._patched(store)
        with p1, p2, self.assertRaises(DomainQuotaExceeded) as ctx:
            register_domain("u1", "b.com", "gold")
        self.assertEqual(ctx.exception.plan, "free")

    def test_uid_o_dominio_vacios(self):
        for uid, domain in (("", "a.com"), ("u1", ""), ("u1", "   ")):
            with self.subTest(uid=uid, domain=domain):
                with self.assertRaises(ValueError):
                    register_domain(uid, domain, "free")

    def test_un_fallo_de_firestore_se_propaga(self):
        with mock.patch.object(
            domain_registry, "init_firebase_admin", side_effect=RuntimeError("ADC missing")
        ):
            with self.assertRaises(RuntimeError):
                register_domain("u1", "a.com", "free")

    def test_usa_el_decorador_transaccional(self):
        # Garantia de que la cuota se evalua dentro de una transaccion y no
        # con un conteo suelto que una carrera podria sortear.
        usado = {"decorado": False}

        def fake_transactional(fn):
            usado["decorado"] = True
            return fn

        with mock.patch.object(domain_registry, "init_firebase_admin", return_value=_Db({})), \
             mock.patch.object(domain_registry, "_transactional", fake_transactional):
            register_domain("u1", "a.com", "free")
        self.assertTrue(usado["decorado"])


class TestGetLatestScan(unittest.TestCase):
    def test_devuelve_el_mas_reciente(self):
        store = {
            **_domains("u1", "empresa.com"),
            "users/u1/domains/empresa.com/scans/old": {
                "scanned_at": "2026-01-01T00:00:00+00:00",
                "security_score": 10,
                "findings": [{"code": "OLD"}],
            },
            "users/u1/domains/empresa.com/scans/new": {
                "scanned_at": "2026-10-24T00:00:00+00:00",
                "security_score": 80,
                "findings": [{"code": "NEW"}],
            },
        }
        with mock.patch.object(domain_registry, "init_firebase_admin", return_value=_Db(store)):
            latest = get_latest_scan("u1", "empresa.com")
        self.assertEqual(latest["scan_id"], "new")
        self.assertEqual(latest["findings"][0]["code"], "NEW")

    def test_none_si_no_hay_historial(self):
        with mock.patch.object(
            domain_registry, "init_firebase_admin", return_value=_Db(_domains("u1", "empresa.com"))
        ):
            self.assertIsNone(get_latest_scan("u1", "empresa.com"))


class TestAdoptScan(unittest.TestCase):
    def _run(self, store, uid, domain, report):
        db = _Db(store)
        tx = db.transaction()
        domain_ref = db.collection("users").document(uid).collection("domains").document(domain)
        return tx, _adopt_in_transaction(
            tx,
            domain_ref,
            domain_ref.collection("scans"),
            uid=uid,
            domain=domain,
            report=report,
        )

    def test_adopta_solo_si_scan_count_es_cero(self):
        store = _domains("u1", "empresa.com", scan_count=0)
        tx, result = self._run(store, "u1", "empresa.com", _report())
        self.assertEqual(result.scan_count, 1)
        self.assertEqual(store["users/u1/domains/empresa.com"]["scanCount"], 1)
        scan = store[f"users/u1/domains/empresa.com/scans/{result.scan_id}"]
        self.assertEqual(scan["recordedBy"], "api")
        self.assertEqual(scan["source"], "adopt-scan")
        self.assertTrue(tx.writes)

    def test_rechaza_si_ya_hay_escaneo(self):
        store = _domains("u1", "empresa.com", scan_count=1)
        with self.assertRaises(ScanAlreadyRecorded) as ctx:
            self._run(store, "u1", "empresa.com", _report())
        self.assertEqual(ctx.exception.scan_count, 1)
        self.assertFalse(any("/scans/" in path for path in store))

    def test_dominio_inexistente(self):
        with self.assertRaises(LookupError):
            self._run({}, "u1", "empresa.com", _report())

    def test_envoltura_usa_transaccion(self):
        store = _domains("u1", "empresa.com", scan_count=0)
        usado = {"decorado": False}

        def fake_transactional(fn):
            usado["decorado"] = True
            return fn

        with mock.patch.object(domain_registry, "init_firebase_admin", return_value=_Db(store)), \
             mock.patch.object(domain_registry, "_transactional", fake_transactional):
            result = adopt_scan("u1", "empresa.com", _report())
        self.assertTrue(usado["decorado"])
        self.assertEqual(result.scan_count, 1)


class TestRecordScanOrigin(unittest.TestCase):
    """`recorded_by` y el resumen de modulos que necesita el monitoreo."""

    def _record_as(self, recorded_by):
        store = _domains("u1", "empresa.com", scan_count=1)
        db = _Db(store)
        with mock.patch.object(domain_registry, "init_firebase_admin", return_value=db), \
             mock.patch.object(domain_registry.firestore, "Increment", _Increment):
            record = record_scan("u1", "empresa.com", _report(), recorded_by=recorded_by)
        return store[f"users/u1/domains/empresa.com/scans/{record.scan_id}"]

    def test_scheduler_queda_registrado(self):
        self.assertEqual(self._record_as("scheduler")["recordedBy"], "scheduler")

    def test_origen_desconocido_se_rechaza(self):
        with self.assertRaises(ValueError):
            self._record_as("cliente")

    def test_guarda_estado_de_modulos_sin_detalle(self):
        scan = self._record_as("api")
        self.assertEqual(scan["module_status"], {"ssl_tls": {"status": "completed"}})
        self.assertNotIn("detail", str(scan["module_status"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
