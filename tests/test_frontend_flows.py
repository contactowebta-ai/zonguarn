"""Pruebas de los flujos JS del panel, del acceso (`auth-client.js`) y de la landing.

Se ejecuta el código real en Node: solo se sustituyen las URLs del SDK web de
Firebase por un doble en memoria, y el navegador por `frontend_harness.mjs`.
Sin Node instalado las pruebas se omiten.

Ejecutar: python -m unittest tests.test_frontend_flows -v
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HARNESS = Path(__file__).with_name("frontend_harness.mjs")
NODE = shutil.which("node")
FIREBASE_URL = re.compile(r"https://www\.gstatic\.com/firebasejs/[\d.]+/firebase-\w+\.js")

FIREBASE_STUB = """
const fake = globalThis.__firebase;
export const getApps = () => [];
export const getApp = () => ({});
export const initializeApp = () => ({});

export class GoogleAuthProvider { setCustomParameters() {} }
export const getAuth = () => ({
  currentUser: fake.currentUser,
  onAuthStateChanged: (listener) => { fake.authListener = listener; },
});
export const onAuthStateChanged = () => () => {};
export const createUserWithEmailAndPassword = async () => ({ user: fake.user });
export const signInWithEmailAndPassword = async () => ({ user: fake.user });
export const signInWithPopup = async () => ({ user: fake.user });
export const sendPasswordResetEmail = async () => {};
export const signOut = async () => {};
export const updateProfile = async () => {};

export const getFirestore = () => ({});
export const serverTimestamp = () => "ahora";
export const collection = (_db, ...parts) => ({ path: parts.join("/") });
export const doc = (_db, ...parts) => ({ path: parts.join("/"), id: parts.at(-1) });
export const orderBy = (field) => ({ orderBy: field });
export const limit = (count) => ({ limit: count });
export const where = () => ({});
export const query = (ref, ...rules) => Object.assign({ path: ref.path }, ...rules);
const snapshot = (id, data) => ({ id, exists: () => data !== undefined, data: () => data });
export async function getDoc(ref) {
  fake.db.beforeRead(ref.path);
  return snapshot(ref.id, fake.db.docs[ref.path]);
}
export async function getDocs(q) {
  fake.db.beforeRead(q.path);
  let docs = Object.entries(fake.db.docs)
    .filter(([path]) => path.slice(0, path.lastIndexOf("/")) === q.path)
    .map(([path, data]) => snapshot(path.slice(path.lastIndexOf("/") + 1), data));
  if (q.orderBy) {
    docs.sort((a, b) => String(b.data()[q.orderBy]).localeCompare(String(a.data()[q.orderBy])));
  }
  if (q.limit) docs = docs.slice(0, q.limit);
  return { docs, empty: docs.length === 0 };
}
export const setDoc = (ref, data) => fake.db.write(ref.path, data);
"""


class _PageParser(HTMLParser):
    """Atributos de cada elemento y texto del script principal de la página."""

    def __init__(self, path: Path, *, script_type: str | None) -> None:
        super().__init__()
        self.elements: list[dict[str, str]] = []
        self.script = ""
        self._script_type = script_type
        self._in_script = False
        self.feed(path.read_text(encoding="utf-8"))

    def handle_starttag(self, tag, attrs):
        data = {name: value or "" for name, value in attrs}
        if tag == "script":
            self._in_script = "src" not in data and data.get("type") == self._script_type
        elif "id" in data or any(name.startswith("data-") for name in data):
            self.elements.append(data)

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            # Cada bloque sustituye al anterior: el principal es el último.
            self.script = data


def _scan(scan_id: str | None, score: int, *, domain: str = "empresa.com", at: str = "2026-12-20") -> dict:
    scan = {
        "domain": domain,
        "security_score": score,
        "score_available": True,
        "findings_summary": {"critical": 0, "high": 0, "medium": 0, "total": 0},
        "findings": [],
        "scanned_at": f"{at}T10:00:00Z",
    }
    if scan_id:
        scan["scan_id"] = scan_id
    return scan


@unittest.skipUnless(NODE, "requiere Node.js")
class _FrontendCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.dir = Path(temp.name)

        dashboard = _PageParser(ROOT / "dashboard.html", script_type="module")
        landing = _PageParser(ROOT / "index.html", script_type=None)
        cls.elements = dashboard.elements
        cls.landing_elements = landing.elements
        sources = {
            "dashboard-script.js": dashboard.script,
            "landing-script.js": landing.script,
        }
        for name in ("auth-client.js", "permissions.js", "firebase-config.js"):
            sources[name] = (ROOT / name).read_text(encoding="utf-8")
        for name, source in sources.items():
            cls._write(name, FIREBASE_URL.sub("./firebase-stub.js", source))
        cls._write("firebase-stub.js", FIREBASE_STUB)
        cls._write("package.json", '{"type": "module"}')
        shutil.copy(HARNESS, cls.dir / HARNESS.name)

    @classmethod
    def _write(cls, name: str, text: str) -> None:
        (cls.dir / name).write_text(text, encoding="utf-8")

    def run_js(self, **scenario) -> dict:
        self._write("scenario.json", json.dumps({"elements": self.elements, **scenario}))
        done = subprocess.run(
            [NODE, HARNESS.name],
            cwd=self.dir,
            capture_output=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)


class TestCheckoutSuccess(_FrontendCase):
    URL = "https://app.example/dashboard.html?checkout=success"
    FREE = {"users/uid-1": {"plan": "free"}}
    BUSINESS = {"plan": "business", "subscriptionStatus": "active"}

    def test_avisa_y_reintenta_hasta_que_el_plan_se_activa(self):
        result = self.run_js(
            url=self.URL, docs=self.FREE, activateAtPoll=3, activatedProfile=self.BUSINESS
        )
        self.assertEqual(result["notices"], ["Confirmando tu pago…"] * 3)
        self.assertEqual(result["badge"], "Plan: Business")
        self.assertEqual(result["note"], "")
        self.assertNotIn("checkout", result["url"])

    def test_un_fallo_puntual_no_corta_los_reintentos(self):
        result = self.run_js(
            url=self.URL,
            docs=self.FREE,
            failPolls=[1],
            activateAtPoll=2,
            activatedProfile=self.BUSINESS,
        )
        self.assertEqual(len(result["notices"]), 2)
        self.assertEqual(result["badge"], "Plan: Business")

    def test_se_rinde_con_un_aviso_y_permite_recargar(self):
        result = self.run_js(url=self.URL, docs=self.FREE)
        self.assertEqual(len(result["notices"]), 8)
        self.assertIn("Recarga esta página", result["note"])
        self.assertEqual(result["badge"], "Plan: Free")
        self.assertIn("checkout=success", result["url"])

    def test_con_el_plan_ya_activo_no_hay_aviso(self):
        result = self.run_js(url=self.URL, docs={"users/uid-1": self.BUSINESS})
        self.assertEqual(result["notices"], [])
        self.assertEqual(result["note"], "")
        self.assertNotIn("checkout", result["url"])

    def test_sin_el_parametro_no_se_consulta(self):
        for query in ("", "?checkout=cancel"):
            with self.subTest(query=query):
                result = self.run_js(
                    url=f"https://app.example/dashboard.html{query}", docs=self.FREE
                )
                self.assertEqual(result["notices"], [])
                self.assertEqual(result["note"], "")


class TestHistorialTrasEscanear(_FrontendCase):
    DOCS = {
        "users/uid-1": {"plan": "business", "subscriptionStatus": "active"},
        "users/uid-1/domains/empresa.com": {
            "scanCount": 1,
            "lastScanId": "scan-1",
            "lastScore": 40,
            "lastScanAt": "2026-12-20T10:00:00Z",
        },
        "users/uid-1/domains/empresa.com/scans/scan-1": _scan("scan-1", 40),
    }

    def _scan_with(self, history: dict, **extra) -> dict:
        report = {**_scan(None, 90, at="2026-12-27"), "history": history}
        return self.run_js(
            docs=self.DOCS,
            scanDomain="empresa.com",
            responses={"POST /api/v1/scan": {"status": 200, "body": report}},
            **extra,
        )

    def test_la_lista_de_dominios_refleja_el_nuevo_escaneo(self):
        result = self._scan_with(
            {"recorded": True, "scan_id": "scan-2", "scan_count": 2}, generatePlan=True
        )
        self.assertEqual(result["score"], "90")
        self.assertIn("2 escaneos", result["domains"])
        self.assertIn("90", result["domains"])
        self.assertEqual(result["error"], "")
        self.assertIn("POST /api/v1/scans/scan-2/remediation", result["requests"])

    def test_avisa_si_no_se_pudo_guardar(self):
        result = self._scan_with({"recorded": False, "scan_id": None, "scan_count": 1})
        self.assertEqual(result["score"], "90")
        self.assertTrue(result["resultsVisible"])
        self.assertIn("no se pudo guardar", result["error"])
        self.assertIn("1 escaneo", result["domains"])
        # scan-1 es otro escaneo: no se ofrece un plan de IA que no corresponde.
        self.assertFalse(result["planPanelVisible"])


class TestEscaneoInicial(_FrontendCase):
    PROFILE = {"users/uid-1": {"plan": "agencia", "subscriptionStatus": "active"}}
    LEGACY = {"escaneos/uid-1": _scan("scan-legado", 10)}

    @staticmethod
    def _domain(domain: str, count: int, at: str) -> dict:
        return {
            f"users/uid-1/domains/{domain}": {
                "scanCount": count,
                "lastScanAt": f"{at}T10:00:00Z",
            }
        }

    def test_el_historial_gana_al_documento_legado(self):
        result = self.run_js(
            docs={
                **self.PROFILE,
                **self.LEGACY,
                **self._domain("empresa.com", 2, "2026-12-20"),
                "users/uid-1/domains/empresa.com/scans/scan-1": _scan("scan-1", 40, at="2026-12-10"),
                "users/uid-1/domains/empresa.com/scans/scan-2": _scan("scan-2", 75),
            },
            generatePlan=True,
        )
        self.assertEqual(result["score"], "75")
        self.assertEqual(result["requests"], ["POST /api/v1/scans/scan-2/remediation"])

    def test_un_dominio_recien_dado_de_alta_no_tapa_el_historial(self):
        result = self.run_js(
            docs={
                **self.PROFILE,
                **self.LEGACY,
                **self._domain("nuevo.com", 0, "2026-12-26"),
                **self._domain("empresa.com", 1, "2026-12-20"),
                "users/uid-1/domains/empresa.com/scans/scan-1": _scan("scan-1", 75),
            }
        )
        self.assertEqual(result["score"], "75")

    def test_sin_historial_se_usa_el_legado(self):
        result = self.run_js(docs={**self.PROFILE, **self.LEGACY})
        self.assertEqual(result["score"], "10")
        self.assertTrue(result["resultsVisible"])

    def test_si_el_historial_falla_no_se_muestra_el_legado(self):
        result = self.run_js(
            docs={**self.PROFILE, **self.LEGACY, **self._domain("empresa.com", 1, "2026-12-20")},
            failReads=["users/uid-1/domains/empresa.com/scans"],
        )
        self.assertFalse(result["resultsVisible"])

    def test_legado_sin_id_no_ofrece_el_plan_de_otro_escaneo(self):
        domain = self._domain("empresa.com", 0, "2026-12-20")
        domain["users/uid-1/domains/empresa.com"]["lastScanId"] = "scan-otro"
        result = self.run_js(
            docs={**self.PROFILE, **domain, "escaneos/uid-1": _scan(None, 10)}
        )
        self.assertEqual(result["score"], "10")
        self.assertFalse(result["planPanelVisible"])


class TestErrorDeConexion(_FrontendCase):
    AGENCIA = {"plan": "agencia", "subscriptionStatus": "active"}
    DOCS = {
        "users/uid-1": AGENCIA,
        "users/uid-1/domains/empresa.com": {
            "scanCount": 1,
            "lastScanAt": "2026-12-20T10:00:00Z",
        },
        "users/uid-1/domains/empresa.com/scans/scan-1": _scan("scan-1", 75),
    }

    def _assert_recuperado(self, result: dict) -> None:
        self.assertEqual(result["connection"], "")
        self.assertEqual(result["badge"], "Plan: Agencia")
        self.assertEqual(result["quota"], "1 / 25")
        self.assertIn("empresa.com", result["domains"])
        self.assertEqual(result["score"], "75")

    def test_plan_ilegible_avisa_y_se_recupera_al_reintentar(self):
        result = self.run_js(docs=self.DOCS, failReads=["users/uid-1"], retry=True)
        first = result["first"]
        self.assertTrue(first["appVisible"])
        self.assertIn("No pudimos cargar los datos de tu cuenta", first["connection"])
        self.assertEqual(first["badge"], "Plan: no disponible")
        self.assertEqual(first["quota"], "—")
        self.assertIn("No se pudieron cargar", first["domains"])
        self.assertFalse(first["emptyVisible"])
        self.assertFalse(first["rescanVisible"])
        self._assert_recuperado(result)

    def test_dominios_ilegibles_avisan_y_se_recuperan(self):
        result = self.run_js(docs=self.DOCS, failReads=["users/uid-1/domains"], retry=True)
        first = result["first"]
        self.assertIn("No pudimos cargar tus dominios", first["connection"])
        self.assertEqual(first["badge"], "Plan: Agencia")
        self.assertEqual(first["quota"], "—")
        self.assertNotIn("Todavía no hay dominios", first["domains"])
        self.assertFalse(first["emptyVisible"])
        self._assert_recuperado(result)

    def test_ultimo_escaneo_ilegible_tambien_avisa(self):
        result = self.run_js(
            docs=self.DOCS, failReads=["users/uid-1/domains/empresa.com/scans"], retry=True
        )
        self.assertIn("No pudimos cargar tu último escaneo", result["first"]["connection"])
        self._assert_recuperado(result)

    def test_una_cuenta_vacia_no_es_un_error(self):
        result = self.run_js(docs={"users/uid-1": {"plan": "free"}})
        self.assertEqual(result["connection"], "")
        self.assertEqual(result["badge"], "Plan: Free")
        self.assertEqual(result["quota"], "0 / 1")
        self.assertTrue(result["emptyVisible"])


class TestEscaneoPendiente(_FrontendCase):
    ADOPT = "POST /api/v1/domains/empresa.com/adopt-scan"
    REGISTER = "POST /api/v1/domains"
    DOCS = {"users/uid-1": {"plan": "starter", "paidAt": "2026-12-01"}}
    PENDING = _scan(None, 99)
    ADOPTED = {
        "status": 200,
        "body": {
            **_scan(None, 42),
            "history": {"recorded": True, "scan_id": "scan-1", "scan_count": 1},
        },
    }

    def _run(self, adopt, **scenario) -> dict:
        return self.run_js(
            docs=scenario.pop("docs", self.DOCS),
            pending=self.PENDING,
            responses={
                self.REGISTER: {"status": 201, "body": {"created": True}},
                self.ADOPT: adopt,
            },
            **scenario,
        )

    def test_al_guardarse_se_borra_y_se_muestra_lo_que_midio_el_servidor(self):
        result = self._run(self.ADOPTED)
        self.assertFalse(result["pendingKept"])
        self.assertEqual(result["score"], "42")
        self.assertIn("1 escaneo", result["domains"])
        self.assertEqual(result["connection"], "")
        # El reporte del navegador no viaja.
        self.assertEqual(result["bodies"][result["requests"].index(self.ADOPT)], "")

    def test_sesion_o_servidor_caidos_lo_conservan_y_permiten_reintentar(self):
        for status in (401, 429, 503, 504):
            with self.subTest(status=status):
                failure = {"status": status, "body": {"detail": "Motivo del servidor."}}
                result = self._run([failure, self.ADOPTED], retry=True)
                first = result["first"]
                self.assertTrue(first["pendingKept"])
                self.assertEqual(first["score"], "99")
                self.assertIn("Motivo del servidor.", first["connection"])
                self.assertFalse(result["pendingKept"])
                self.assertEqual(result["score"], "42")
                self.assertEqual(result["connection"], "")

    def test_sin_red_se_conserva_sin_mostrar_el_texto_del_navegador(self):
        result = self._run(self.ADOPTED, offline=True)
        self.assertTrue(result["pendingKept"])
        self.assertIn("Revisa tu conexión", result["connection"])
        self.assertNotIn("Failed to fetch", result["connection"])

    def test_plan_ilegible_lo_muestra_y_lo_conserva(self):
        result = self._run(self.ADOPTED, failReads=["users/uid-1"], retry=True)
        self.assertTrue(result["first"]["pendingKept"])
        self.assertEqual(result["first"]["score"], "99")
        self.assertFalse(result["pendingKept"])
        self.assertEqual(result["score"], "42")

    def test_un_rechazo_definitivo_lo_descarta(self):
        # Reintentar un 403 no cambia nada y taparía el panel en cada recarga.
        result = self._run({"status": 403, "body": {"detail": "ya se registró"}})
        self.assertFalse(result["pendingKept"])
        self.assertEqual(result["error"], "ya se registró")
        self.assertEqual(result["connection"], "")

    def test_un_dominio_ya_escaneado_abre_su_historial_sin_error(self):
        def entry(at: str) -> dict:
            return {"scanCount": 1, "lastScanAt": f"{at}T10:00:00Z"}

        for profile in (
            {"plan": "free"},
            {"plan": "starter", "paidAt": "2026-12-01"},
            {"plan": "agencia", "subscriptionStatus": "active"},
        ):
            with self.subTest(plan=profile["plan"]):
                result = self._run(
                    self.ADOPTED,
                    docs={
                        "users/uid-1": profile,
                        # Más reciente: sin pendiente, el panel abriría este.
                        "users/uid-1/domains/otra.com": entry("2026-12-26"),
                        "users/uid-1/domains/otra.com/scans/scan-9": _scan(
                            "scan-9", 88, domain="otra.com"
                        ),
                        "users/uid-1/domains/empresa.com": entry("2026-12-20"),
                        "users/uid-1/domains/empresa.com/scans/scan-1": _scan("scan-1", 55),
                    },
                )
                self.assertEqual(result["score"], "55")
                self.assertTrue(result["resultsVisible"])
                self.assertEqual(result["error"], "")
                self.assertEqual(result["connection"], "")
                self.assertFalse(result["pendingKept"])
                self.assertEqual(result["requests"], [])

    def test_escanear_el_dominio_a_mano_descarta_el_pendiente(self):
        result = self.run_js(
            docs=self.DOCS,
            pending=self.PENDING,
            scanDomain="empresa.com",
            responses={
                self.REGISTER: {"status": 201, "body": {"created": True}},
                self.ADOPT: {"status": 503, "body": {"detail": "caído"}},
                "POST /api/v1/scan": self.ADOPTED,
            },
        )
        self.assertTrue(result["first"]["pendingKept"])
        self.assertFalse(result["pendingKept"])

    def test_caducado_se_descarta_sin_llamar_a_la_api(self):
        result = self._run(self.ADOPTED, pendingAgeMs=25 * 60 * 60 * 1000)
        self.assertFalse(result["pendingKept"])
        self.assertEqual(result["requests"], [])

    def test_el_pago_se_confirma_aunque_falle_el_guardado(self):
        result = self._run(
            {"status": 503, "body": {"detail": "caído"}},
            url="https://app.example/dashboard.html?checkout=success",
            docs={"users/uid-1": {"plan": "free"}},
            activateAtPoll=1,
            activatedProfile={"plan": "starter", "paidAt": "2026-12-27"},
        )
        self.assertEqual(result["badge"], "Plan: Starter")
        self.assertNotIn("checkout", result["url"])


class TestPlanVigente(_FrontendCase):
    def _load(self, profile: dict) -> dict:
        return self.run_js(docs={"users/uid-1": profile})

    def test_suscripcion_activa_desbloquea(self):
        for plan, label in (("business", "Business"), ("agencia", "Agencia")):
            for status in ("active", "trialing"):
                with self.subTest(plan=plan, status=status):
                    result = self._load({"plan": plan, "subscriptionStatus": status})
                    self.assertEqual(result["badge"], f"Plan: {label}")
                    self.assertTrue(result["rescanVisible"])

    def test_suscripcion_no_vigente_no_muestra_funciones_de_pago(self):
        for plan in ("business", "agencia"):
            for status in ("past_due", "unpaid", "canceled", ""):
                with self.subTest(plan=plan, status=status):
                    # `paidAt` de un ciclo anterior no sustituye a la suscripción.
                    result = self._load(
                        {"plan": plan, "subscriptionStatus": status, "paidAt": "2026-10-01"}
                    )
                    self.assertFalse(result["rescanVisible"])
                    # El portal es donde se regulariza el cobro.
                    self.assertTrue(result["billingVisible"])

    def test_starter_sigue_siendo_pago_unico(self):
        self.assertEqual(
            self._load({"plan": "starter", "paidAt": "2026-10-01"})["badge"], "Plan: Starter"
        )
        result = self._load({"plan": "starter"})
        self.assertEqual(result["badge"], "Plan: Free")
        self.assertFalse(result["billingVisible"])


class TestBotonPlanDeAccion(_FrontendCase):
    def _load(self, *severities: str, plan: str = "business") -> dict:
        scan = _scan("scan-1", 60)
        scan["findings"] = [{"code": f"F_{s}", "severity": s} for s in severities]
        return self.run_js(
            docs={
                "users/uid-1": {"plan": plan, "subscriptionStatus": "active"},
                "users/uid-1/domains/empresa.com": {
                    "scanCount": 1,
                    "lastScanAt": "2026-12-20T10:00:00Z",
                },
                "users/uid-1/domains/empresa.com/scans/scan-1": scan,
            }
        )

    def test_visible_con_criticos_o_altos(self):
        for severity in ("critical", "high"):
            with self.subTest(severity=severity):
                result = self._load("low", severity)
                self.assertTrue(result["planButtonVisible"])
                self.assertEqual(result["planStatus"], "")

    def test_oculto_y_explicado_si_no_los_hay(self):
        for severities in ((), ("medium", "low", "info")):
            with self.subTest(severities=severities):
                result = self._load(*severities)
                self.assertFalse(result["planButtonVisible"])
                self.assertIn("no requiere plan de acción", result["planStatus"])


class TestLandingSinConexion(_FrontendCase):
    def test_el_mensaje_no_expone_detalles_de_desarrollo(self):
        result = self.run_js(action="landing", elements=self.landing_elements, offline=True)
        self.assertEqual(result["requests"], ["POST /api/v1/scan"])
        self.assertTrue(result["errorVisible"])
        self.assertIn("Revise su conexión a internet", result["message"])
        for leak in ("uvicorn", "127.0.0.1", "8000", "API", "/api/"):
            self.assertNotIn(leak, result["message"])


class TestLandingGuardaElEscaneo(_FrontendCase):
    def _scan_landing(self, reply: dict) -> dict:
        return self.run_js(
            action="landing",
            elements=self.landing_elements,
            responses={"POST /api/v1/scan": reply},
        )

    def test_se_guarda_al_terminar_sin_pulsar_desbloquear(self):
        result = self._scan_landing({"status": 200, "body": _scan(None, 75)})
        self.assertTrue(result["resultsVisible"])
        self.assertEqual(result["pending"]["domain"], "empresa.com")
        self.assertEqual(result["pending"]["report"]["security_score"], 75)
        self.assertGreater(result["pending"]["savedAt"], 0)

    def test_un_escaneo_fallido_no_se_guarda(self):
        result = self._scan_landing({"status": 504, "body": {"detail": "tiempo agotado"}})
        self.assertTrue(result["errorVisible"])
        self.assertIsNone(result["pending"])

    def test_un_dominio_no_evaluable_no_se_guarda(self):
        # Adoptarlo gastaría el único cupo de una cuenta Free.
        report = {**_scan(None, 0), "security_score": None, "score_available": False}
        result = self._scan_landing({"status": 200, "body": report})
        self.assertTrue(result["resultsVisible"])
        self.assertIsNone(result["pending"])


def _covered(measured: int, score: int | None = 90, scan_id: str | None = None) -> dict:
    scan = _scan(scan_id, 0)
    scan["security_score"] = score
    scan["score_available"] = score is not None
    scan["coverage"] = {
        "modules_total": 4,
        "modules_conclusive": measured,
        "is_complete": measured == 4,
    }
    return scan


class TestCoberturaEnLaLanding(_FrontendCase):
    def _run(self, reply, **scenario) -> dict:
        return self.run_js(
            action="landing",
            elements=self.landing_elements,
            responses={"POST /api/v1/scan": reply},
            **scenario,
        )

    def test_dos_modulos_caidos_es_analisis_incompleto(self):
        # `score=90` simula un reporte anterior que aún traía el número.
        for score in (None, 90):
            with self.subTest(score=score):
                result = self._run({"status": 200, "body": _covered(2, score)})
                self.assertEqual(result["risk"], "Análisis incompleto")
                self.assertEqual(result["score"], "N/D")
                self.assertIn("text-amber-600", result["riskClass"])
                self.assertNotIn("emerald", result["scoreClass"])
                self.assertIn("Solo 2 de 4 módulos pudieron medir este dominio", result["coverage"])
                self.assertTrue(result["coverageRetryVisible"])
                self.assertEqual(result["pending"]["domain"], "empresa.com")

    def test_ningun_modulo_medido_permite_reintentar_sin_guardarse(self):
        result = self._run({"status": 200, "body": _covered(0, None)})
        self.assertEqual(result["risk"], "Análisis incompleto")
        self.assertIn("Ninguno de los 4 módulos", result["coverage"])
        self.assertTrue(result["coverageRetryVisible"])
        self.assertIsNone(result["pending"])

    def test_reintentar_vuelve_a_escanear_el_mismo_dominio(self):
        result = self._run(
            [
                {"status": 200, "body": _covered(2, None)},
                {"status": 200, "body": _covered(4, 90)},
            ],
            retryCoverage=True,
        )
        self.assertTrue(result["first"]["coverageRetryVisible"])
        self.assertEqual(result["requests"], ["POST /api/v1/scan"] * 2)
        self.assertEqual(json.loads(result["bodies"][1]), {"domain": "empresa.com"})
        self.assertEqual(result["risk"], "Riesgo bajo")
        self.assertEqual(result["score"], "90")
        self.assertEqual(result["coverage"], "")
        self.assertFalse(result["coverageRetryVisible"])

    def test_un_reintento_sin_medicion_descarta_el_pendiente_anterior(self):
        result = self._run(
            [
                {"status": 200, "body": _covered(2, None)},
                {"status": 200, "body": _covered(0, None)},
            ],
            retryCoverage=True,
        )
        self.assertIsNone(result["pending"])

    def test_un_solo_modulo_caido_conserva_el_score(self):
        result = self._run({"status": 200, "body": _covered(3, 90)})
        self.assertEqual(result["risk"], "Riesgo bajo")
        self.assertEqual(result["score"], "90")
        self.assertIn("1 de 4 módulos", result["coverage"])
        self.assertFalse(result["coverageRetryVisible"])


class TestCoberturaEnElPanel(_FrontendCase):
    def _run(self, scan: dict, profile: dict | None = None, **scenario) -> dict:
        return self.run_js(
            docs={
                "users/uid-1": profile or {"plan": "business", "subscriptionStatus": "active"},
                "users/uid-1/domains/empresa.com": {
                    "scanCount": 1,
                    "lastScore": 90,
                    "lastScanAt": "2026-12-20T10:00:00Z",
                },
                "users/uid-1/domains/empresa.com/scans/scan-1": scan,
            },
            **scenario,
        )

    def test_analisis_incompleto_oculta_el_score_y_ofrece_reintentar(self):
        for score in (None, 90):
            with self.subTest(score=score):
                result = self._run(_covered(2, score, "scan-1"))
                self.assertEqual(result["score"], "Análisis incompleto")
                self.assertIn("text-amber-600", result["scoreClass"])
                self.assertNotIn("emerald", result["criticalClass"])
                self.assertIn("Solo 2 de 4 módulos pudieron medir este dominio", result["coverage"])
                self.assertTrue(result["coverageRetryVisible"])
                self.assertIn("N/D", result["domains"])

    def test_reintentar_relanza_el_escaneo(self):
        fresh = {
            **_covered(4, 85),
            "history": {"recorded": True, "scan_id": "scan-2", "scan_count": 2},
        }
        result = self._run(
            _covered(1, None, "scan-1"),
            retryCoverage=True,
            responses={"POST /api/v1/scan": {"status": 200, "body": fresh}},
        )
        self.assertEqual(result["requests"], ["POST /api/v1/scan"])
        self.assertEqual(json.loads(result["bodies"][0]), {"domain": "empresa.com"})
        self.assertEqual(result["score"], "85")
        self.assertEqual(result["coverage"], "")
        self.assertFalse(result["coverageRetryVisible"])

    def test_reintentar_respeta_el_limite_del_plan(self):
        result = self._run(_covered(2, None, "scan-1"), {"plan": "free"}, retryCoverage=True)
        self.assertTrue(result["coverageRetryVisible"])
        self.assertEqual(result["requests"], [])
        self.assertIn("Business o Agencia", result["error"])

    def test_un_modulo_caido_muestra_cobertura_parcial(self):
        result = self._run(_covered(3, 90, "scan-1"))
        self.assertEqual(result["score"], "90")
        self.assertIn("Cobertura parcial: 3 de 4 módulos", result["coverage"])
        self.assertFalse(result["coverageRetryVisible"])

    def test_cobertura_completa_o_ausente_no_avisa(self):
        for scan in (_covered(4, 90, "scan-1"), _scan("scan-1", 90)):
            with self.subTest(coverage=scan.get("coverage")):
                result = self._run(scan)
                self.assertEqual(result["score"], "90")
                self.assertEqual(result["coverage"], "")
                self.assertFalse(result["coverageRetryVisible"])


class TestFuncionesDePagoOcultasDeInicio(_FrontendCase):
    def test_nada_restringido_es_visible_antes_de_conocer_el_plan(self):
        gated = [el for el in self.elements if "data-plan-requerido" in el]
        self.assertTrue(gated)
        for el in gated:
            if el.get("id") == "download-pdf":
                continue  # Lo oculta su panel, que nace con `hidden`.
            with self.subTest(element=el.get("id") or el.get("data-tab")):
                self.assertTrue("hidden" in el or "hidden" in el.get("class", "").split())


class TestOfertaStarter(_FrontendCase):
    def _load(self, profile: dict, *severities: str, **scenario) -> dict:
        scan = _scan("scan-1", 60)
        scan["findings"] = [{"code": f"F_{s}", "severity": s} for s in severities]
        return self.run_js(
            docs={
                "users/uid-1": profile,
                "users/uid-1/domains/empresa.com": {
                    "scanCount": 1,
                    "lastScanAt": "2026-12-20T10:00:00Z",
                },
                "users/uid-1/domains/empresa.com/scans/scan-1": scan,
            },
            **scenario,
        )

    def _assert_sin_oferta(self, state: dict) -> None:
        self.assertFalse(state["planUpsellVisible"])
        self.assertFalse(state["reportsLockVisible"])
        self.assertFalse(state["reportsLocked"])

    def test_free_ve_el_candado_y_la_oferta(self):
        result = self._load({"plan": "free"}, "high", openTab="tab-reportes")
        self.assertTrue(result["planUpsellVisible"])
        self.assertFalse(result["planButtonVisible"])
        self.assertEqual(result["planStatus"], "")
        self.assertTrue(result["reportsTabVisible"])
        self.assertTrue(result["reportsLockVisible"])
        self.assertTrue(result["reportsPanelVisible"])
        self.assertTrue(result["reportsLocked"])
        self.assertFalse(result["reportsUnlocked"])

    def test_free_sin_criticos_no_promete_un_plan_que_no_se_generaria(self):
        result = self._load({"plan": "free"}, "medium")
        self.assertTrue(result["planUpsellVisible"])
        self.assertIn("no requiere plan de acción", result["planStatus"])
        self.assertIn("PDF", result["planStatus"])

    def test_los_planes_de_pago_no_ven_la_oferta(self):
        for profile in (
            {"plan": "starter", "paidAt": "2026-12-01"},
            {"plan": "business", "subscriptionStatus": "active"},
            {"plan": "agencia", "subscriptionStatus": "active"},
        ):
            with self.subTest(plan=profile["plan"]):
                result = self._load(profile, "high", openTab="tab-reportes")
                self._assert_sin_oferta(result)
                self.assertTrue(result["reportsPanelVisible"])
                self.assertTrue(result["reportsUnlocked"])
                self.assertTrue(result["planButtonVisible"])

    def test_con_el_cobro_pendiente_no_se_ofrece_starter(self):
        result = self._load({"plan": "business", "subscriptionStatus": "past_due"}, "high")
        self._assert_sin_oferta(result)
        self.assertFalse(result["reportsTabVisible"])
        self.assertTrue(result["billingVisible"])

    def test_con_el_plan_ilegible_no_se_ofrece_starter(self):
        result = self._load({"plan": "free"}, "high", failReads=["users/uid-1"])
        self._assert_sin_oferta(result)
        self.assertFalse(result["reportsTabVisible"])

    def test_con_un_pago_sin_confirmar_no_se_ofrece_pagar_otra_vez(self):
        result = self._load(
            {"plan": "free"}, "high", url="https://app.example/dashboard.html?checkout=success"
        )
        self.assertIn("aún no aparece confirmado", result["note"])
        self._assert_sin_oferta(result)

    def test_al_confirmarse_el_pago_se_abre_el_reporte(self):
        result = self._load(
            {"plan": "free"},
            "high",
            url="https://app.example/dashboard.html?checkout=success",
            activateAtPoll=2,
            activatedProfile={"plan": "starter", "paidAt": "2026-12-28"},
        )
        self._assert_sin_oferta(result)
        self.assertTrue(result["reportsTabVisible"])
        self.assertTrue(result["reportsUnlocked"])
        self.assertTrue(result["planButtonVisible"])

    def test_la_oferta_lleva_a_paquetes(self):
        links = {el["id"]: el.get("href") for el in self.elements if "id" in el}
        self.assertEqual(links["remediation-upsell"], "paquetes.html")
        self.assertEqual(links["reportes-upsell"], "paquetes.html")
        starter = (ROOT / "paquetes.html").read_text(encoding="utf-8").split("Starter</h2>")[1]
        self.assertIn("$19</p>", starter.split("</article>")[0])


class TestFavicon(unittest.TestCase):
    def test_las_paginas_declaran_un_icono_que_existe(self):
        pages = sorted(ROOT.glob("*.html"))
        self.assertGreaterEqual(len(pages), 9)
        for page in pages:
            with self.subTest(page=page.name):
                html = page.read_text(encoding="utf-8")
                match = re.search(r'<link rel="icon"[^>]*href="([^"]+)"', html)
                self.assertIsNotNone(match)
                self.assertTrue((ROOT / match.group(1)).is_file())


class TestPerfilAntesDeRedirigir(_FrontendCase):
    def test_registro_y_acceso_esperan_a_que_se_guarde(self):
        for action in ("signup", "login"):
            with self.subTest(action=action):
                result = self.run_js(action=action)
                self.assertEqual(
                    result["events"],
                    ["profile:start", "profile:saved", "redirect:dashboard.html"],
                )
                self.assertEqual(result["profile"]["plan"], "free")

    def test_el_registro_conserva_nombre_y_empresa(self):
        profile = self.run_js(action="signup")["profile"]
        self.assertEqual(profile["displayName"], "Ana")
        self.assertEqual(profile["company"], "Acme")

    def test_un_fallo_del_perfil_no_bloquea_el_acceso(self):
        for action in ("signup", "login"):
            with self.subTest(action=action):
                result = self.run_js(action=action, failWrites=True)
                self.assertEqual(
                    result["events"], ["profile:start", "redirect:dashboard.html"]
                )
                self.assertEqual(result["error"], "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
