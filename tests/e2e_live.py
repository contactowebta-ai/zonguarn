"""Prueba E2E visible contra el despliegue de producción.

Actúa como un usuario real: landing, escaneo, login, panel, plan de acción IA
y descarga del PDF. Las credenciales salen solo de TEST_EMAIL y TEST_PASSWORD.

Ejecutar (PowerShell):
    $env:TEST_EMAIL = "..."
    $env:TEST_PASSWORD = "..."
    .\\.venv\\Scripts\\python.exe tests\\e2e_live.py
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import TimeoutError as PlaywrightTimeout
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
BASE_URL = os.environ.get("E2E_BASE_URL", "https://zonguarn.onrender.com").rstrip("/")
SCAN_DOMAIN = os.environ.get("E2E_SCAN_DOMAIN", "wwwebta.com")
ARTIFACTS = ROOT / "e2e-artifacts"
FIRST_PARTY_HOSTS = {
    urlparse(BASE_URL).hostname,
    "zonguarn.onrender.com",
}

# Timeouts holgados: Render puede estar frío y el escaneo es síncrono.
NAV_TIMEOUT_MS = 90_000
SCAN_TIMEOUT_MS = 130_000
DASHBOARD_TIMEOUT_MS = 90_000
AI_TIMEOUT_MS = 120_000
PDF_TIMEOUT_MS = 120_000

# Avisos de terceros que no indican un fallo del producto.
IGNORED_CONSOLE_PATTERNS = (
    re.compile(r"cdn\.tailwindcss\.com should not be used in production", re.I),
    re.compile(r"Download the React DevTools", re.I),
)


def _now_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _is_first_party(url: str) -> bool:
    host = urlparse(url).hostname or ""
    return host in FIRST_PARTY_HOSTS or host.endswith(".onrender.com") and "zonguarn" in host


def _ignored_console(text: str) -> bool:
    if "favicon.ico" in text.lower():
        return True
    return any(pattern.search(text) for pattern in IGNORED_CONSOLE_PATTERNS)


def _is_favicon_404(entry: dict) -> bool:
    return entry.get("status") == 404 and str(entry.get("url") or "").rstrip("/").endswith("/favicon.ico")


class StepResult:
    def __init__(self, step_id: str, title: str) -> None:
        self.step_id = step_id
        self.title = title
        self.status = "pending"
        self.detail = ""
        self.screenshot = ""
        self.console_errors: list[str] = []
        self.http_errors: list[dict] = []
        self.notes: list[str] = []
        self.started = time.perf_counter()
        self.elapsed_s = 0.0

    def finish(self, status: str, detail: str = "") -> None:
        self.status = status
        self.detail = detail
        self.elapsed_s = round(time.perf_counter() - self.started, 2)

    def to_dict(self) -> dict:
        return {
            "id": self.step_id,
            "title": self.title,
            "status": self.status,
            "detail": self.detail,
            "elapsed_s": self.elapsed_s,
            "screenshot": self.screenshot,
            "console_errors": self.console_errors,
            "http_errors": self.http_errors,
            "notes": self.notes,
        }


class E2ESession:
    def __init__(self, page, run_dir: Path) -> None:
        self.page = page
        self.run_dir = run_dir
        self.console_errors: list[str] = []
        self.console_warnings: list[str] = []
        self.http_errors: list[dict] = []
        self.request_failures: list[str] = []
        self.steps: list[StepResult] = []
        self.ux_notes: list[str] = []
        self._attach_listeners()

    def _attach_listeners(self) -> None:
        page = self.page

        def on_console(msg) -> None:
            text = f"{msg.type}: {msg.text}"
            location = msg.location or {}
            url = location.get("url") or ""
            if url:
                text = f"{text} ({url})"
            haystack = f"{msg.text} {url}"
            if msg.type == "error" and not _ignored_console(haystack):
                self.console_errors.append(text)
            elif msg.type == "warning" and not _ignored_console(haystack):
                self.console_warnings.append(text)

        def on_page_error(exc) -> None:
            self.console_errors.append(f"pageerror: {exc}")

        def on_response(response) -> None:
            status = response.status
            if status < 400:
                return
            entry = {
                "status": status,
                "method": response.request.method,
                "url": response.url,
                "resource": response.request.resource_type,
                "first_party": _is_first_party(response.url),
            }
            self.http_errors.append(entry)

        def on_request_failed(request) -> None:
            failure = request.failure or "unknown"
            # Navegaciones canceladas por el propio flujo no son fallos de red.
            if "net::ERR_ABORTED" in str(failure):
                return
            self.request_failures.append(f"{request.method} {request.url} -> {failure}")

        page.on("console", on_console)
        page.on("pageerror", on_page_error)
        page.on("response", on_response)
        page.on("requestfailed", on_request_failed)

    def snapshot_issues(self) -> tuple[list[str], list[dict], list[str]]:
        return (
            list(self.console_errors),
            list(self.http_errors),
            list(self.request_failures),
        )

    def new_issues_since(
        self,
        console_before: list[str],
        http_before: list[dict],
        fail_before: list[str],
    ) -> tuple[list[str], list[dict], list[str]]:
        return (
            self.console_errors[len(console_before) :],
            self.http_errors[len(http_before) :],
            self.request_failures[len(fail_before) :],
        )

    def screenshot(self, name: str) -> str:
        path = self.run_dir / f"{name}.png"
        self.page.screenshot(path=str(path), full_page=True)
        return str(path.relative_to(ROOT)).replace("\\", "/")

    def first_party_http(self, errors: list[dict]) -> list[dict]:
        return [
            item
            for item in errors
            if item.get("first_party") and not _is_favicon_404(item)
        ]


def _visible_text(page, selector: str) -> str:
    locator = page.locator(selector)
    if locator.count() == 0:
        return ""
    try:
        return (locator.first.inner_text(timeout=2_000) or "").strip()
    except PlaywrightTimeout:
        return ""


def _fail_if_network_or_console(step: StepResult, session: E2ESession, console, http, failures) -> bool:
    first_party = session.first_party_http(http)
    third_party = [item for item in http if not item.get("first_party")]
    step.console_errors = console
    step.http_errors = http
    if failures:
        step.notes.append("Fallos de red: " + " | ".join(failures))
    favicon_hits = [item for item in http if _is_favicon_404(item)]
    if favicon_hits:
        step.notes.append("GET /favicon.ico -> 404 (el sitio no declara icono de pestaña).")
    if third_party:
        step.notes.append(
            "HTTP 4xx/5xx de terceros: "
            + " | ".join(f"{item['status']} {item['method']} {item['url']}" for item in third_party)
        )
    problems = []
    if console:
        problems.append("consola: " + " | ".join(console))
    if first_party:
        problems.append(
            "HTTP: "
            + " | ".join(f"{item['status']} {item['method']} {item['url']}" for item in first_party)
        )
    if failures:
        problems.append("red: " + " | ".join(failures))
    if problems:
        step.finish("failed", " ; ".join(problems))
        return True
    return False


def run() -> int:
    email = (os.environ.get("TEST_EMAIL") or "").strip()
    password = os.environ.get("TEST_PASSWORD") or ""

    run_dir = ARTIFACTS / _now_stamp()
    run_dir.mkdir(parents=True, exist_ok=True)

    report = {
        "base_url": BASE_URL,
        "domain": SCAN_DOMAIN,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "credentials_present": bool(email and password),
        "steps": [],
        "ux_notes": [],
        "console_warnings": [],
        "artifacts_dir": str(run_dir.relative_to(ROOT)).replace("\\", "/"),
    }

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            headless=False,
            slow_mo=80,
            args=["--disable-dev-shm-usage"],
        )
        context = browser.new_context(
            accept_downloads=True,
            viewport={"width": 1440, "height": 900},
            locale="es-MX",
        )
        context.set_default_timeout(NAV_TIMEOUT_MS)
        page = context.new_page()
        session = E2ESession(page, run_dir)

        try:
            _step_landing_scan(session)
            login_ok = _step_login(session, email, password)
            if login_ok:
                _step_dashboard(session)
                _step_ai_and_pdf(session, run_dir)
            else:
                skipped_dash = StepResult("3-dashboard", "Panel: plan y dominios")
                skipped_dash.screenshot = session.screenshot("06-dashboard-skipped")
                skipped_dash.finish("failed", "Omitido: el inicio de sesión no se completó.")
                session.steps.append(skipped_dash)
                skipped_ai = StepResult("4-ia-pdf", "Plan de Acción Ejecutivo (IA) y descarga de PDF")
                skipped_ai.screenshot = session.screenshot("08-ia-pdf-skipped")
                skipped_ai.finish("failed", "Omitido: no hay sesión autenticada.")
                session.steps.append(skipped_ai)
        except Exception as exc:  # noqa: BLE001 — el reporte debe recoger cualquier corte
            crash = StepResult("crash", "Ejecución interrumpida")
            crash.screenshot = session.screenshot("99-crash")
            crash.finish("failed", f"{type(exc).__name__}: {exc}")
            session.steps.append(crash)
        finally:
            report["steps"] = [step.to_dict() for step in session.steps]
            report["ux_notes"] = session.ux_notes
            report["console_warnings"] = session.console_warnings
            report["finished_at"] = datetime.now(timezone.utc).isoformat()
            report_path = run_dir / "report.json"
            report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
            latest = ARTIFACTS / "latest-report.json"
            latest.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
            context.close()
            browser.close()

    failed = [step for step in report["steps"] if step["status"] != "passed"]
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 1 if failed else 0


def _step_landing_scan(session: E2ESession) -> None:
    page = session.page
    step = StepResult("1-landing-scan", "Landing + escaneo de dominio real")
    session.steps.append(step)
    before = session.snapshot_issues()

    page.goto(f"{BASE_URL}/", wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
    page.wait_for_selector("#scan-form", timeout=NAV_TIMEOUT_MS)
    page.wait_for_selector("#domain", timeout=NAV_TIMEOUT_MS)
    # Los bloques [data-anim] arrancan en opacity 0; esperar a que entren.
    try:
        page.wait_for_function(
            """() => {
                const nodes = [...document.querySelectorAll('[data-anim]')];
                return nodes.length === 0 || nodes.every((node) => {
                    const opacity = Number(getComputedStyle(node).opacity);
                    return node.classList.contains('is-in') || opacity > 0.95;
                });
            }""",
            timeout=8_000,
        )
    except PlaywrightTimeout:
        step.notes.append("Algunos bloques de la landing siguieron con animación pendiente.")
    step.notes.append(f"Título: {page.title()}")
    session.screenshot("01-landing")

    # Observaciones de UX visibles en la landing, sin alterar el flujo.
    if page.locator("link[rel='icon']").count() == 0:
        session.ux_notes.append(
            "La landing no declara favicon: la pestaña del navegador queda genérica."
        )
    if page.locator("a[href='login.html']").count() == 0:
        session.ux_notes.append("No hay enlace visible a Iniciar sesión en la landing.")

    page.fill("#domain", SCAN_DOMAIN)
    with page.expect_response(
        lambda response: "/api/v1/scan" in response.url and response.request.method == "POST",
        timeout=SCAN_TIMEOUT_MS,
    ) as scan_info:
        page.click("#scan-btn")
        page.wait_for_selector("#view-loading:not([hidden])", timeout=15_000)
        session.screenshot("02-landing-loading")

    scan_response = scan_info.value
    step.notes.append(f"POST /api/v1/scan -> {scan_response.status}")
    if scan_response.status != 200:
        body = ""
        try:
            body = scan_response.text()[:500]
        except Exception:
            body = "(cuerpo no legible)"
        step.screenshot = session.screenshot("03-landing-scan-failed")
        step.finish("failed", f"El escaneo respondió {scan_response.status}: {body}")
        return

    try:
        page.wait_for_selector("#view-results:not([hidden])", timeout=SCAN_TIMEOUT_MS)
    except PlaywrightTimeout:
        error_detail = _visible_text(page, "#error-detail") or _visible_text(page, "#domain-error")
        step.screenshot = session.screenshot("03-landing-scan-timeout")
        step.finish(
            "failed",
            f"No aparecieron resultados. Vista de error: {error_detail or 'ninguna'}",
        )
        return

    # El score anima de 0 al valor final en ~1.5 s; leerlo antes falsea el dato.
    try:
        page.wait_for_function(
            """() => {
                const value = (document.getElementById('score-value')?.textContent || '').trim();
                const title = document.getElementById('score-title')?.textContent || '';
                if (!value) return false;
                if (value === 'N/D') return true;
                return title.includes(`Security Score: ${value} de 100`);
            }""",
            timeout=5_000,
        )
    except PlaywrightTimeout:
        step.notes.append("La animación del Security Score no terminó a tiempo.")

    score = _visible_text(page, "#score-value")
    risk = _visible_text(page, "#risk-text")
    headline = _visible_text(page, "#result-headline")
    coverage = _visible_text(page, "#coverage-note")
    counts = (
        f"C={_visible_text(page, '#count-critical')} "
        f"A={_visible_text(page, '#count-high')} "
        f"M={_visible_text(page, '#count-medium')}"
    )
    step.notes.append(f"Score visible: {score} | {risk} | {headline} | {counts}")
    if coverage:
        step.notes.append(f"Cobertura: {coverage}")
        session.ux_notes.append(
            "El escaneo público terminó con cobertura incompleta: "
            + coverage
        )
    if not score:
        session.ux_notes.append("El Security Score no quedó claramente visible tras el escaneo.")

    locked = page.locator("#findings-counter").inner_text().strip().lower()
    if "bloqueado" in locked:
        session.ux_notes.append(
            "Tras el escaneo gratuito los hallazgos quedan bloqueados: el visitante ve el score "
            "pero no la evidencia. Un SaaS B2B listo para vender suele mostrar al menos 1 hallazgo "
            "completo para demostrar valor antes del registro."
        )

    step.screenshot = session.screenshot("03-landing-results")
    console, http, failures = session.new_issues_since(*before)
    if _fail_if_network_or_console(step, session, console, http, failures):
        return
    if not score:
        step.finish("failed", "Los resultados cargaron, pero #score-value está vacío.")
        return
    step.finish("passed", f"Escaneo de {SCAN_DOMAIN} completado. Score {score}, {risk}.")


def _step_login(session: E2ESession, email: str, password: str) -> bool:
    page = session.page
    step = StepResult("2-login", "Inicio de sesión en /login.html")
    session.steps.append(step)
    before = session.snapshot_issues()

    if not email or not password:
        page.goto(f"{BASE_URL}/login.html", wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
        step.screenshot = session.screenshot("04-login")
        step.finish(
            "failed",
            "Faltan TEST_EMAIL y/o TEST_PASSWORD en el entorno local. No se hardcodearon credenciales.",
        )
        return False

    page.goto(f"{BASE_URL}/login.html", wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
    page.wait_for_selector("#login-form", timeout=NAV_TIMEOUT_MS)
    session.screenshot("04-login")

    page.fill("#email", email)
    page.fill("#password", password)
    page.click("#login-submit")

    try:
        page.wait_for_url(re.compile(r".*/dashboard(\.html)?/?$"), timeout=NAV_TIMEOUT_MS)
    except PlaywrightTimeout:
        auth_error = _visible_text(page, "#auth-error")
        step.screenshot = session.screenshot("05-login-failed")
        console, http, failures = session.new_issues_since(*before)
        detail = auth_error or f"No redirigió al dashboard. URL actual: {page.url}"
        step.console_errors = console
        step.http_errors = http
        step.finish("failed", detail)
        return False

    step.screenshot = session.screenshot("05-login-success")
    console, http, failures = session.new_issues_since(*before)
    # Firebase Auth usa identitytoolkit.googleapis.com: un 400 ahí es credencial inválida.
    auth_http = [
        item
        for item in http
        if "identitytoolkit.googleapis.com" in item["url"] or "securetoken.googleapis.com" in item["url"]
    ]
    if auth_http:
        step.console_errors = console
        step.http_errors = http
        step.finish(
            "failed",
            "Firebase Auth rechazó el acceso: "
            + " | ".join(f"{item['status']} {item['url']}" for item in auth_http),
        )
        return False
    if _fail_if_network_or_console(step, session, console, http, failures):
        return False
    step.finish("passed", f"Sesión iniciada. URL: {page.url}")
    return True


def _step_dashboard(session: E2ESession) -> None:
    page = session.page
    step = StepResult("3-dashboard", "Panel: plan y dominios")
    session.steps.append(step)
    before = session.snapshot_issues()

    if "dashboard" not in page.url:
        page.goto(f"{BASE_URL}/dashboard.html", wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)

    try:
        page.wait_for_selector("#app:not(.hidden)", timeout=DASHBOARD_TIMEOUT_MS)
    except PlaywrightTimeout:
        step.screenshot = session.screenshot("06-dashboard-hidden")
        step.finish("failed", f"El panel no se reveló. URL: {page.url}")
        return

    # El badge arranca en "Plan: —" hasta que Firestore responde.
    try:
        page.wait_for_function(
            """() => {
                const badge = document.getElementById('plan-badge');
                if (!badge) return false;
                const text = (badge.textContent || '').trim();
                return text && text !== 'Plan: —';
            }""",
            timeout=DASHBOARD_TIMEOUT_MS,
        )
    except PlaywrightTimeout:
        step.notes.append("El badge de plan no salió de 'Plan: —'.")

    # Si viene un escaneo de la landing, el panel puede tardar en adoptarlo.
    try:
        page.wait_for_function(
            """() => {
                const loading = document.getElementById('scan-loading');
                const results = document.getElementById('scan-results');
                const empty = document.getElementById('scan-empty');
                const loadingHidden = !loading || loading.hidden;
                const hasResults = results && !results.hidden;
                const isEmpty = empty && !empty.hidden;
                return loadingHidden && (hasResults || isEmpty);
            }""",
            timeout=SCAN_TIMEOUT_MS,
        )
    except PlaywrightTimeout:
        step.notes.append("El resumen del panel siguió en carga más allá del timeout.")

    plan = _visible_text(page, "#plan-badge")
    email = _visible_text(page, "#session-email")
    connection_hidden = page.locator("#connection-note").get_attribute("hidden")
    connection_text = _visible_text(page, "#connection-note-text")
    domain_error = _visible_text(page, "#domain-error")
    step.notes.append(f"Plan: {plan} | sesión: {email or '(sin email visible)'}")
    session.screenshot("06-dashboard-resumen")

    page.click("button[data-tab='dominios']")
    page.wait_for_selector("#panel-dominios:not([hidden])", timeout=15_000)
    caption = _visible_text(page, "#domains-caption")
    quota = _visible_text(page, "#domains-quota")
    domain_items = page.locator("#domain-list li").count()
    step.notes.append(f"Dominios: {caption} | cupo {quota} | filas {domain_items}")
    step.screenshot = session.screenshot("07-dashboard-dominios")

    problems = []
    if "no disponible" in plan.lower():
        problems.append(f"El plan no cargó: {plan}")
    if plan in {"", "Plan: —"}:
        problems.append("El badge de plan no se actualizó.")
    if connection_hidden is None and connection_text:
        problems.append(f"Aviso de conexión: {connection_text}")
    if domain_error:
        problems.append(f"Error de dominio: {domain_error}")
    if "no pudimos" in caption.lower() or "error" in caption.lower():
        problems.append(f"Caption de dominios con error: {caption}")

    console, http, failures = session.new_issues_since(*before)
    step.console_errors = console
    step.http_errors = http
    if _fail_if_network_or_console(step, session, console, http, failures):
        if problems:
            step.detail = step.detail + " ; " + " ; ".join(problems)
        return
    if problems:
        step.finish("failed", " ; ".join(problems))
        return

    if domain_items == 0:
        session.ux_notes.append(
            "El panel no muestra dominios en monitoreo. Un SaaS B2B debería dejar claro "
            "el siguiente paso (añadir dominio) y el cupo del plan sin ambigüedad."
        )

    step.finish(
        "passed",
        f"{plan}. {caption or 'sin caption'}. Dominios listados: {domain_items}.",
    )


def _ensure_scan_ready(session: E2ESession, step: StepResult) -> bool:
    """Deja un escaneo visible en Resumen para poder pedir IA y PDF."""
    page = session.page
    page.click("button[data-tab='resumen']")
    page.wait_for_selector("#panel-resumen:not([hidden])", timeout=10_000)

    results_visible = page.locator("#scan-results").is_visible()
    if results_visible:
        return True

    # Intentar escanear el dominio de prueba desde el panel, como haría el usuario.
    page.fill("#domain", SCAN_DOMAIN)
    page.click("#scan-btn")
    try:
        page.wait_for_selector("#scan-results:not([hidden])", timeout=SCAN_TIMEOUT_MS)
        step.notes.append("Se lanzó un escaneo desde el panel porque Resumen no tenía resultados.")
        return True
    except PlaywrightTimeout:
        error = _visible_text(page, "#domain-error") or _visible_text(page, "#connection-note-text")
        step.notes.append(f"No hubo resultados en Resumen: {error or 'timeout'}")
        return False


def _step_ai_and_pdf(session: E2ESession, run_dir: Path) -> None:
    page = session.page
    step = StepResult("4-ia-pdf", "Plan de Acción Ejecutivo (IA) y descarga de PDF")
    session.steps.append(step)
    before = session.snapshot_issues()

    if "dashboard" not in page.url:
        step.screenshot = session.screenshot("08-ia-pdf-skipped")
        step.finish("failed", "No hay sesión de dashboard; se omiten IA y PDF.")
        return

    if not _ensure_scan_ready(session, step):
        step.screenshot = session.screenshot("08-no-scan")
        step.finish("failed", "No hay un escaneo en el panel para generar IA ni PDF.")
        return

    session.screenshot("08-dashboard-scan")
    plan = _visible_text(page, "#plan-badge")
    remediation_panel = page.locator("#remediation-panel")
    generate_btn = page.locator("#remediation-generate-btn")
    remediation_status = _visible_text(page, "#remediation-status")
    remediation_body = page.locator("#remediation-body")

    ai_ok = False
    ai_detail = ""

    if remediation_body.is_visible() and (_visible_text(page, "#remediation-body")):
        ai_ok = True
        ai_detail = "El plan de acción ya estaba generado y visible."
        step.notes.append(ai_detail)
    elif generate_btn.is_visible():
        try:
            with page.expect_response(
                lambda response: "/remediation" in response.url and response.request.method == "POST",
                timeout=AI_TIMEOUT_MS,
            ) as remediation_info:
                generate_btn.click()
            remediation_response = remediation_info.value
            step.notes.append(
                f"POST {remediation_response.url} -> {remediation_response.status}"
            )
            body_text = ""
            try:
                payload = remediation_response.json()
                body_text = str(payload.get("ai_remediation_md") or "")
            except Exception:
                body_text = remediation_response.text()[:400]
            if remediation_response.status != 200:
                ai_detail = (
                    f"El endpoint de remediación respondió {remediation_response.status}: "
                    f"{body_text[:400]}"
                )
            elif not body_text.strip():
                ai_detail = "El endpoint de remediación respondió 200 pero el plan vino vacío."
            else:
                page.wait_for_selector("#remediation-body:not([hidden])", timeout=15_000)
                visible_plan = _visible_text(page, "#remediation-body")
                if not visible_plan:
                    ai_detail = "La API devolvió el plan, pero #remediation-body quedó vacío."
                else:
                    ai_ok = True
                    ai_detail = f"Plan generado ({len(visible_plan)} caracteres visibles)."
        except PlaywrightTimeout:
            status = _visible_text(page, "#remediation-status")
            ai_detail = f"Timeout esperando el plan de IA. Estado UI: {status or 'vacío'}"
    else:
        hidden_reason = remediation_status or "el botón Generar Plan de Acción Ejecutivo (IA) no está visible"
        if remediation_panel.is_hidden():
            hidden_reason = "el panel de remediación está oculto"
        ai_detail = (
            f"No se pudo generar el plan de IA ({plan}). Motivo UI: {hidden_reason}"
        )
        session.ux_notes.append(
            "El Plan de Acción Ejecutivo no está disponible en este estado de cuenta/escaneo. "
            "En un SaaS B2B el bloqueo por plan debería explicar el upgrade en el mismo lugar, "
            "sin ocultar la acción sin contexto."
        )

    session.screenshot("09-plan-ia")

    pdf_ok = False
    pdf_detail = ""
    reports_tab = page.locator("button[data-tab='reportes']")
    if reports_tab.is_hidden():
        pdf_detail = f"La pestaña Reportes IA está oculta para {plan}."
        session.ux_notes.append(
            "Reportes IA / PDF desaparecen en plan Free. El usuario no ve un candado ni un CTA "
            "de upgrade en esa navegación: el ítem simplemente no está."
        )
    else:
        reports_tab.click()
        page.wait_for_selector("#panel-reportes:not([hidden])", timeout=10_000)
        session.screenshot("10-reportes")
        download_btn = page.locator("#download-pdf")
        if download_btn.is_hidden():
            pdf_detail = "El botón Descargar PDF no está visible."
        else:
            pdf_path = run_dir / "reporte-ejecutivo.pdf"
            try:
                with page.expect_response(
                    lambda response: "/api/v1/report/pdf" in response.url
                    and response.request.method == "POST",
                    timeout=PDF_TIMEOUT_MS,
                ) as pdf_info:
                    with page.expect_download(timeout=PDF_TIMEOUT_MS) as download_info:
                        download_btn.click()
                pdf_response = pdf_info.value
                step.notes.append(f"POST /api/v1/report/pdf -> {pdf_response.status}")
                if pdf_response.status != 200:
                    err_body = ""
                    try:
                        err_body = pdf_response.text()[:500]
                    except Exception:
                        err_body = "(cuerpo no legible)"
                    pdf_detail = f"PDF respondió {pdf_response.status}: {err_body}"
                else:
                    download = download_info.value
                    download.save_as(str(pdf_path))
                    size = pdf_path.stat().st_size if pdf_path.exists() else 0
                    header = pdf_path.read_bytes()[:5] if pdf_path.exists() else b""
                    step.notes.append(f"PDF guardado: {pdf_path.name} ({size} bytes)")
                    if size <= 0:
                        pdf_detail = "El PDF se descargó vacío (0 bytes)."
                    elif header != b"%PDF-":
                        pdf_detail = f"El archivo no parece un PDF (cabecera {header!r}, {size} bytes)."
                    else:
                        pdf_ok = True
                        pdf_detail = f"PDF 200, {size} bytes, cabecera %PDF-."
            except PlaywrightTimeout:
                status = _visible_text(page, "#pdf-status")
                pdf_detail = f"Timeout generando/descargando PDF. Estado UI: {status or 'vacío'}"

    step.screenshot = session.screenshot("11-ia-pdf-final")
    console, http, failures = session.new_issues_since(*before)
    step.console_errors = console
    step.http_errors = http

    # 403 por plan es un fallo funcional del flujo pedido, no un ruido de red a ignorar.
    if _fail_if_network_or_console(step, session, console, http, failures):
        extras = " | ".join(part for part in (ai_detail, pdf_detail) if part)
        if extras:
            step.detail = f"{step.detail} ; {extras}"
        return

    if ai_ok and pdf_ok:
        step.finish("passed", f"{ai_detail} {pdf_detail}")
        return

    problems = []
    if not ai_ok:
        problems.append(ai_detail or "Falló el plan de IA.")
    if not pdf_ok:
        problems.append(pdf_detail or "Falló la descarga del PDF.")
    step.finish("failed", " | ".join(problems))


if __name__ == "__main__":
    sys.exit(run())
