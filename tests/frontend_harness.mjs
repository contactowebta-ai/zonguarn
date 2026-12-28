/**
 * Arnés de `test_frontend_flows.py`: ejecuta el JS real del panel y del acceso
 * en Node, con un DOM, un Firestore y un `fetch` mínimos en memoria.
 *
 * Python copia este archivo junto a los módulos reales, escribe el escenario en
 * `scenario.json` y lee el resultado (JSON) de la salida estándar.
 */
import { readFileSync } from "node:fs";

const scenario = JSON.parse(readFileSync(new URL("./scenario.json", import.meta.url), "utf8"));
const POLL_INTERVAL_MS = 2_000;
const events = [];
const requests = [];
const bodies = [];
const notices = [];

// console.error es ruido esperado en los escenarios de fallo; stdout es el JSON.
console.error = () => {};

async function settle() {
  for (let i = 0; i < 50; i += 1) await new Promise((resolve) => setImmediate(resolve));
}

/* ─── DOM ─────────────────────────────────────────────────────────────── */

class FakeElement {
  constructor(attrs = {}) {
    this.attrs = { ...attrs };
    this.hidden = "hidden" in attrs;
    this.disabled = false;
    this.className = attrs.class || "";
    this.children = [];
    this.listeners = {};
    this.value = "";
    this.text = "";
    this.innerHTML = "";
    this.style = {};
    const names = () => new Set(this.className.split(/\s+/).filter(Boolean));
    const save = (set) => { this.className = [...set].join(" "); };
    this.classList = {
      contains: (name) => names().has(name),
      add: (...list) => { const set = names(); list.forEach((n) => set.add(n)); save(set); },
      remove: (...list) => { const set = names(); list.forEach((n) => set.delete(n)); save(set); },
      toggle: (name, force) => {
        const on = force === undefined ? !names().has(name) : force;
        if (on) this.classList.add(name);
        else this.classList.remove(name);
      },
    };
  }

  get textContent() { return this.text + this.children.map((c) => c.textContent).join(" "); }
  set textContent(value) { this.children = []; this.text = String(value); }
  getAttribute(name) { return name in this.attrs ? this.attrs[name] : null; }
  hasAttribute(name) { return name in this.attrs; }
  setAttribute(name, value) { this.attrs[name] = String(value); }
  removeAttribute(name) { delete this.attrs[name]; }
  append(...nodes) { this.children.push(...nodes); }
  appendChild(node) { this.children.push(node); }
  replaceChildren(...nodes) { this.text = ""; this.children = nodes; }
  addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); }
  dispatch(type) {
    const event = { type, target: this, currentTarget: this, preventDefault() {} };
    (this.listeners[type] || []).forEach((listener) => listener(event));
  }
  querySelector() { return new FakeElement(); }
  querySelectorAll() { return []; }
  focus() {}
  reset() {}
  remove() {}
}

const elements = (scenario.elements || []).map((attrs) => new FakeElement(attrs));
// Un id que no exista en el HTML devuelve null, como en el navegador.
const byId = (id) => elements.find((el) => el.attrs.id === id) || null;
// La lista de elementos es plana: el texto del aviso está en su propio nodo.
const visibleCheckoutNote = () => (
  !byId("checkout-note") || byId("checkout-note").hidden ? "" : byId("checkout-note-text").textContent
);

globalThis.document = {
  body: new FakeElement(),
  getElementById: byId,
  createElement: () => new FakeElement(),
  addEventListener() {},
  querySelectorAll(selector) {
    const attribute = selector.match(/^\[([\w-]+)\]$/);
    return attribute ? elements.filter((el) => el.hasAttribute(attribute[1])) : [];
  },
};

/* ─── Navegador ───────────────────────────────────────────────────────── */

let href = scenario.url || "https://app.example/dashboard.html";
const navigate = (target) => events.push(`redirect:${target}`);
const memoryStorage = () => {
  const data = new Map();
  return {
    getItem: (key) => (data.has(key) ? data.get(key) : null),
    setItem: (key, value) => data.set(key, String(value)),
    removeItem: (key) => data.delete(key),
  };
};

const PENDING_SCAN_KEY = "zonguarn.pendingScan";
globalThis.sessionStorage = memoryStorage();
if (scenario.pending) {
  const savedAt = Date.now() - (scenario.pendingAgeMs || 0);
  sessionStorage.setItem(PENDING_SCAN_KEY, JSON.stringify({ report: scenario.pending, savedAt }));
}
globalThis.localStorage = memoryStorage();
globalThis.window = {
  location: {
    get href() { return href; },
    set href(target) { navigate(target); },
    get origin() { return new URL(href).origin; },
    assign: navigate,
    replace: navigate,
  },
  history: { replaceState: (_state, _title, url) => { href = String(url); } },
  confirm: () => true,
  matchMedia: () => ({ matches: true }),
  scrollTo() {},
  clearTimeout() {},
  // Los sondeos avanzan sin esperar; el límite de 95 s del escaneo no salta.
  setTimeout(callback, ms) {
    if (ms !== POLL_INTERVAL_MS) return 0;
    notices.push(visibleCheckoutNote());
    if (scenario.activateAtPoll === notices.length) {
      db.docs["users/uid-1"] = { ...db.docs["users/uid-1"], ...scenario.activatedProfile };
    }
    return setImmediate(callback);
  },
};

globalThis.fetch = async (url, init = {}) => {
  const key = `${init.method || "GET"} ${url}`;
  requests.push(key);
  bodies.push(init.body || "");
  if (scenario.offline) throw new TypeError("Failed to fetch");
  // Una lista responde por turnos: primero el fallo, luego el reintento.
  const planned = (scenario.responses || {})[key];
  const reply = (Array.isArray(planned) ? planned.shift() : planned)
    || { status: 404, body: { detail: "sin doble" } };
  return { ok: reply.status < 400, status: reply.status, json: async () => reply.body };
};

/* ─── Firebase (lo consume firebase-stub.js) ──────────────────────────── */

const user = {
  uid: "uid-1",
  email: "ana@empresa.com",
  displayName: "",
  getIdToken: async () => "token",
};
const db = {
  docs: scenario.docs || {},
  beforeRead(path) {
    if ((scenario.failReads || []).includes(path)) throw new Error(`sin permiso: ${path}`);
    if (path === "users/uid-1" && (scenario.failPolls || []).includes(notices.length)) {
      throw new Error("Firestore offline");
    }
  },
  async write(path, data) {
    events.push("profile:start");
    await settle();
    if (scenario.failWrites) throw new Error("permission-denied");
    db.docs[path] = data;
    events.push("profile:saved");
  },
};
globalThis.__firebase = { db, user, authListener: null, currentUser: user };

/* ─── Escenarios ──────────────────────────────────────────────────────── */

function dashboardState() {
  const error = byId("domain-error");
  const shown = (id) => !byId(id).hidden && !byId(id).classList.contains("hidden");
  return {
    note: visibleCheckoutNote(),
    connection: shown("connection-note") ? byId("connection-note-text").textContent : "",
    badge: byId("plan-badge").textContent,
    score: byId("stat-score").textContent,
    scoreClass: byId("stat-score").className,
    criticalClass: byId("stat-critical").className,
    coverage: shown("coverage-note") ? byId("coverage-note-text").textContent : "",
    coverageRetryVisible: shown("coverage-note") && shown("coverage-retry"),
    appVisible: shown("app"),
    resultsVisible: shown("scan-results"),
    emptyVisible: shown("scan-empty"),
    loadingVisible: shown("scan-loading"),
    error: error.classList.contains("hidden") ? "" : error.textContent,
    domains: byId("domain-list").textContent,
    quota: byId("domains-quota").textContent,
    planPanelVisible: shown("remediation-panel"),
    planButtonVisible: shown("remediation-generate-btn"),
    planStatus: byId("remediation-status").textContent,
    rescanVisible: shown("rescan-btn"),
    billingVisible: shown("manage-billing-btn"),
    planUpsellVisible: shown("remediation-upsell"),
    reportsTabVisible: shown("tab-reportes"),
    reportsLockVisible: shown("tab-reportes-lock"),
    reportsPanelVisible: shown("panel-reportes"),
    reportsLocked: shown("reportes-locked"),
    reportsUnlocked: shown("reportes-unlocked"),
    pendingKept: sessionStorage.getItem(PENDING_SCAN_KEY) !== null,
  };
}

async function runDashboard() {
  await import("./dashboard-script.js");
  await globalThis.__firebase.authListener(user);
  await settle();

  const first = dashboardState();

  if (scenario.retry) {
    scenario.failReads = [];
    byId("connection-retry").dispatch("click");
    await settle();
  }
  if (scenario.scanDomain) {
    byId("domain").value = scenario.scanDomain;
    byId("scan-form").dispatch("submit");
    await settle();
  }
  if (scenario.retryCoverage) {
    byId("coverage-retry").dispatch("click");
    await settle();
  }
  if (scenario.openTab) {
    byId(scenario.openTab).dispatch("click");
    await settle();
  }
  if (scenario.generatePlan) {
    byId("remediation-generate-btn").dispatch("click");
    await settle();
  }

  return { ...dashboardState(), first, notices, url: href };
}

async function waitLandingScan() {
  await settle();
  // Un escaneo correcto respeta la pantalla de carga mínima (~1,4 s).
  for (let i = 0; i < 60 && !byId("view-loading").hidden; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

function landingCoverage() {
  return {
    risk: byId("risk-text").textContent,
    riskClass: byId("risk-label").className,
    score: byId("score-value").textContent,
    scoreClass: byId("score-value").className,
    headline: byId("result-headline").textContent,
    coverage: byId("coverage-note").hidden ? "" : byId("coverage-note").textContent,
    coverageRetryVisible: !byId("coverage-retry").hidden,
  };
}

async function runLanding() {
  globalThis.location = { protocol: "https:" };
  await import("./landing-script.js");
  byId("domain").value = "empresa.com";
  byId("scan-form").dispatch("submit");
  await waitLandingScan();
  const first = landingCoverage();
  if (scenario.retryCoverage) {
    byId("coverage-retry").dispatch("click");
    await waitLandingScan();
  }
  return {
    ...landingCoverage(),
    first,
    resultsVisible: !byId("view-results").hidden,
    pending: JSON.parse(sessionStorage.getItem(PENDING_SCAN_KEY)),
    errorVisible: !byId("view-error").hidden,
    message: ["error-code", "error-title", "error-detail"].map((id) => byId(id).textContent).join(" "),
  };
}

async function runAuth() {
  const auth = await import("./auth-client.js");
  const form = new FakeElement();
  const errorNode = new FakeElement({ hidden: "" });
  const account = { email: "ana@empresa.com", password: "secreta1" };
  auth.bindAuthUi({
    form,
    errorNode,
    submitButton: new FakeElement(),
    onSubmit: () => (scenario.action === "signup"
      ? auth.signUpWithEmail({ ...account, name: "Ana", company: "Acme" })
      : auth.signInWithEmail(account)),
  });
  form.dispatch("submit");
  await settle();
  await settle();
  return { error: errorNode.textContent, profile: db.docs["users/uid-1"] || null };
}

const runners = { signup: runAuth, login: runAuth, landing: runLanding };
const result = await (runners[scenario.action] || runDashboard)();
process.stdout.write(JSON.stringify({ ...result, events, requests, bodies }));
