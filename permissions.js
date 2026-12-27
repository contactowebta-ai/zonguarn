/**
 * Control de acceso por plan (RBAC ligero).
 *
 * Para añadir un plan, súbalo a PLAN_RANK con un entero mayor.
 * En el HTML: data-plan-requerido="business"
 * Opcional:    data-plan-accion="hide" | "disable"   (hide por defecto)
 */
import { collection, doc, getDoc, getDocs, limit, query, where } from "https://www.gstatic.com/firebasejs/11.6.0/firebase-firestore.js";
import { getDb } from "./auth-client.js";

export const PLAN_RANK = Object.freeze({
  free: 0,
  starter: 1,
  business: 2,
  agencia: 3,
});

// Plan de las cuentas recién registradas y de cualquier perfil sin plan.
// "starter" (pago único) ya desbloquea traducción IA y PDF.
export const DEFAULT_PLAN = "free";

/**
 * Dominios que cada plan puede mantener en monitoreo (users/{uid}/domains).
 * Debe coincidir con la oferta comercial de precios.html / paquetes.html.
 */
export const PLAN_DOMAIN_LIMIT = Object.freeze({
  free: 1,
  starter: 1,
  business: 1,
  agencia: 25,
});

export function domainLimitFor(plan) {
  const limit = PLAN_DOMAIN_LIMIT[plan];
  return Number.isInteger(limit) ? limit : PLAN_DOMAIN_LIMIT[DEFAULT_PLAN];
}

export function planRank(plan) {
  return PLAN_RANK[plan] || 0;
}

export function meetsRequiredPlan(userPlan, requiredPlan) {
  if (!requiredPlan) return true;
  return planRank(userPlan) >= planRank(requiredPlan);
}

/**
 * Planes que pueden volver a escanear un dominio ya escaneado. free y starter
 * incluyen solo el escaneo inicial. Espejo de RESCAN_PLANS en domain_registry.py.
 */
export const RESCAN_PLANS = Object.freeze(["business", "agencia"]);

export function canRescan(plan) {
  return RESCAN_PLANS.includes(plan);
}

const ACTIVE_SUBSCRIPTION_STATUSES = Object.freeze(["active", "trialing"]);

/**
 * Plan efectivo a partir del documento users/{uid}.
 *
 * Validación defensiva, espejo de `plan_grants_access` en stripe_billing.py:
 * - business/agencia: la suscripción debe estar activa o en prueba. Con un cobro
 *   pendiente (`past_due`, `unpaid`) el perfil conserva el plan, pero no da acceso.
 * - starter: pago único; basta la evidencia del cobro que deja el webhook
 *   (`paidAt` o un estado activo).
 * Sin eso se trata como free en la interfaz: el servidor lo rechazaría igualmente.
 */
export function effectivePlan(data) {
  const plan = String((data && data.plan) || "").trim().toLowerCase();
  if (!plan) return DEFAULT_PLAN;
  const status = String(data.subscriptionStatus || "").trim().toLowerCase();
  if (ACTIVE_SUBSCRIPTION_STATUSES.includes(status)) return plan;
  return plan === "starter" && data.paidAt ? plan : DEFAULT_PLAN;
}

export async function fetchUserPlan(uid) {
  if (!uid) return DEFAULT_PLAN;
  const snap = await getDoc(doc(getDb(), "users", uid));
  if (!snap.exists()) return DEFAULT_PLAN;
  return effectivePlan(snap.data());
}

export async function fetchUserAccess(user) {
  if (!user?.uid) return null;
  const db = getDb();
  const byUid = await getDoc(doc(db, "users", user.uid));
  if (byUid.exists()) return byUid.data();

  const email = (user.email || "").trim();
  if (!email) return null;

  const snap = await getDocs(
    query(collection(db, "users"), where("email", "==", email), limit(1)),
  );
  if (snap.empty) return null;
  return snap.docs[0].data();
}

function lockElement(el, action) {
  if (action === "disable") {
    el.classList.remove("hidden");
    el.setAttribute("disabled", "");
    el.setAttribute("aria-disabled", "true");
    el.classList.add("opacity-50", "pointer-events-none", "cursor-not-allowed");
    return;
  }
  el.classList.add("hidden");
}

function unlockElement(el) {
  el.classList.remove("hidden");
  el.removeAttribute("disabled");
  el.removeAttribute("aria-disabled");
  el.classList.remove("opacity-50", "pointer-events-none", "cursor-not-allowed");
}

export function applyPlanGates(userPlan, root = document) {
  root.querySelectorAll("[data-plan-requerido]").forEach((el) => {
    const required = el.getAttribute("data-plan-requerido");
    const action = el.getAttribute("data-plan-accion") || "hide";
    if (meetsRequiredPlan(userPlan, required)) {
      unlockElement(el);
    } else {
      lockElement(el, action);
    }
  });
}

export async function initPlanAccess(user, root = document) {
  const plan = user ? await fetchUserPlan(user.uid) : "";
  applyPlanGates(plan, root);
  return plan || DEFAULT_PLAN;
}
