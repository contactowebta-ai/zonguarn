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
  starter: 1,
  business: 2,
  agencia: 3,
});

export const DEFAULT_PLAN = "starter";

export function planRank(plan) {
  return PLAN_RANK[plan] || 0;
}

export function meetsRequiredPlan(userPlan, requiredPlan) {
  if (!requiredPlan) return true;
  return planRank(userPlan) >= planRank(requiredPlan);
}

export async function fetchUserPlan(uid) {
  if (!uid) return DEFAULT_PLAN;
  const snap = await getDoc(doc(getDb(), "users", uid));
  if (!snap.exists()) return DEFAULT_PLAN;
  return snap.data().plan || DEFAULT_PLAN;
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
