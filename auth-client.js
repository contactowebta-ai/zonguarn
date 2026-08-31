import { getApp, getApps, initializeApp } from "https://www.gstatic.com/firebasejs/11.6.0/firebase-app.js";
import {
  GoogleAuthProvider,
  createUserWithEmailAndPassword,
  getAuth,
  getRedirectResult,
  onAuthStateChanged,
  signInWithEmailAndPassword,
  signInWithRedirect,
  signOut,
  updateProfile,
} from "https://www.gstatic.com/firebasejs/11.6.0/firebase-auth.js";
import {
  collection,
  doc,
  getDoc,
  getDocs,
  getFirestore,
  serverTimestamp,
  setDoc,
} from "https://www.gstatic.com/firebasejs/11.6.0/firebase-firestore.js";
import { firebaseConfig, isFirebaseConfigured } from "./firebase-config.js";
import { getStripe } from "./stripe-prices.js";

const DASHBOARD = "dashboard.html";
const CHECKOUT = "paquetes.html";

const ERROR_MESSAGES = {
  "auth/invalid-credential": "Correo o contraseña incorrectos.",
  "auth/wrong-password": "Correo o contraseña incorrectos.",
  "auth/user-not-found": "No existe una cuenta con ese correo.",
  "auth/email-already-in-use": "Ese correo ya está registrado. Inicie sesión.",
  "auth/weak-password": "La contraseña debe tener al menos 6 caracteres.",
  "auth/invalid-email": "El correo no tiene un formato válido.",
  "auth/too-many-requests": "Demasiados intentos. Espere un momento e intente de nuevo.",
  "auth/network-request-failed": "No hay conexión. Revise su red e intente de nuevo.",
  "auth/popup-blocked": "El navegador bloqueó el acceso con Google. Intente de nuevo.",
  "auth/unauthorized-domain": "Este dominio no está autorizado en Firebase Authentication.",
  "auth/operation-not-allowed": "Este método de acceso no está habilitado en Firebase.",
  "auth/invalid-api-key": "La configuración web de Firebase no es válida.",
};

let authInstance = null;
let firestoreInstance = null;

export function getFirebaseApp() {
  if (!isFirebaseConfigured()) {
    const error = new Error("not-configured");
    error.code = "auth/not-configured";
    throw error;
  }
  return getApps().length ? getApp() : initializeApp(firebaseConfig);
}

export function getFirebaseAuth() {
  if (!authInstance) {
    authInstance = getAuth(getFirebaseApp());
  }
  return authInstance;
}

export function getDb() {
  if (!firestoreInstance) {
    firestoreInstance = getFirestore(getFirebaseApp());
  }
  return firestoreInstance;
}

const DEFAULT_PLAN = "starter";

export async function ensureUserProfile(user, extras = {}) {
  if (!user?.uid) return null;
  const ref = doc(getDb(), "users", user.uid);
  const snap = await getDoc(ref);
  if (snap.exists()) return snap.data();

  const profile = {
    plan: DEFAULT_PLAN,
    email: user.email || extras.email || null,
    displayName: extras.displayName || user.displayName || null,
    company: extras.company || null,
    createdAt: serverTimestamp(),
  };
  await setDoc(ref, profile);
  return profile;
}

export function mapAuthError(error) {
  if (!error) return "No se pudo completar la operación.";
  if (error.code === "auth/popup-closed-by-user" || error.code === "auth/cancelled-popup-request") {
    return "";
  }
  if (error.code === "auth/not-configured") {
    return "Firebase no está configurado. Pegue la config web del proyecto en firebase-config.js.";
  }
  return ERROR_MESSAGES[error.code] || "No se pudo completar la operación. Intente de nuevo.";
}

export function goToDashboard() {
  window.location.assign(DASHBOARD);
}

export function goToCheckout() {
  window.location.href = CHECKOUT;
}

export function watchAuth(callback) {
  try {
    return onAuthStateChanged(getFirebaseAuth(), callback);
  } catch (error) {
    callback(null);
    return () => {};
  }
}

export function getCurrentUser() {
  try {
    return getFirebaseAuth().currentUser;
  } catch {
    return null;
  }
}

export async function signOutCurrentUser() {
  await signOut(getFirebaseAuth());
}

export async function hasActiveSubscription(uid) {
  if (!uid) return false;
  const snap = await getDocs(collection(getDb(), "customers", uid, "subscriptions"));
  return snap.docs.some((doc) => doc.data()?.status === "active");
}

export async function startCheckoutSession(catalogId) {
  const user = getFirebaseAuth().currentUser;
  if (!user) {
    const error = new Error("unauthenticated");
    error.code = "unauthenticated";
    throw error;
  }

  const token = await user.getIdToken();
  const origin = window.location.origin;
  const productId = String(catalogId || "").startsWith("prod_") ? catalogId : "";
  const priceId = String(catalogId || "").startsWith("price_") ? catalogId : "";
  const response = await fetch("/api/v1/checkout/session", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({
      productId,
      priceId,
      customerEmail: user.email || "",
      successUrl: `${origin}/dashboard.html?checkout=success`,
      cancelUrl: `${origin}/paquetes.html?checkout=cancel`,
    }),
  });
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const error = new Error(data?.detail || "No se pudo iniciar el pago.");
    error.code = data?.error || String(response.status);
    throw error;
  }
  if (!data?.sessionId) {
    throw new Error("Stripe no devolvió una sesión de pago.");
  }

  const stripe = await getStripe();
  const { error } = await stripe.redirectToCheckout({ sessionId: data.sessionId });
  if (error) throw error;
}

export async function signUpWithEmail({ name, company, email, password }) {
  const auth = getFirebaseAuth();
  const credential = await createUserWithEmailAndPassword(auth, email, password);
  const trimmedName = (name || "").trim();
  if (trimmedName) {
    await updateProfile(credential.user, { displayName: trimmedName });
  }
  if (company) {
    try {
      localStorage.setItem("zonguarn.company", company.trim());
    } catch {
      /* storage puede estar bloqueado */
    }
  }
  ensureUserProfile(credential.user, {
    displayName: trimmedName,
    company: company || null,
  }).catch((error) => {
    console.error("Detalle del error de Auth:", error);
  });
  return credential.user;
}

export async function signInWithEmail({ email, password }) {
  const auth = getFirebaseAuth();
  const credential = await signInWithEmailAndPassword(auth, email, password);
  ensureUserProfile(credential.user).catch((error) => {
    console.error("Detalle del error de Auth:", error);
  });
  return credential.user;
}

export async function signInWithGoogle() {
  const auth = getFirebaseAuth();
  const provider = new GoogleAuthProvider();
  provider.setCustomParameters({ prompt: "select_account" });
  console.log("Iniciando redirección a Google...");
  await signInWithRedirect(auth, provider);
}

export async function completeGoogleRedirect() {
  const result = await getRedirectResult(getFirebaseAuth());
  if (!result?.user) return null;
  ensureUserProfile(result.user).catch((error) => {
    console.error("Detalle del error de Auth:", error);
  });
  return result.user;
}

export function bindAuthUi({ form, googleButton, errorNode, submitButton, onSubmit }) {
  const setBusy = (busy) => {
    const buttons = [submitButton, googleButton].filter(Boolean);
    buttons.forEach((button) => {
      button.disabled = busy;
      button.classList.toggle("opacity-60", busy);
    });
  };

  const showError = (message) => {
    if (!errorNode) return;
    if (!message) {
      errorNode.hidden = true;
      errorNode.textContent = "";
      return;
    }
    errorNode.hidden = false;
    errorNode.textContent = message;
  };

  const resumeAuthenticated = (user) => {
    if (!user) return;
    setBusy(true);
    ensureUserProfile(user).catch((error) => {
      console.error("Detalle del error de Auth:", error);
    });
    window.location.href = CHECKOUT;
  };

  const run = async (action) => {
    showError("");
    setBusy(true);
    try {
      const user = await action();
      if (user) {
        window.location.href = CHECKOUT;
      }
    } catch (error) {
      showError(mapAuthError(error));
      setBusy(false);
    }
  };

  if (form) {
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      run(onSubmit);
    });
  }

  if (googleButton) {
    googleButton.addEventListener("click", async () => {
      showError("");
      setBusy(true);
      try {
        await signInWithGoogle();
      } catch (error) {
        console.error("Detalle del error de Auth:", error);
        setBusy(false);
        if (errorNode) {
          errorNode.hidden = false;
          errorNode.innerText = "Error: " + (error.code || error.message);
        }
      }
    });
  }

  setBusy(true);
  completeGoogleRedirect()
    .then((redirectUser) => {
      if (redirectUser) {
        window.location.href = CHECKOUT;
        return;
      }
      setBusy(false);
      watchAuth((user) => {
        if (user) {
          resumeAuthenticated(user);
        }
      });
    })
    .catch((error) => {
      console.error("Detalle del error de Auth:", error);
      setBusy(false);
      if (errorNode) {
        errorNode.hidden = false;
        errorNode.innerText = "Error: " + (error.code || error.message);
      }
      watchAuth((user) => {
        if (user) {
          resumeAuthenticated(user);
        }
      });
    });
}
