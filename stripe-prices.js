/**
 * Catálogo de Stripe (cliente). Solo clave publicable y product IDs.
 * La clave secreta vive en Cloud Functions (STRIPE_SECRET_KEY), nunca aquí.
 */
export const STRIPE_PUBLISHABLE_KEY =
  "pk_live_51U82pT8CGZFUw8pacX4W1GFRUxJ35c8kWUrAlgiiS7LgnxCbrkNk96qZcAoU4Ycx5zqohuRqd3MTdW3yQKIazGDF00lqDKhff0";

export const STRIPE_PRODUCTS = {
  starter: "prod_VtbGasPtzYhAcM",
  business: "prod_VtbHC03ofwbD4j",
  agencia: "prod_VtbHbWFZpjhbQx",
};

export const STRIPE_PRICES = STRIPE_PRODUCTS;

const STRIPE_JS = "https://js.stripe.com/v3/";

function waitForStripeJs() {
  if (typeof window !== "undefined" && typeof window.Stripe === "function") {
    return Promise.resolve();
  }
  return new Promise((resolve, reject) => {
    const existing = document.querySelector(`script[src="${STRIPE_JS}"]`);
    const script = existing || document.createElement("script");
    script.addEventListener("load", () => resolve(), { once: true });
    script.addEventListener("error", () => reject(new Error("No se pudo cargar Stripe.js")), {
      once: true,
    });
    if (!existing) {
      script.src = STRIPE_JS;
      document.head.appendChild(script);
    }
  });
}

export async function getStripe() {
  await waitForStripeJs();
  if (typeof window.Stripe !== "function") {
    throw new Error("Stripe.js no está cargado.");
  }
  return window.Stripe(STRIPE_PUBLISHABLE_KEY);
}
