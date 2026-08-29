/**
 * Pagos Stripe para Zonguarn — Cloud Functions v2
 *
 * Replica lo esencial de la extension "Run Payments with Stripe":
 * - crea una Checkout Session autenticada
 * - el webhook firma y escribe customers/{uid}/subscriptions
 *
 * Secretos (no van en el codigo):
 *   firebase functions:secrets:set STRIPE_SECRET_KEY
 *   firebase functions:secrets:set STRIPE_WEBHOOK_SECRET
 */

import { initializeApp } from "firebase-admin/app";
import { FieldValue, getFirestore } from "firebase-admin/firestore";
import { HttpsError, onCall, onRequest } from "firebase-functions/v2/https";
import { defineSecret } from "firebase-functions/params";
import { logger } from "firebase-functions";
import Stripe from "stripe";

initializeApp();
const db = getFirestore();

const stripeSecretKey = defineSecret("STRIPE_SECRET_KEY");
const stripeWebhookSecret = defineSecret("STRIPE_WEBHOOK_SECRET");

const REGION = "us-central1";

function stripeClient() {
  return new Stripe(stripeSecretKey.value());
}

function normalizeStatus(stripeStatus) {
  if (stripeStatus === "active" || stripeStatus === "trialing" || stripeStatus === "past_due") {
    return "active";
  }
  return "canceled";
}

function productIdOf(price) {
  if (!price) return null;
  return typeof price.product === "string" ? price.product : price.product?.id || null;
}

async function uidFromCustomerId(customerId) {
  if (!customerId) return null;
  const snap = await db
    .collection("customers")
    .where("stripeId", "==", customerId)
    .limit(1)
    .get();
  return snap.empty ? null : snap.docs[0].id;
}

async function getOrCreateCustomer(stripe, { uid, email }) {
  const userRef = db.collection("customers").doc(uid);
  const existing = await userRef.get();
  const storedId = existing.exists ? existing.data()?.stripeId : null;

  if (storedId) {
    try {
      await stripe.customers.retrieve(storedId);
      return storedId;
    } catch (error) {
      logger.warn("Cliente Stripe guardado no existe; se crea uno nuevo.", {
        uid,
        storedId,
        message: error.message,
      });
    }
  }

  const customer = await stripe.customers.create({
    email: email || undefined,
    metadata: { firebaseUID: uid },
  });

  await userRef.set(
    {
      stripeId: customer.id,
      email: email || null,
      createdAt: FieldValue.serverTimestamp(),
    },
    { merge: true },
  );

  return customer.id;
}

async function writeSubscription(uid, subscription) {
  const item = subscription.items?.data?.[0];
  const price = item?.price;
  await db
    .collection("customers")
    .doc(uid)
    .collection("subscriptions")
    .doc(subscription.id)
    .set(
      {
        status: normalizeStatus(subscription.status),
        stripeStatus: subscription.status,
        priceId: price?.id || null,
        productId: productIdOf(price),
        cancelAtPeriodEnd: Boolean(subscription.cancel_at_period_end),
        currentPeriodEnd: subscription.current_period_end || null,
        updatedAt: FieldValue.serverTimestamp(),
      },
      { merge: true },
    );
}

export const createCheckoutSession = onCall(
  {
    region: REGION,
    secrets: [stripeSecretKey],
    cors: true,
  },
  async (request) => {
    if (!request.auth?.uid) {
      throw new HttpsError("unauthenticated", "Inicie sesión para continuar al pago.");
    }

    const priceId = String(request.data?.priceId || "").trim();
    if (!priceId.startsWith("price_")) {
      throw new HttpsError("invalid-argument", "Falta un priceId de Stripe válido.");
    }

    const successUrl = String(request.data?.successUrl || "").trim();
    const cancelUrl = String(request.data?.cancelUrl || "").trim();
    if (!successUrl || !cancelUrl) {
      throw new HttpsError("invalid-argument", "Faltan las URLs de retorno de Checkout.");
    }

    const stripe = stripeClient();
    const uid = request.auth.uid;

    try {
      const price = await stripe.prices.retrieve(priceId);
      const mode = price.type === "recurring" ? "subscription" : "payment";
      const customerId = await getOrCreateCustomer(stripe, {
        uid,
        email: request.auth.token.email || null,
      });

      const session = await stripe.checkout.sessions.create({
        customer: customerId,
        mode,
        line_items: [{ price: priceId, quantity: 1 }],
        client_reference_id: uid,
        metadata: { firebaseUID: uid },
        success_url: successUrl,
        cancel_url: cancelUrl,
        allow_promotion_codes: true,
        ...(mode === "subscription"
          ? { subscription_data: { metadata: { firebaseUID: uid } } }
          : {}),
      });

      if (!session.url) {
        throw new HttpsError("internal", "Stripe no devolvió una URL de Checkout.");
      }

      return { url: session.url, sessionId: session.id };
    } catch (error) {
      if (error instanceof HttpsError) throw error;
      logger.error("createCheckoutSession falló", { message: error.message, uid });
      throw new HttpsError(
        "internal",
        error.message || "No se pudo crear la sesión de pago.",
      );
    }
  },
);

export const stripeWebhook = onRequest(
  {
    region: REGION,
    secrets: [stripeSecretKey, stripeWebhookSecret],
    cors: false,
  },
  async (req, res) => {
    if (req.method !== "POST") {
      res.set("Allow", "POST");
      res.status(405).send("Method Not Allowed");
      return;
    }

    const signature = req.headers["stripe-signature"];
    if (!signature) {
      res.status(400).send("Falta stripe-signature.");
      return;
    }

    const stripe = stripeClient();
    let event;
    try {
      event = stripe.webhooks.constructEvent(
        req.rawBody,
        signature,
        stripeWebhookSecret.value(),
      );
    } catch (error) {
      logger.warn("Firma de webhook inválida", { message: error.message });
      res.status(400).send(`Webhook Error: ${error.message}`);
      return;
    }

    try {
      switch (event.type) {
        case "checkout.session.completed": {
          const session = event.data.object;
          const uid =
            session.client_reference_id ||
            session.metadata?.firebaseUID ||
            (await uidFromCustomerId(session.customer));
          if (!uid) {
            logger.warn("checkout.session.completed sin uid", { sessionId: session.id });
            break;
          }

          if (session.mode === "subscription" && session.subscription) {
            const subscription = await stripe.subscriptions.retrieve(
              session.subscription,
            );
            await writeSubscription(uid, subscription);
          }

          if (session.mode === "payment") {
            await db
              .collection("customers")
              .doc(uid)
              .collection("payments")
              .doc(session.id)
              .set(
                {
                  status: session.payment_status || "paid",
                  amountTotal: session.amount_total,
                  currency: session.currency,
                  createdAt: FieldValue.serverTimestamp(),
                },
                { merge: true },
              );
          }
          break;
        }

        case "customer.subscription.updated":
        case "customer.subscription.deleted": {
          const subscription = event.data.object;
          const uid =
            subscription.metadata?.firebaseUID ||
            (await uidFromCustomerId(subscription.customer));
          if (!uid) {
            logger.warn("evento de suscripción sin uid", {
              type: event.type,
              subscriptionId: subscription.id,
            });
            break;
          }
          await writeSubscription(uid, subscription);
          break;
        }

        default:
          break;
      }

      res.status(200).json({ received: true });
    } catch (error) {
      logger.error("Error al procesar webhook", {
        type: event.type,
        message: error.message,
      });
      res.status(500).send("Error interno al procesar el webhook.");
    }
  },
);
