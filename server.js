import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT) || 3000;
const HOST = "0.0.0.0";

const STRIPE_PI = "https://api.stripe.com/v1/payment_intents";
const STRIPE_CHARGES = "https://api.stripe.com/v1/charges";
const RESEND_API = "https://api.resend.com/emails";
const EMAIL_FROM = "Clawlypso <commandes@clawlypso.fr>";
const ADMIN_EMAIL = "clawlypso@gmail.com";
const MAX_PERM_EMAIL_ATTEMPTS = 3;
const ID_RE = /^\d{13}-[0-9a-f]{8}$/;
const WEBHOOK_TOLERANCE_SEC = 300;
const CURRENT_CGV_VERSION = "2026-12-18";
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const bad = (m) => {
  const err = new Error(m);
  err.bad = m;
  throw err;
};
const clean = (s, max) =>
  String(s ?? "")
    .replace(/[\u0000-\u001f]/g, " ")
    .trim()
    .slice(0, max);
const esc = (s) =>
  String(s).replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
  );
const eur = (n) => n.toFixed(2).replace(".", ",") + " €";

// In-memory mock for Cloudflare KV ORDERS binding (lost on container sleep)
const kvStore = new Map();
const ORDERS = {
  async get(key) {
    return kvStore.has(key) ? kvStore.get(key) : null;
  },
  async put(key, value) {
    kvStore.set(key, String(value));
  },
  async list({ prefix = "", limit = 1000 } = {}) {
    const keys = [];
    for (const key of kvStore.keys()) {
      if (key.startsWith(prefix)) {
        keys.push({ name: key });
      }
    }
    keys.sort((a, b) => a.name.localeCompare(b.name));
    return { keys: keys.slice(0, limit) };
  },
};

function getEnv() {
  return {
    ORDERS,
    STRIPE_SECRET_KEY: process.env.STRIPE_SECRET_KEY || "",
    STRIPE_PUBLISHABLE_KEY: process.env.STRIPE_PUBLISHABLE_KEY || "",
    STRIPE_WEBHOOK_SECRET: process.env.STRIPE_WEBHOOK_SECRET || "",
    ADMIN_PASSWORD: process.env.ADMIN_PASSWORD || "",
    RESEND_API_KEY: process.env.RESEND_API_KEY || "",
    APP_ENV: process.env.APP_ENV || "",
    EMAILS_DISABLED: process.env.EMAILS_DISABLED || "",
  };
}

function isStagingEnv(env) {
  return String(env?.APP_ENV || "").trim().toLowerCase() === "staging";
}

function areEmailsDisabled(env) {
  return isStagingEnv(env) || String(env?.EMAILS_DISABLED || "").trim().toLowerCase() === "true";
}

function stripeSecretMode(key) {
  const k = typeof key === "string" ? key.trim() : "";
  if (k.startsWith("sk_live_") || k.startsWith("rk_live_")) return "live";
  if (k.startsWith("sk_test_") || k.startsWith("rk_test_")) return "test";
  return null;
}

function stripePublishableMode(key) {
  const k = typeof key === "string" ? key.trim() : "";
  if (k.startsWith("pk_live_")) return "live";
  if (k.startsWith("pk_test_")) return "test";
  return null;
}

// Renvoie "live" ou "test" uniquement si la clé secrète et la clé publique sont du MÊME mode.
function getStripeMode(env) {
  const secretMode = stripeSecretMode(env && env.STRIPE_SECRET_KEY);
  const pubMode = stripePublishableMode(env && env.STRIPE_PUBLISHABLE_KEY);
  return secretMode && pubMode && secretMode === pubMode ? secretMode : null;
}

// Vrai seulement si l'objet Stripe (ou l'event) a le même mode que nos clés (livemode manquant = faux).
function matchesStripeLivemode(obj, mode) {
  if (!obj || (mode !== "live" && mode !== "test")) return false;
  return mode === "live" ? obj.livemode === true : obj.livemode === false;
}

function validPaymentIntentForOrder(pi, o) {
  const expectedCents = Math.round(Number(o.total) * 100);
  return (
    Boolean(pi) &&
    pi.id === o.paymentIntentId &&
    pi.status === "succeeded" &&
    String(pi.currency || "").toLowerCase() === "eur" &&
    Number(pi.amount_received) === expectedCents &&
    Boolean(pi.metadata) &&
    pi.metadata.order_id === o.id
  );
}

async function catalog() {
  const raw = await fs.readFile(path.join(__dirname, "products.json"), "utf8");
  return JSON.parse(raw);
}

async function stripePaid(env, o) {
  const mode = stripeSecretMode(env.STRIPE_SECRET_KEY);
  if (!mode) {
    return false;
  }
  if (!o.paymentIntentId || !String(o.paymentIntentId).startsWith("pi_")) {
    return false;
  }
  const r = await fetch(STRIPE_PI + "/" + encodeURIComponent(o.paymentIntentId), {
    headers: { Authorization: "Bearer " + env.STRIPE_SECRET_KEY.trim() },
  });
  if (!r.ok) return false;
  const pi = await r.json();
  return matchesStripeLivemode(pi, mode) && validPaymentIntentForOrder(pi, o);
}

function verifyStripeSignatureNode(rawBodyBuffer, sigHeader, secret) {
  if (!sigHeader || !secret || !Buffer.isBuffer(rawBodyBuffer)) return false;
  const parts = String(sigHeader).split(",").map((s) => s.trim());
  let timestamp = "";
  const v1Sigs = [];
  for (const part of parts) {
    const eq = part.indexOf("=");
    if (eq < 1) continue;
    const k = part.slice(0, eq);
    const v = part.slice(eq + 1);
    if (k === "t" && !timestamp) timestamp = v;
    else if (k === "v1" && /^[0-9a-f]{64}$/i.test(v)) v1Sigs.push(v.toLowerCase());
  }
  if (!/^\d+$/.test(timestamp) || !v1Sigs.length) return false;
  const ts = Number(timestamp);
  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - ts) > WEBHOOK_TOLERANCE_SEC) return false;

  const expectedHex = crypto
    .createHmac("sha256", secret)
    .update(timestamp + ".")
    .update(rawBodyBuffer)
    .digest("hex");
  const expectedBuf = Buffer.from(expectedHex, "utf8");
  return v1Sigs.some((sig) => {
    const sigBuf = Buffer.from(sig, "utf8");
    return sigBuf.length === expectedBuf.length && crypto.timingSafeEqual(sigBuf, expectedBuf);
  });
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length === 0 || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

function authed(req, env) {
  const h = req.headers.authorization || "";
  if (!env.ADMIN_PASSWORD || !h.startsWith("Basic ")) return false;
  let p;
  try {
    p = Buffer.from(h.slice(6), "base64").toString("utf8").split(":").slice(1).join(":");
  } catch {
    return false;
  }
  let d = p.length ^ env.ADMIN_PASSWORD.length;
  for (let i = 0; i < p.length; i++) {
    d |= p.charCodeAt(i) ^ (env.ADMIN_PASSWORD.charCodeAt(i) || 0);
  }
  return d === 0;
}

function lines(it) {
  if (it.k !== "set") return ["Accessoire"];
  const l = [it.shape + " · " + it.len.toLowerCase()];
  if (it.mode === "kit") {
    l.push("SIZING KIT OFFERT à ajouter au colis (tailles à recevoir ensuite)");
  } else {
    l.push("Tailles en " + (it.unit === "mm" ? "millimètres" : "numéros de capsules"));
    it.sz.forEach((h, i) =>
      l.push(
        (i ? "Main droite : " : "Main gauche : ") +
          h.join(" · ") +
          "  (pouce · index · majeur · annulaire · auriculaire)"
      )
    );
  }
  if (it.req) l.push("Demande : " + it.req);
  return l;
}

function orderCode(o) {
  return String(o.id || "").slice(-8).toUpperCase();
}

function formatDeliveryBlock(o) {
  const c = o.customer || {};
  const isPickup = o.deliveryMode === "pickup";
  const hasAddress = Boolean(c.address || c.zip || c.city || c.country);
  if (isPickup) {
    return {
      modeLabel: "Retrait sur place",
      hasAddress: false,
      html: "<p><b>Mode de remise :</b> Retrait sur place</p>",
      text: "Mode de remise : Retrait sur place",
    };
  }
  const shipLabel = o.shippingLabel || "LIVRAISON AVEC SUIVI";
  const addressHtml = hasAddress
    ? `<p><b>${esc(c.name || "")}</b><br>${esc(c.address || "")}<br>${esc(c.zip || "")} ${esc(c.city || "")}, ${esc(c.country || "")}${c.phone ? "<br>Tél. : " + esc(c.phone) : ""}</p>`
    : "<p>Adresse non renseignée.</p>";
  const addressText = hasAddress
    ? `${c.name || ""}\n${c.address || ""}\n${c.zip || ""} ${c.city || ""}, ${c.country || ""}${c.phone ? "\nTél. : " + c.phone : ""}`
    : "Adresse non renseignée.";
  return {
    modeLabel: shipLabel,
    hasAddress,
    html: `<p><b>Mode de livraison :</b> ${esc(shipLabel)}</p>${addressHtml}`,
    text: `Mode de livraison : ${shipLabel}\n${addressText}`,
  };
}

function buildOrderEmails(env, o) {
  const code = orderCode(o);
  const c = o.customer || {};
  const items = Array.isArray(o.items) ? o.items : [];
  const createdFr = new Date(o.created || Date.now()).toLocaleString("fr-FR", { timeZone: "Europe/Paris" });
  const cgvFr = o.cgvAcceptedAt ? new Date(o.cgvAcceptedAt).toLocaleString("fr-FR", { timeZone: "Europe/Paris" }) : "";
  const cgvLineHtml = o.cgvVersion ? `<br><b>CGV acceptées :</b> version ${esc(o.cgvVersion)}${cgvFr ? " (le " + esc(cgvFr) + ")" : ""}` : "";
  const cgvLineText = o.cgvVersion ? `CGV acceptées : version ${o.cgvVersion}${cgvFr ? " (le " + cgvFr + ")" : ""}` : "";
  const delivery = formatDeliveryBlock(o);
  const isTest = stripeSecretMode(env && env.STRIPE_SECRET_KEY) === "test";

  const itemsHtml = items.map((it) => {
    const qty = Number(it.qty) > 0 ? Number(it.qty) : 1;
    const unitPrice = Number(it.p) || 0;
    const lineTotal = unitPrice * qty;
    const details = lines(it).map(esc).join("<br>");
    return `<div style="background:#f6f3f3;padding:10px 12px;margin:8px 0;border-left:3px solid #6d0f23">
      <div><b>${esc(it.n)}</b> · Qté : ${qty} · Prix unitaire : ${esc(eur(unitPrice))} · Total ligne : <b>${esc(eur(lineTotal))}</b></div>
      <div style="margin-top:4px;font-size:14px;color:#333">${details}</div>
    </div>`;
  }).join("");

  const itemsText = items.map((it) => {
    const qty = Number(it.qty) > 0 ? Number(it.qty) : 1;
    const unitPrice = Number(it.p) || 0;
    const lineTotal = unitPrice * qty;
    return `- ${it.n} | Qté : ${qty} | Prix unitaire : ${eur(unitPrice)} | Total : ${eur(lineTotal)}\n  ` + lines(it).join("\n  ");
  }).join("\n\n");

  const totalsHtml = `
    <p style="margin:12px 0 4px">Sous-total : <b>${esc(eur(Number(o.sub) || 0))}</b></p>
    <p style="margin:4px 0">${esc(delivery.modeLabel)} : <b>${esc(eur(Number(o.ship) || 0))}</b></p>
    <p style="margin:8px 0 0;font-size:16px">Total payé : <b>${esc(eur(Number(o.total) || 0))}</b></p>`;

  const totalsText = [
    `Sous-total : ${eur(Number(o.sub) || 0)}`,
    `${delivery.modeLabel} : ${eur(Number(o.ship) || 0)}`,
    `Total payé : ${eur(Number(o.total) || 0)}`,
  ].join("\n");

  const customerDeliveryHtml = delivery.hasAddress
    ? `<h3 style="font-size:15px;margin:18px 0 6px">Adresse de livraison</h3>${delivery.html}`
    : (o.deliveryMode === "pickup" ? `<h3 style="font-size:15px;margin:18px 0 6px">Remise</h3>${delivery.html}` : "");
  const customerDeliveryText = delivery.hasAddress
    ? `\nAdresse de livraison :\n${delivery.text}\n`
    : (o.deliveryMode === "pickup" ? `\n${delivery.text}\n` : "");

  const customerPayload = {
    from: EMAIL_FROM,
    to: [c.email],
    reply_to: ADMIN_EMAIL,
    subject: `Confirmation de ta commande Clawlypso #${code}`,
    html: `<!DOCTYPE html><html lang="fr"><body style="font-family:system-ui,-apple-system,sans-serif;color:#111;max-width:620px;margin:0 auto;padding:20px;line-height:1.55">
      <h1 style="font-size:22px;margin:0 0 12px">Merci pour ta commande chez Clawlypso !</h1>
      <p>Bonjour ${esc(c.name || "")},</p>
      <p>Ton paiement est bien confirmé. Toute l’équipe de <b>Clawlypso</b> te remercie pour ta confiance : tes press-on nails vont être préparés à la main avec le plus grand soin.</p>
      <p><b>Numéro de commande :</b> #${esc(code)}<br><b>Date :</b> ${esc(createdFr)}${cgvLineHtml}</p>
      <h3 style="font-size:15px;margin:18px 0 6px">Récapitulatif de ta commande</h3>
      ${itemsHtml}
      ${totalsHtml}
      ${customerDeliveryHtml}
      <p style="margin-top:20px">Si tu as choisi le sizing kit offert ou si tu as la moindre question, réponds simplement à cet e-mail ou écris-moi à <a href="mailto:${ADMIN_EMAIL}">${ADMIN_EMAIL}</a>.</p>
      <p style="margin-top:16px">À très vite,<br><b>Clawlypso</b></p>
    </body></html>`,
    text: [
      `Merci pour ta commande chez Clawlypso !`,
      ``,
      `Bonjour ${c.name || ""},`,
      `Ton paiement est bien confirmé. Tes press-on nails Clawlypso vont être préparés à la main avec le plus grand soin.`,
      ``,
      `Numéro de commande : #${code}`,
      `Date : ${createdFr}`,
      ...(cgvLineText ? [cgvLineText] : []),
      ``,
      `Récapitulatif de ta commande :`,
      itemsText,
      ``,
      totalsText,
      customerDeliveryText,
      `Si tu as la moindre question, réponds à cet e-mail ou écris à ${ADMIN_EMAIL}.`,
      ``,
      `À très vite,`,
      `Clawlypso`,
    ].join("\n"),
  };

  const adminPayload = {
    from: EMAIL_FROM,
    to: [ADMIN_EMAIL],
    reply_to: c.email,
    subject: `Nouvelle commande payée #${code} – ${c.name || "Cliente"} (${eur(Number(o.total) || 0)})`,
    html: `<!DOCTYPE html><html lang="fr"><body style="font-family:system-ui,-apple-system,sans-serif;color:#111;max-width:620px;margin:0 auto;padding:20px;line-height:1.55">
      <h1 style="font-size:20px;margin:0 0 10px">Nouvelle commande payée #${esc(code)}</h1>
      ${isTest ? `<p style="background:#fff3cd;border:1px solid #ffe69c;padding:8px 10px;font-size:13px"><b>Mode test Stripe :</b> paiement de test (aucun débit réel).</p>` : ""}
      <p><b>Date :</b> ${esc(createdFr)}<br><b>Montant payé :</b> ${esc(eur(Number(o.total) || 0))}${cgvLineHtml}</p>
      <h3 style="font-size:15px;margin:16px 0 6px">Coordonnées de la cliente</h3>
      <p><b>${esc(c.name || "")}</b><br>E-mail : ${esc(c.email || "")}${c.phone ? "<br>Téléphone : " + esc(c.phone) : ""}</p>
      <h3 style="font-size:15px;margin:16px 0 6px">Livraison ou retrait</h3>
      ${delivery.html}
      <h3 style="font-size:15px;margin:16px 0 6px">Détail des produits</h3>
      ${itemsHtml}
      ${totalsHtml}
    </body></html>`,
    text: [
      `Nouvelle commande payée #${code}`,
      isTest ? `[MODE TEST STRIPE - paiement de test]` : "",
      `Date : ${createdFr}`,
      `Montant payé : ${eur(Number(o.total) || 0)}`,
      ...(cgvLineText ? [cgvLineText] : []),
      ``,
      `Coordonnées de la cliente :`,
      `Nom : ${c.name || ""}`,
      `E-mail : ${c.email || ""}`,
      c.phone ? `Téléphone : ${c.phone}` : "",
      ``,
      `Livraison ou retrait :`,
      delivery.text,
      ``,
      `Détail des produits :`,
      itemsText,
      ``,
      totalsText,
    ].filter(Boolean).join("\n"),
  };

  return { customerPayload, adminPayload };
}

function emailKeys(kind) {
  return kind === "customer"
    ? {
        sentAt: "customerEmailSentAt",
        permErrors: "customerEmailPermErrors",
        failedAt: "customerEmailFailedAt",
        lastError: "customerEmailError",
      }
    : {
        sentAt: "adminEmailSentAt",
        permErrors: "adminEmailPermErrors",
        failedAt: "adminEmailFailedAt",
        lastError: "adminEmailError",
      };
}

function isEmailFinished(o, kind) {
  const k = emailKeys(kind);
  return Boolean(o[k.sentAt] || o[k.failedAt]);
}

function isRetryableResendStatus(status) {
  return status === 409 || status === 429 || status >= 500;
}

function isPermanentResendStatus(status) {
  return status >= 400 && status < 500 && status !== 401 && status !== 403 && status !== 409 && status !== 429;
}

function formatResendErr(status, errText) {
  const msg = clean(errText, 140);
  return status ? `HTTP ${status}${msg ? " : " + msg : ""}` : (msg || "Erreur réseau");
}

async function recordOrderEmailSent(env, orderId, kind, sentAt) {
  const raw = await env.ORDERS.get("order:" + orderId);
  if (!raw) return null;
  const latest = JSON.parse(raw);
  const k = emailKeys(kind);
  if (!latest[k.sentAt]) {
    latest[k.sentAt] = sentAt;
  }
  delete latest[k.permErrors];
  delete latest[k.failedAt];
  delete latest[k.lastError];
  latest.emailsSent = Boolean(latest.customerEmailSentAt && latest.adminEmailSentAt);
  if (isEmailFinished(latest, "customer") && isEmailFinished(latest, "admin")) {
    delete latest.emailPending;
  } else {
    latest.emailPending = true;
  }
  await env.ORDERS.put("order:" + orderId, JSON.stringify(latest));
  return latest;
}

async function recordOrderEmailFailure(env, orderId, kind, errorMsg, isPermanent) {
  const raw = await env.ORDERS.get("order:" + orderId);
  if (!raw) return null;
  const latest = JSON.parse(raw);
  const k = emailKeys(kind);
  if (latest[k.sentAt]) {
    return latest;
  }
  latest[k.lastError] = clean(errorMsg, 180);
  if (isPermanent) {
    const count = (Number(latest[k.permErrors]) || 0) + 1;
    latest[k.permErrors] = count;
    if (count >= MAX_PERM_EMAIL_ATTEMPTS && !latest[k.failedAt]) {
      latest[k.failedAt] = new Date().toISOString();
    }
  }
  latest.emailsSent = Boolean(latest.customerEmailSentAt && latest.adminEmailSentAt);
  if (isEmailFinished(latest, "customer") && isEmailFinished(latest, "admin")) {
    delete latest.emailPending;
  } else {
    latest.emailPending = true;
  }
  await env.ORDERS.put("order:" + orderId, JSON.stringify(latest));
  return latest;
}

async function sendSingleOrderEmail(env, o, kind, payload) {
  const k = emailKeys(kind);
  if (o[k.sentAt]) return true;
  if (o[k.failedAt]) return false;

  if (areEmailsDisabled(env)) return false;

  const apiKey = typeof env.RESEND_API_KEY === "string" ? env.RESEND_API_KEY.trim() : "";
  if (!apiKey) return false;

  const idempotencyKey = "order-" + o.id + "-" + kind;
  for (let attempt = 0; attempt < 2; attempt++) {
    if (attempt > 0) {
      await sleep(600);
      const rawLatest = await env.ORDERS.get("order:" + o.id);
      if (rawLatest) {
        const latest = JSON.parse(rawLatest);
        if (latest[k.sentAt]) {
          Object.assign(o, latest);
          return true;
        }
        if (latest[k.failedAt]) {
          Object.assign(o, latest);
          return false;
        }
      }
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      const r = await fetch(RESEND_API, {
        method: "POST",
        headers: {
          Authorization: "Bearer " + apiKey,
          "Content-Type": "application/json",
          "Idempotency-Key": idempotencyKey,
        },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });

      if (r.ok) {
        await r.text().catch(() => "");
        const updated = await recordOrderEmailSent(env, o.id, kind, new Date().toISOString());
        if (updated) Object.assign(o, updated);
        return true;
      }

      const errText = await r.text().catch(() => "");
      console.error("Resend email error", kind, o.id, r.status, errText);
      const retryable = isRetryableResendStatus(r.status);
      if (attempt === 0 && retryable) {
        continue;
      }
      const isPermanent = isPermanentResendStatus(r.status);
      const updated = await recordOrderEmailFailure(env, o.id, kind, formatResendErr(r.status, errText), isPermanent);
      if (updated) Object.assign(o, updated);
      return false;
    } catch (err) {
      const msg = err && err.message ? err.message : String(err);
      console.error("Resend fetch error", kind, o.id, msg);
      if (attempt === 0) continue;
      const updated = await recordOrderEmailFailure(env, o.id, kind, formatResendErr(0, msg), false);
      if (updated) Object.assign(o, updated);
      return false;
    } finally {
      clearTimeout(timer);
    }
  }
  return false;
}

async function sendOrderEmails(env, o) {
  if (areEmailsDisabled(env)) return;
  if (!o || o.status !== "paid" || o.emailPending !== true) return;
  if (isEmailFinished(o, "customer") && isEmailFinished(o, "admin")) return;
  const { customerPayload, adminPayload } = buildOrderEmails(env, o);
  await sendSingleOrderEmail(env, o, "customer", customerPayload);
  await sendSingleOrderEmail(env, o, "admin", adminPayload);
}

async function markOrderPaid(env, o) {
  const rawLatest = await env.ORDERS.get("order:" + o.id);
  const latest = rawLatest ? JSON.parse(rawLatest) : o;
  if (latest.status === "pending") {
    latest.status = "paid";
    latest.paidAt = new Date().toISOString();
    latest.emailPending = true;
    await env.ORDERS.put("order:" + latest.id, JSON.stringify(latest));
  }
  Object.assign(o, latest);
  if (o.status === "paid" && o.emailPending === true) {
    await sendOrderEmails(env, o);
  }
}

function adminEmailNotice(o) {
  const perm = [];
  const wait = [];
  if (o.customerEmailFailedAt) {
    perm.push("cliente" + (o.customerEmailError ? " (" + o.customerEmailError + ")" : ""));
  } else if (o.status === "paid" && o.emailPending === true && !o.customerEmailSentAt) {
    const tries = Number(o.customerEmailPermErrors) || 0;
    wait.push("cliente" + (tries ? ` (${tries}/${MAX_PERM_EMAIL_ATTEMPTS})` : "") + (o.customerEmailError ? " (" + o.customerEmailError + ")" : ""));
  }
  if (o.adminEmailFailedAt) {
    perm.push("admin" + (o.adminEmailError ? " (" + o.adminEmailError + ")" : ""));
  } else if (o.status === "paid" && o.emailPending === true && !o.adminEmailSentAt) {
    const tries = Number(o.adminEmailPermErrors) || 0;
    wait.push("admin" + (tries ? ` (${tries}/${MAX_PERM_EMAIL_ATTEMPTS})` : "") + (o.adminEmailError ? " (" + o.adminEmailError + ")" : ""));
  }
  const out = [];
  if (perm.length) {
    out.push(`<p class="em em-err"><b>E-mail non envoyé (échec définitif) :</b> ${perm.map(esc).join(" · ")}</p>`);
  }
  if (wait.length) {
    out.push(`<p class="em em-warn"><b>E-mail en attente de renvoi :</b> ${wait.map(esc).join(" · ")}</p>`);
  }
  return out.join("");
}

function expectedOrderCents(o) {
  return Number(o.amountCents) > 0 ? Number(o.amountCents) : Math.round(Number(o.total) * 100);
}

async function ensurePiIndex(env, piId, orderId) {
  if (!piId || !String(piId).startsWith("pi_") || !ID_RE.test(orderId || "")) return;
  const existing = await env.ORDERS.get("pi:" + piId);
  if (existing !== orderId) {
    await env.ORDERS.put("pi:" + piId, orderId);
  }
}

async function findOrderByPaymentIntent(env, piId, fallbackOrderId = "") {
  if (!piId || !String(piId).startsWith("pi_")) return null;
  const indexedId = await env.ORDERS.get("pi:" + piId);
  if (indexedId && ID_RE.test(indexedId)) {
    const raw = await env.ORDERS.get("order:" + indexedId);
    if (raw) {
      const o = JSON.parse(raw);
      if (o.paymentIntentId === piId) return o;
    }
  }
  if (fallbackOrderId && ID_RE.test(fallbackOrderId)) {
    const raw = await env.ORDERS.get("order:" + fallbackOrderId);
    if (raw) {
      const o = JSON.parse(raw);
      if (o.paymentIntentId === piId) {
        await ensurePiIndex(env, piId, o.id);
        return o;
      }
    }
  }
  const fallbackMode = stripeSecretMode(env.STRIPE_SECRET_KEY);
  if (fallbackMode) {
    try {
      const r = await fetch(STRIPE_PI + "/" + encodeURIComponent(piId), {
        headers: { Authorization: "Bearer " + env.STRIPE_SECRET_KEY.trim() },
      });
      if (r.ok) {
        const pi = await r.json();
        const metaOrderId = pi && pi.metadata && pi.metadata.order_id;
        if (pi && matchesStripeLivemode(pi, fallbackMode) && ID_RE.test(metaOrderId || "")) {
          const raw = await env.ORDERS.get("order:" + metaOrderId);
          if (raw) {
            const o = JSON.parse(raw);
            if (o.paymentIntentId === piId) {
              await ensurePiIndex(env, piId, o.id);
              return o;
            }
          }
        }
      }
    } catch (err) {
      console.error("Stripe PI fallback lookup error", piId, err && err.message ? err.message : String(err));
    }
  }
  return null;
}

async function applyChargeRefundToOrder(env, o, charge, refundEventObj = null) {
  const chargeMode = stripeSecretMode(env.STRIPE_SECRET_KEY);
  if (!charge || !chargeMode || !matchesStripeLivemode(charge, chargeMode)) return false;
  if (String(charge.currency || "").toLowerCase() !== "eur") return false;
  const chargePi = typeof charge.payment_intent === "string" ? charge.payment_intent : "";
  if (!chargePi || chargePi !== o.paymentIntentId) return false;

  const rawLatest = await env.ORDERS.get("order:" + o.id);
  const latest = rawLatest ? JSON.parse(rawLatest) : o;
  if (latest.paymentIntentId !== chargePi) return false;
  const prevJson = JSON.stringify(latest);

  const prevAmountRefunded = Math.max(0, Number(latest.refundedAmountCents) || 0);
  const prevRefundStatus = latest.refundStatus || "none";
  const amountRefunded = Math.max(0, Math.round(Number(charge.amount_refunded) || 0));
  const expectedCents = expectedOrderCents(latest);

  let refundStatus = "none";
  if (amountRefunded > 0) {
    refundStatus = amountRefunded >= expectedCents ? "full" : "partial";
  }

  const nowIso = new Date().toISOString();
  const refundsMap = latest.refunds && typeof latest.refunds === "object" && !Array.isArray(latest.refunds)
    ? { ...latest.refunds }
    : {};

  const upsertRefund = (rf) => {
    if (!rf || typeof rf.id !== "string" || !rf.id.startsWith("re_")) return;
    const prev = refundsMap[rf.id];
    const nextAmount = Math.max(0, Math.round(Number(rf.amount) || 0));
    const nextStatus = clean(rf.status || "", 30);
    if (!prev || prev.amount !== nextAmount || prev.status !== nextStatus) {
      refundsMap[rf.id] = { amount: nextAmount, status: nextStatus, updatedAt: nowIso };
    }
  };

  if (charge.refunds && Array.isArray(charge.refunds.data)) {
    for (const rf of charge.refunds.data) upsertRefund(rf);
  }
  if (refundEventObj) upsertRefund(refundEventObj);

  latest.refundStatus = refundStatus;
  latest.refundedAmountCents = amountRefunded;
  if (Object.keys(refundsMap).length) {
    latest.refunds = refundsMap;
  }
  if (refundStatus !== "none" && (amountRefunded !== prevAmountRefunded || refundStatus !== prevRefundStatus || !latest.refundedAt)) {
    latest.refundedAt = nowIso;
  }

  if (refundEventObj && refundEventObj.status) {
    const st = clean(refundEventObj.status, 30);
    latest.refundLastStatus = st;
    if (st === "failed" || st === "canceled") {
      latest.refundLastError = clean(refundEventObj.failure_reason || "", 140);
    } else if (st === "succeeded") {
      delete latest.refundLastError;
    }
  } else if (charge.refunds && Array.isArray(charge.refunds.data) && charge.refunds.data.length) {
    const sorted = [...charge.refunds.data].sort((a, b) => (Number(b.created) || 0) - (Number(a.created) || 0));
    const newest = sorted[0];
    if (newest && newest.status) {
      const st = clean(newest.status, 30);
      latest.refundLastStatus = st;
      if (st === "failed" || st === "canceled") {
        latest.refundLastError = clean(newest.failure_reason || "", 140);
      } else if (st === "succeeded") {
        delete latest.refundLastError;
      }
    }
  } else if (amountRefunded > 0 && !latest.refundLastStatus) {
    latest.refundLastStatus = "succeeded";
  }

  if (JSON.stringify(latest) !== prevJson) {
    await env.ORDERS.put("order:" + latest.id, JSON.stringify(latest));
  }
  await ensurePiIndex(env, chargePi, latest.id);
  return true;
}

async function handlePaymentIntentCanceled(env, pi) {
  const cancelMode = stripeSecretMode(env.STRIPE_SECRET_KEY);
  if (!pi || !cancelMode || !matchesStripeLivemode(pi, cancelMode)) return;
  if (String(pi.currency || "").toLowerCase() !== "eur") return;
  const fallbackOrderId = pi.metadata && pi.metadata.order_id;
  const o = await findOrderByPaymentIntent(env, pi.id, fallbackOrderId);
  if (!o) return;

  const rawLatest = await env.ORDERS.get("order:" + o.id);
  const latest = rawLatest ? JSON.parse(rawLatest) : o;
  if (latest.status === "pending" && latest.paymentIntentId === pi.id) {
    latest.status = "canceled";
    latest.canceledAt = new Date().toISOString();
    latest.canceledReason = "stripe_canceled";
    await env.ORDERS.put("order:" + latest.id, JSON.stringify(latest));
  }
}

const app = express();
app.set("trust proxy", true);

// Raw body MUST be parsed before express.json() for Stripe signature verification
app.post("/api/webhook", express.raw({ type: "application/json" }), async (req, res) => {
  const env = getEnv();
  const secretMode = stripeSecretMode(env.STRIPE_SECRET_KEY);
  if (!env.ORDERS || !env.STRIPE_WEBHOOK_SECRET || !secretMode) {
    return res
      .status(500)
      .set("Cache-Control", "no-store")
      .json({ error: "Webhook non configuré." });
  }
  const sigHeader = req.get("stripe-signature") || "";
  if (!verifyStripeSignatureNode(req.body, sigHeader, env.STRIPE_WEBHOOK_SECRET)) {
    return res
      .status(400)
      .set("Cache-Control", "no-store")
      .json({ error: "Signature invalide." });
  }

  let event;
  try {
    event = JSON.parse(req.body.toString("utf8"));
  } catch {
    return res
      .status(400)
      .set("Cache-Control", "no-store")
      .json({ error: "Payload invalide." });
  }

  // Le mode de l'événement (test/live) doit être le même que celui de nos clés.
  if (!matchesStripeLivemode(event, secretMode)) {
    return res
      .status(400)
      .set("Cache-Control", "no-store")
      .json({ error: "Mode Stripe incohérent." });
  }

  if (event && event.type === "payment_intent.succeeded") {
    const pi = event.data && event.data.object;
    if (!matchesStripeLivemode(pi, secretMode)) {
      return res
        .status(400)
        .set("Cache-Control", "no-store")
        .json({ error: "Mode Stripe incohérent." });
    }
    const orderId = pi && pi.metadata && pi.metadata.order_id;
    if (ID_RE.test(orderId || "")) {
      const rawOrder = await env.ORDERS.get("order:" + orderId);
      if (rawOrder) {
        const o = JSON.parse(rawOrder);
        if (validPaymentIntentForOrder(pi, o)) {
          await ensurePiIndex(env, pi.id, o.id);
          if (o.status === "pending") {
            await markOrderPaid(env, o);
          } else if (o.status === "paid" && o.emailPending === true) {
            await sendOrderEmails(env, o);
          }
        }
      }
    }
  } else if (event && event.type === "payment_intent.canceled") {
    const pi = event.data && event.data.object;
    if (!matchesStripeLivemode(pi, secretMode)) {
      return res
        .status(400)
        .set("Cache-Control", "no-store")
        .json({ error: "Mode Stripe incohérent." });
    }
    await handlePaymentIntentCanceled(env, pi);
  } else if (event && event.type === "charge.refunded") {
    const charge = event.data && event.data.object;
    if (!matchesStripeLivemode(charge, secretMode)) {
      return res
        .status(400)
        .set("Cache-Control", "no-store")
        .json({ error: "Mode Stripe incohérent." });
    }
    const piId = charge && typeof charge.payment_intent === "string" ? charge.payment_intent : "";
    if (piId) {
      const o = await findOrderByPaymentIntent(env, piId);
      if (o) {
        await applyChargeRefundToOrder(env, o, charge);
      } else {
        console.warn("Webhook charge.refunded: order not found for", piId);
      }
    }
  } else if (event && event.type === "refund.updated") {
    const refund = event.data && event.data.object;
    if (refund && (!refund.currency || String(refund.currency).toLowerCase() === "eur")) {
      const chargeId = typeof refund.charge === "string" ? refund.charge : (refund.charge && refund.charge.id) || "";
      if (chargeId && chargeId.startsWith("ch_")) {
        let chRes;
        try {
          chRes = await fetch(STRIPE_CHARGES + "/" + encodeURIComponent(chargeId), {
            headers: { Authorization: "Bearer " + env.STRIPE_SECRET_KEY.trim() },
          });
        } catch (err) {
          console.error("Stripe charge fetch error", chargeId, err && err.message ? err.message : String(err));
          return res
            .status(502)
            .set("Cache-Control", "no-store")
            .json({ error: "Stripe indisponible." });
        }
        if (chRes.ok) {
          const charge = await chRes.json();
          if (!matchesStripeLivemode(charge, secretMode)) {
            return res
              .status(400)
              .set("Cache-Control", "no-store")
              .json({ error: "Mode Stripe incohérent." });
          }
          const piId = (charge && typeof charge.payment_intent === "string" && charge.payment_intent) || (typeof refund.payment_intent === "string" ? refund.payment_intent : "");
          if (piId) {
            const o = await findOrderByPaymentIntent(env, piId);
            if (o) {
              await applyChargeRefundToOrder(env, o, charge, refund);
            } else {
              console.warn("Webhook refund.updated: order not found for", piId);
            }
          }
        } else if (chRes.status !== 404) {
          console.error("Stripe charge fetch HTTP error", chargeId, chRes.status);
          return res
            .status(502)
            .set("Cache-Control", "no-store")
            .json({ error: "Stripe indisponible." });
        }
      }
    }
  }
  return res.set("Cache-Control", "no-store").json({ received: true });
});

app.use(express.json());
app.use(express.urlencoded({ extended: false }));

app.post("/api/checkout", async (req, res) => {
  const env = getEnv();
  try {
    if (!env.ORDERS || !env.STRIPE_SECRET_KEY || !env.STRIPE_PUBLISHABLE_KEY) {
      bad("La boutique n’est pas encore configurée.");
    }
    const stripeMode = getStripeMode(env);
    if (!stripeMode) {
      bad("Configuration Stripe incohérente : la clé secrète et la clé publique doivent être toutes deux en mode test ou toutes deux en mode live.");
    }
    const b = req.body;
    if (!b || typeof b !== "object") bad("Requête invalide.");
    const cat = await catalog();
    if (!b.cgv || b.cgv.accepted !== true || b.cgv.version !== CURRENT_CGV_VERSION) {
      bad("Tu dois accepter les Conditions Générales de Vente pour passer commande.");
    }
    if (!Array.isArray(b.items) || !b.items.length || b.items.length > 20) {
      bad("Ta commande est vide.");
    }

    const items = [];
    let sub = 0;
    for (const it of b.items) {
      if (!it || typeof it !== "object") bad("Produit invalide.");
      const p = cat.items.find((x) => x.id === it.id);
      if (!p || !p.p) bad("Produit introuvable.");
      const line = { id: p.id, n: p.n, p: p.p, k: p.k };
      if (p.k === "set") {
        if (!cat.shapes.includes(it.shape) || !cat.lengths.includes(it.len)) {
          bad("Forme ou longueur invalide.");
        }
        const allowedLengths =
          cat.shapeLengths && Array.isArray(cat.shapeLengths[it.shape])
            ? cat.shapeLengths[it.shape]
            : cat.lengths;
        if (!allowedLengths.includes(it.len)) {
          bad("Longueur invalide pour cette forme.");
        }
        line.shape = it.shape;
        line.len = it.len;
        line.req = clean(it.req, 300);
        if (it.mode === "has") {
          if (!Array.isArray(it.sz) || it.sz.length !== 2) bad("Tailles invalides.");
          line.mode = "has";
          line.unit = it.unit === "mm" ? "mm" : "caps";
          line.sz = it.sz.map((h) => {
            if (!Array.isArray(h) || h.length !== 5) bad("Tailles invalides.");
            return h.map((v) => clean(v, 5));
          });
          if (line.sz.flat().some((v) => !v)) bad("Renseigne tes 10 tailles.");
        } else {
          line.mode = "kit";
        }
      }
      items.push(line);
      sub += p.p;
    }

    const c = b.customer || {};
    const customer = {
      name: clean(c.name, 80),
      email: clean(c.email, 120),
      phone: clean(c.phone, 20),
      address: clean(c.address, 120),
      zip: clean(c.zip, 10),
      city: clean(c.city, 60),
      country: clean(c.country, 40),
    };
    if (
      !customer.name ||
      !customer.address ||
      !customer.zip ||
      !customer.city ||
      !customer.country
    ) {
      bad("Complète ton adresse de livraison.");
    }
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(customer.email)) {
      bad("Adresse e-mail invalide.");
    }

    const ship = Number(cat.shipping.price) || 0;
    const total = Math.round((sub + ship) * 100) / 100;
    const amountCents = Math.round(total * 100);
    if (amountCents <= 0) bad("Montant invalide.");

    const cgvAcceptedAt = new Date().toISOString();
    const stripeHeaders = {
      Authorization: "Bearer " + env.STRIPE_SECRET_KEY.trim(),
      "Content-Type": "application/x-www-form-urlencoded",
    };

    const existingOrderId = typeof b.existingOrderId === "string" ? b.existingOrderId.trim() : "";
    const existingCheckoutToken = typeof b.existingCheckoutToken === "string" ? b.existingCheckoutToken.trim() : "";
    if (ID_RE.test(existingOrderId) && existingCheckoutToken.length >= 32) {
      const rawExisting = await env.ORDERS.get("order:" + existingOrderId);
      if (rawExisting) {
        let existing = null;
        try { existing = JSON.parse(rawExisting); } catch { existing = null; }
        const tokenMatches =
          existing &&
          typeof existing.checkoutToken === "string" &&
          existing.checkoutToken.length >= 32 &&
          timingSafeHexEqual(existing.checkoutToken, existingCheckoutToken);
        if (tokenMatches && existing.status === "pending" && existing.paymentIntentId && String(existing.paymentIntentId).startsWith("pi_")) {
          const piGet = await fetch(STRIPE_PI + "/" + encodeURIComponent(existing.paymentIntentId), {
            headers: { Authorization: "Bearer " + env.STRIPE_SECRET_KEY.trim() },
          });
          if (piGet.ok) {
            const livePi = await piGet.json();
            if (
              livePi &&
              livePi.id === existing.paymentIntentId &&
              matchesStripeLivemode(livePi, stripeMode) &&
              String(livePi.currency || "").toLowerCase() === "eur" &&
              livePi.metadata &&
              livePi.metadata.order_id === existing.id
            ) {
              if (livePi.status === "succeeded" || livePi.status === "processing") {
                if (livePi.status === "succeeded" && validPaymentIntentForOrder(livePi, existing)) {
                  await markOrderPaid(env, existing);
                }
                return res
                  .status(409)
                  .set("Cache-Control", "no-store")
                  .json({ error: "Ta commande précédente est déjà payée ou en cours de traitement. Actualise la page pour éviter un double paiement." });
              }
              if (livePi.status === "requires_payment_method") {
                const upd = new URLSearchParams();
                upd.set("amount", String(amountCents));
                if (!areEmailsDisabled(env)) upd.set("receipt_email", customer.email);
                upd.set("metadata[cgv_version]", CURRENT_CGV_VERSION);
                upd.set("metadata[cgv_accepted_at]", cgvAcceptedAt);
                const piUpd = await fetch(STRIPE_PI + "/" + encodeURIComponent(existing.paymentIntentId), {
                  method: "POST",
                  headers: stripeHeaders,
                  body: upd.toString(),
                });
                if (!piUpd.ok) {
                  const errText = await piUpd.text().catch(() => "");
                  console.error("Stripe PaymentIntent update error", piUpd.status, errText);
                  return res
                    .status(409)
                    .set("Cache-Control", "no-store")
                    .json({ error: "Impossible de mettre à jour le paiement en cours. Réessaie dans un instant." });
                }
                const updatedPi = await piUpd.json();
                if (!updatedPi.id || !updatedPi.client_secret || Number(updatedPi.amount) !== amountCents) {
                  return res
                    .status(409)
                    .set("Cache-Control", "no-store")
                    .json({ error: "Impossible de mettre à jour le paiement en cours. Réessaie dans un instant." });
                }
                await env.ORDERS.put(
                  "order:" + existing.id,
                  JSON.stringify({
                    ...existing,
                    updatedAt: cgvAcceptedAt,
                    amountCents,
                    total,
                    sub,
                    ship,
                    customer,
                    items,
                    cgvAccepted: true,
                    cgvVersion: CURRENT_CGV_VERSION,
                    cgvAcceptedAt,
                  })
                );
                await ensurePiIndex(env, existing.paymentIntentId, existing.id);
                return res
                  .set("Cache-Control", "no-store")
                  .json({
                    orderId: existing.id,
                    clientSecret: updatedPi.client_secret,
                    publishableKey: env.STRIPE_PUBLISHABLE_KEY.trim(),
                    total,
                    checkoutToken: existing.checkoutToken,
                    reused: true,
                  });
              }
              if (livePi.status === "requires_confirmation" || livePi.status === "requires_action") {
                if (existing.amountCents === amountCents && existing.customer && existing.customer.email === customer.email && livePi.client_secret) {
                  await env.ORDERS.put(
                    "order:" + existing.id,
                    JSON.stringify({
                      ...existing,
                      updatedAt: cgvAcceptedAt,
                      customer,
                      items,
                      cgvAccepted: true,
                      cgvVersion: CURRENT_CGV_VERSION,
                      cgvAcceptedAt,
                    })
                  );
                  await ensurePiIndex(env, existing.paymentIntentId, existing.id);
                  return res
                    .set("Cache-Control", "no-store")
                    .json({
                      orderId: existing.id,
                      clientSecret: livePi.client_secret,
                      publishableKey: env.STRIPE_PUBLISHABLE_KEY.trim(),
                      total,
                      checkoutToken: existing.checkoutToken,
                      reused: true,
                    });
                }
                const piCancel = await fetch(STRIPE_PI + "/" + encodeURIComponent(existing.paymentIntentId) + "/cancel", {
                  method: "POST",
                  headers: stripeHeaders,
                });
                if (!piCancel.ok) {
                  return res
                    .status(409)
                    .set("Cache-Control", "no-store")
                    .json({ error: "Un paiement est déjà en cours pour cette commande. Patiente un instant ou actualise la page." });
                }
                const canceledPi = await piCancel.json();
                if (!canceledPi || canceledPi.status !== "canceled") {
                  return res
                    .status(409)
                    .set("Cache-Control", "no-store")
                    .json({ error: "Un paiement est déjà en cours pour cette commande. Patiente un instant ou actualise la page." });
                }
                await env.ORDERS.put(
                  "order:" + existing.id,
                  JSON.stringify({
                    ...existing,
                    status: "canceled",
                    canceledAt: cgvAcceptedAt,
                    canceledReason: "replaced",
                  })
                );
              } else if (livePi.status === "canceled") {
                await env.ORDERS.put(
                  "order:" + existing.id,
                  JSON.stringify({
                    ...existing,
                    status: "canceled",
                    canceledAt: cgvAcceptedAt,
                    canceledReason: "replaced",
                  })
                );
              } else {
                return res
                  .status(409)
                  .set("Cache-Control", "no-store")
                  .json({ error: "Un paiement est déjà en cours pour cette commande. Patiente un instant ou actualise la page." });
              }
            }
          } else if (piGet.status !== 404) {
            return res
              .status(502)
              .set("Cache-Control", "no-store")
              .json({ error: "Le paiement est indisponible pour le moment." });
          }
        }
      }
    }

    const rev = String(9999999999999 - Date.now()).padStart(13, "0");
    const id = rev + "-" + crypto.randomUUID().slice(0, 8);
    const checkoutToken = (crypto.randomUUID() + crypto.randomUUID()).replace(/-/g, "");

    const form = new URLSearchParams();
    form.set("amount", String(amountCents));
    form.set("currency", "eur");
    form.set("automatic_payment_methods[enabled]", "true");
    if (!areEmailsDisabled(env)) form.set("receipt_email", customer.email);
    form.set("description", "Claw Lypso – commande " + id.slice(-8).toUpperCase());
    form.set("metadata[order_id]", id);
    form.set("metadata[cgv_version]", CURRENT_CGV_VERSION);
    form.set("metadata[cgv_accepted_at]", cgvAcceptedAt);

    const r = await fetch(STRIPE_PI, {
      method: "POST",
      headers: {
        ...stripeHeaders,
        "Idempotency-Key": "checkout-" + id,
      },
      body: form.toString(),
    });
    if (!r.ok) {
      const errText = await r.text().catch(() => "");
      console.error("Stripe PaymentIntent error", r.status, errText);
      return res
        .status(502)
        .set("Cache-Control", "no-store")
        .json({ error: "Le paiement est indisponible pour le moment." });
    }
    const pi = await r.json();
    if (!pi.id || !pi.client_secret) {
      return res
        .status(502)
        .set("Cache-Control", "no-store")
        .json({ error: "Le paiement est indisponible pour le moment." });
    }

    await env.ORDERS.put(
      "order:" + id,
      JSON.stringify({
        id,
        created: new Date().toISOString(),
        status: "pending",
        paymentIntentId: pi.id,
        checkoutToken,
        amountCents,
        total,
        sub,
        ship,
        customer,
        items,
        cgvAccepted: true,
        cgvVersion: CURRENT_CGV_VERSION,
        cgvAcceptedAt,
      })
    );
    await env.ORDERS.put("pi:" + pi.id, id);
    return res
      .set("Cache-Control", "no-store")
      .json({
        orderId: id,
        clientSecret: pi.client_secret,
        publishableKey: env.STRIPE_PUBLISHABLE_KEY.trim(),
        total,
        checkoutToken,
      });
  } catch (e) {
    if (e && e.bad) {
      return res.status(400).set("Cache-Control", "no-store").json({ error: e.bad });
    }
    return res
      .status(500)
      .set("Cache-Control", "no-store")
      .json({ error: "Erreur serveur. Réessaie dans un instant." });
  }
});

app.post("/api/confirm", async (req, res) => {
  const env = getEnv();
  try {
    if (!env.ORDERS || !env.STRIPE_SECRET_KEY) {
      bad("La boutique n’est pas encore configurée.");
    }
    if (!stripeSecretMode(env.STRIPE_SECRET_KEY)) {
      bad("Clé secrète Stripe invalide.");
    }
    const b = req.body || {};
    if (!ID_RE.test(b.orderId || "")) bad("Commande invalide.");
    const raw = await env.ORDERS.get("order:" + b.orderId);
    if (!raw) {
      return res
        .status(404)
        .set("Cache-Control", "no-store")
        .json({ error: "Commande introuvable." });
    }
    const o = JSON.parse(raw);
    if (o.status === "pending" && (await stripePaid(env, o))) {
      await markOrderPaid(env, o);
    } else if (o.status === "paid" && o.emailPending === true) {
      await sendOrderEmails(env, o);
    }
    return res
      .set("Cache-Control", "no-store")
      .json({ paid: o.status === "paid" || o.status === "shipped", canceled: o.status === "canceled" });
  } catch (e) {
    if (e && e.bad) {
      return res.status(400).set("Cache-Control", "no-store").json({ error: e.bad });
    }
    return res
      .status(500)
      .set("Cache-Control", "no-store")
      .json({ error: "Erreur serveur. Réessaie dans un instant." });
  }
});

app.post("/api/custom-request", async (req, res) => {
  const env = getEnv();
  try {
    const b = req.body || {};
    const name = clean(b.name, 80);
    const email = clean(b.email, 120);
    if (!name || !email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
      return res.status(400).json({ error: "Nom et adresse e-mail valide requis." });
    }

    const id = Date.now() + "-" + crypto.randomUUID().slice(0, 8);
    const requestData = {
      id,
      created: new Date().toISOString(),
      name,
      email,
      phone: clean(b.phone, 30),
      project: clean(b.project, 1500),
      colors: clean(b.colors, 200),
      textures: Array.isArray(b.textures) ? b.textures.map((t) => clean(t, 40)).join(", ") : clean(b.textures, 200),
      shape: clean(b.shape, 50),
      len: clean(b.len, 50),
      sizesMode: clean(b.sizesMode, 50),
      sizes: b.sizes || null,
      avoid: clean(b.avoid, 500),
    };

    if (env.ORDERS) {
      await env.ORDERS.put("custom:" + id, JSON.stringify(requestData));
    }

    if (!areEmailsDisabled(env) && env.RESEND_API_KEY) {
      const emailText = [
        `Nouvelle demande sur mesure reçue sur Claw Lypso !`,
        ``,
        `Cliente : ${name}`,
        `E-mail : ${email}`,
        requestData.phone ? `Téléphone : ${requestData.phone}` : "",
        ``,
        `Forme : ${requestData.shape || "À définir"}`,
        `Longueur : ${requestData.len || "À définir"}`,
        `Mode de tailles : ${requestData.sizesMode || "Non précisé"}`,
        requestData.sizes ? `Détail tailles : ${JSON.stringify(requestData.sizes)}` : "",
        ``,
        `Couleurs souhaitées : ${requestData.colors || "Non précisé"}`,
        `Textures & Effets : ${requestData.textures || "Aucun"}`,
        `À éviter : ${requestData.avoid || "Rien de spécifique"}`,
        ``,
        `Description du projet :`,
        requestData.project || "Aucune description libre",
      ].filter(Boolean).join("\n");

      fetch(RESEND_API, {
        method: "POST",
        headers: {
          Authorization: "Bearer " + env.RESEND_API_KEY.trim(),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          from: EMAIL_FROM,
          to: [ADMIN_EMAIL],
          reply_to: email,
          subject: `Nouvelle demande sur mesure Clawlypso – ${name}`,
          text: emailText,
        }),
      }).catch((err) => console.error("Resend custom request error:", err));
    }

    return res.status(200).json({ success: true, id });
  } catch (err) {
    console.error("custom-request error:", err);
    return res.status(500).json({ error: "Erreur serveur. Réessaie dans un instant." });
  }
});

async function sendWithdrawalEmail(env, idempotencyKey, payload) {
  if (areEmailsDisabled(env)) {
    return {
      ok: false,
      error: isStagingEnv(env) ? "E-mails désactivés (staging)" : "E-mails désactivés (EMAILS_DISABLED)",
    };
  }
  const apiKey = typeof env.RESEND_API_KEY === "string" ? env.RESEND_API_KEY.trim() : "";
  if (!apiKey) return { ok: false, error: "RESEND_API_KEY non configurée" };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const r = await fetch(RESEND_API, {
      method: "POST",
      headers: {
        Authorization: "Bearer " + apiKey,
        "Content-Type": "application/json",
        "Idempotency-Key": idempotencyKey,
      },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    if (r.ok) {
      await r.text().catch(() => "");
      return { ok: true };
    }
    const errText = await r.text().catch(() => "");
    console.error("Resend withdrawal error", r.status, errText);
    return { ok: false, error: formatResendErr(r.status, errText) };
  } catch (err) {
    const msg = err && err.message ? err.message : String(err);
    console.error("Resend withdrawal fetch error", msg);
    return { ok: false, error: formatResendErr(0, msg) };
  } finally {
    clearTimeout(timer);
  }
}

app.post("/api/withdrawal", async (req, res) => {
  const env = getEnv();
  try {
    if (!env.ORDERS) bad("La boutique n’est pas encore configurée.");
    const b = req.body;
    if (!b || typeof b !== "object") bad("Requête invalide.");

    if (clean(b.website, 100)) {
      return res
        .set("Cache-Control", "no-store")
        .json({
          ok: true,
          ref: "ENREGISTRE",
          submittedAtFr: new Date().toLocaleString("fr-FR", { timeZone: "Europe/Paris" }),
          emailSent: true,
        });
    }

    const cat = await catalog();
    const rawCode = clean(b.orderCode, 24).toUpperCase();
    const normCode = rawCode.replace(/^#/, "").trim();
    if (!normCode || !/^[A-Z0-9-]{4,24}$/.test(normCode)) {
      bad("Indique un numéro de commande valide.");
    }

    const productId = clean(b.productId, 60);
    const p = cat.items.find((x) => x.id === productId);
    if (!p || p.k !== "acc") {
      bad("Ce produit n’est pas éligible au droit de rétractation en ligne. Les sets personnalisés sont exclus conformément à l’article L. 221-28, 3° du Code de la consommation.");
    }

    const receivedDate = clean(b.receivedDate, 10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(receivedDate)) bad("Indique une date de réception valide.");
    const receivedMs = Date.parse(receivedDate + "T00:00:00Z");
    if (!Number.isFinite(receivedMs) || receivedMs > Date.now() + 86400000) {
      bad("Indique une date de réception valide.");
    }

    const name = clean(b.name, 80);
    const email = clean(b.email, 120);
    const note = clean(b.note, 500);
    if (!name) bad("Indique ton nom et ton prénom.");
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) bad("Adresse e-mail invalide.");

    const now = new Date();
    const submittedAt = now.toISOString();
    const submittedAtFr = now.toLocaleString("fr-FR", { timeZone: "Europe/Paris" });
    const daysSinceReceipt = Math.max(0, Math.floor((now.getTime() - receivedMs) / 86400000));
    const rev = String(9999999999999 - now.getTime()).padStart(13, "0");
    const id = rev + "-" + crypto.randomUUID().slice(0, 8);
    const ref = id.slice(-8).toUpperCase();

    let matchedOrderId = null;
    try {
      const list = await env.ORDERS.list({ prefix: "order:", limit: 100 });
      for (const k of list.keys) {
        const rawOrder = await env.ORDERS.get(k.name);
        if (!rawOrder) continue;
        const o = JSON.parse(rawOrder);
        const oCode = String(o.id || "").slice(-8).toUpperCase();
        const oMail = String(o.customer?.email || "").trim().toLowerCase();
        if (oCode === normCode && oMail === email.toLowerCase()) {
          matchedOrderId = o.id;
          break;
        }
      }
    } catch (err) {
      console.error("Withdrawal order lookup error", err);
    }

    const record = {
      id,
      ref,
      submittedAt,
      submittedAtFr,
      status: "received",
      orderCode: rawCode,
      matchedOrderId,
      productId: p.id,
      productName: p.n,
      receivedDate,
      daysSinceReceipt,
      isLate: daysSinceReceipt > 14,
      customer: { name, email },
      note,
    };
    await env.ORDERS.put("withdrawal:" + id, JSON.stringify(record));

    const customerPayload = {
      from: EMAIL_FROM,
      to: [email],
      reply_to: ADMIN_EMAIL,
      subject: `Accusé de réception de ta rétractation Clawlypso #${ref}`,
      html: `<!DOCTYPE html><html lang="fr"><body style="font-family:system-ui,-apple-system,sans-serif;color:#111;max-width:620px;margin:0 auto;padding:20px;line-height:1.55">
        <h1 style="font-size:21px;margin:0 0 12px">Accusé de réception de ta déclaration de rétractation</h1>
        <p>Bonjour ${esc(name)},</p>
        <p>Ta déclaration de rétractation portant sur un produit standard a bien été enregistrée.</p>
        <div style="background:#f6f3f3;padding:12px 14px;margin:14px 0;border-left:3px solid #6d0f23">
          <div><b>Référence de déclaration :</b> #${esc(ref)}</div>
          <div><b>Date et heure d’enregistrement :</b> ${esc(submittedAtFr)}</div>
          <div><b>Numéro de commande indiqué :</b> ${esc(rawCode)}</div>
          <div><b>Produit standard concerné :</b> ${esc(p.n)}</div>
          <div><b>Date de réception déclarée :</b> ${esc(receivedDate)}</div>
          ${note ? `<div><b>Précisions :</b> ${esc(note)}</div>` : ""}
        </div>
        <p><b>Suite de la procédure :</b> Pour obtenir les modalités pratiques ainsi que l’adresse à laquelle renvoyer ton article, réponds directement à cet e-mail ou écris à <a href="mailto:${ADMIN_EMAIL}">${ADMIN_EMAIL}</a> en rappelant ta référence #${esc(ref)}. Je te communiquerai ces informations personnellement.</p>
        <p style="margin-top:16px">À très vite,<br><b>Clawlypso</b></p>
      </body></html>`,
      text: [
        `Accusé de réception de ta déclaration de rétractation`,
        ``,
        `Bonjour ${name},`,
        `Ta déclaration de rétractation portant sur un produit standard a bien été enregistrée.`,
        ``,
        `Référence de déclaration : #${ref}`,
        `Date et heure d'enregistrement : ${submittedAtFr}`,
        `Numéro de commande indiqué : ${rawCode}`,
        `Produit standard concerné : ${p.n}`,
        `Date de réception déclarée : ${receivedDate}`,
        note ? `Précisions : ${note}` : "",
        ``,
        `Suite de la procédure :`,
        `Pour obtenir les modalités pratiques ainsi que l'adresse à laquelle renvoyer ton article, réponds directement à cet e-mail ou écris à ${ADMIN_EMAIL} en rappelant ta référence #${ref}. Je te communiquerai ces informations personnellement.`,
        ``,
        `Clawlypso`,
      ].filter((l) => l !== undefined && l !== null).join("\n"),
    };

    const matchLine = matchedOrderId
      ? `Commande retrouvée automatiquement : #${matchedOrderId.slice(-8).toUpperCase()} (${matchedOrderId})`
      : `Aucune commande retrouvée automatiquement — vérification manuelle requise.`;
    const adminPayload = {
      from: EMAIL_FROM,
      to: [ADMIN_EMAIL],
      reply_to: email,
      subject: `Nouvelle demande de rétractation #${ref} – ${name} (${p.n})`,
      html: `<!DOCTYPE html><html lang="fr"><body style="font-family:system-ui,-apple-system,sans-serif;color:#111;max-width:620px;margin:0 auto;padding:20px;line-height:1.55">
        <h1 style="font-size:20px;margin:0 0 10px">Nouvelle demande de rétractation #${esc(ref)}</h1>
        ${record.isLate ? `<p style="background:#fff3cd;border:1px solid #ffe69c;padding:8px 10px;font-size:13px"><b>Attention :</b> la date de réception déclarée dépasse 14 jours (${daysSinceReceipt} jours).</p>` : ""}
        <p><b>Date et heure d’enregistrement :</b> ${esc(submittedAtFr)}<br><b>Cliente :</b> ${esc(name)} (${esc(email)})</p>
        <p><b>Numéro de commande indiqué :</b> ${esc(rawCode)}<br><b>Produit :</b> ${esc(p.n)}<br><b>Date de réception déclarée :</b> ${esc(receivedDate)} (${daysSinceReceipt} j)${note ? `<br><b>Précisions :</b> ${esc(note)}` : ""}</p>
        <p style="background:#f6f3f3;padding:10px 12px;font-size:13px">${esc(matchLine)}</p>
        <p>Réponds personnellement à la cliente pour lui communiquer les modalités pratiques et l’adresse de retour.</p>
      </body></html>`,
      text: [
        `Nouvelle demande de rétractation #${ref}`,
        record.isLate ? `[ATTENTION : date de réception déclarée > 14 jours (${daysSinceReceipt} j)]` : "",
        `Date et heure : ${submittedAtFr}`,
        `Cliente : ${name} (${email})`,
        `Commande indiquée : ${rawCode}`,
        `Produit : ${p.n}`,
        `Date de réception déclarée : ${receivedDate} (${daysSinceReceipt} j)`,
        note ? `Précisions : ${note}` : "",
        matchLine,
        `Réponds personnellement à la cliente pour lui communiquer les modalités et l'adresse de retour.`,
      ].filter(Boolean).join("\n"),
    };

    const cRes = await sendWithdrawalEmail(env, "withdrawal-" + id + "-customer", customerPayload);
    const aRes = await sendWithdrawalEmail(env, "withdrawal-" + id + "-admin", adminPayload);
    if (cRes.ok) record.customerEmailSentAt = new Date().toISOString();
    else record.customerEmailError = cRes.error;
    if (aRes.ok) record.adminEmailSentAt = new Date().toISOString();
    else record.adminEmailError = aRes.error;
    await env.ORDERS.put("withdrawal:" + id, JSON.stringify(record));

    return res.set("Cache-Control", "no-store").json({
      ok: true,
      ref,
      submittedAt,
      submittedAtFr,
      productName: p.n,
      emailSent: Boolean(cRes.ok),
    });
  } catch (e) {
    if (e && e.bad) {
      return res.status(400).set("Cache-Control", "no-store").json({ error: e.bad });
    }
    return res
      .status(500)
      .set("Cache-Control", "no-store")
      .json({ error: "Erreur serveur. Réessaie dans un instant." });
  }
});

function orderStatusLabel(o) {
  const label = {
    paid: "PAYÉE – à préparer",
    shipped: "Expédiée",
    pending: "Paiement non terminé",
    canceled: "Annulée (remplacée)",
  };
  if (o.status === "canceled" && o.canceledReason === "stripe_canceled") return "Annulée (Stripe)";
  return label[o.status] || o.status;
}

function adminRefundNotice(o) {
  const out = [];
  const refundedCents = Math.max(0, Number(o.refundedAmountCents) || 0);
  const expectedCents = expectedOrderCents(o);
  const refundedDateFr = o.refundedAt ? new Date(o.refundedAt).toLocaleString("fr-FR", { timeZone: "Europe/Paris" }) : "";
  if (o.refundStatus === "full") {
    out.push(`<p class="em em-err"><b>REMBOURSÉE (${esc(eur(refundedCents / 100))})</b>${refundedDateFr ? " le " + esc(refundedDateFr) : ""} — Ne pas expédier cette commande.</p>`);
  } else if (o.refundStatus === "partial") {
    out.push(`<p class="em em-warn"><b>Remboursement partiel (${esc(eur(refundedCents / 100))} sur ${esc(eur(expectedCents / 100))})</b>${refundedDateFr ? " le " + esc(refundedDateFr) : ""}${o.status === "paid" ? " — Vérifier avant expédition." : ""}</p>`);
  }
  if (o.refundLastStatus === "pending") {
    out.push(`<p class="em em-warn"><b>Remboursement en attente de confirmation Stripe.</b></p>`);
  } else if (o.refundLastStatus === "failed" || o.refundLastStatus === "canceled") {
    out.push(`<p class="em em-err"><b>Dernier remboursement ${o.refundLastStatus === "failed" ? "échoué" : "annulé"}</b>${o.refundLastError ? " (" + esc(o.refundLastError) + ")" : ""}.</p>`);
  }
  return out.join("");
}

async function handleAdmin(req, res) {
  const env = getEnv();
  if (!authed(req, env)) {
    return res
      .status(401)
      .set("WWW-Authenticate", 'Basic realm="Claw Lypso", charset="UTF-8"')
      .send("Mot de passe requis");
  }

  if (req.method === "POST" && req.path === "/admin/ship") {
    const origin = req.headers.origin;
    const expectedOrigin = `${req.protocol}://${req.get("host")}`;
    if (!origin || origin !== expectedOrigin) {
      return res.status(403).send("Refusé");
    }
    const id = req.body?.id;
    if (ID_RE.test(id || "")) {
      const raw = await env.ORDERS.get("order:" + id);
      if (raw) {
        const o = JSON.parse(raw);
        if (o.refundStatus === "full") {
          return res.redirect(303, "/admin?err=refunded");
        }
        if (o.status === "paid") {
          o.status = "shipped";
          await env.ORDERS.put("order:" + id, JSON.stringify(o));
        }
      }
    }
    return res.redirect(303, "/admin");
  }

  if (req.method === "POST" && req.path === "/admin/withdrawal/close") {
    const origin = req.headers.origin;
    const expectedOrigin = `${req.protocol}://${req.get("host")}`;
    if (!origin || origin !== expectedOrigin) {
      return res.status(403).send("Refusé");
    }
    const id = req.body?.id;
    if (ID_RE.test(id || "")) {
      const raw = await env.ORDERS.get("withdrawal:" + id);
      if (raw) {
        const w = JSON.parse(raw);
        w.status = "closed";
        w.closedAt = new Date().toISOString();
        await env.ORDERS.put("withdrawal:" + id, JSON.stringify(w));
      }
    }
    return res.redirect(303, "/admin");
  }

  const list = await env.ORDERS.list({ prefix: "order:", limit: 25 });
  const orders = [];
  let checks = 0;
  for (const k of list.keys) {
    const raw = await env.ORDERS.get(k.name);
    if (!raw) continue;
    const o = JSON.parse(raw);
    if (o.status === "pending" && checks < 8) {
      checks++;
      if (await stripePaid(env, o)) {
        await markOrderPaid(env, o);
      }
    } else if (o.status === "paid" && o.emailPending === true && checks < 8) {
      checks++;
      await sendOrderEmails(env, o);
    }
    orders.push(o);
  }

  const errBanner = req.query.err === "refunded"
    ? `<p class="em em-err"><b>Action refusée :</b> cette commande est intégralement remboursée et ne peut pas être marquée comme expédiée.</p>`
    : "";
  const cards =
    orders
      .map(
        (o) => `<section class="o ${esc(o.status)}${o.refundStatus === "full" ? " refunded" : ""}">
<h2>#${esc(o.id.slice(-8).toUpperCase())} · ${esc(orderStatusLabel(o))}${o.refundStatus === "full" ? " · REMBOURSÉE" : (o.refundStatus === "partial" ? " · Remboursement partiel" : "")}</h2>
<p class="d">${esc(new Date(o.created).toLocaleString("fr-FR", { timeZone: "Europe/Paris" }))} · total ${eur(o.total)} (dont livraison ${eur(o.ship)})${o.cgvVersion ? ` · CGV v${esc(o.cgvVersion)} acceptées${o.cgvAcceptedAt ? " le " + esc(new Date(o.cgvAcceptedAt).toLocaleString("fr-FR", { timeZone: "Europe/Paris" })) : ""}` : ""}</p>
${adminRefundNotice(o)}
${adminEmailNotice(o)}
<p><b>${esc(o.customer.name)}</b><br>${esc(o.customer.address)}<br>${esc(o.customer.zip)} ${esc(o.customer.city)}, ${esc(o.customer.country)}<br>${esc(o.customer.email)}${o.customer.phone ? " · " + esc(o.customer.phone) : ""}</p>
${o.items.map((it) => `<div class="it"><b>${esc(it.n)}</b> – ${eur(it.p)}<br>${lines(it).map(esc).join("<br>")}</div>`).join("")}
${o.status === "paid" && o.refundStatus !== "full" ? `<form method="post" action="/admin/ship"><input type="hidden" name="id" value="${esc(o.id)}"><button>Marquer comme expédiée</button></form>` : ""}
</section>`
      )
      .join("") || "<p>Aucune commande pour l’instant.</p>";

  const wList = await env.ORDERS.list({ prefix: "withdrawal:", limit: 25 });
  const withdrawals = [];
  for (const k of wList.keys) {
    const raw = await env.ORDERS.get(k.name);
    if (raw) withdrawals.push(JSON.parse(raw));
  }
  const wCards =
    withdrawals
      .map(
        (w) => `<section class="o ${w.status === "closed" ? "shipped" : "paid"}">
<h2>Rétractation #${esc(w.ref || String(w.id).slice(-8).toUpperCase())} · ${w.status === "closed" ? "Traitée" : "À traiter"}</h2>
<p class="d">${esc(w.submittedAtFr || w.submittedAt)} · Commande indiquée : ${esc(w.orderCode)} · ${w.matchedOrderId ? "Correspondance : #" + esc(w.matchedOrderId.slice(-8).toUpperCase()) : "Non retrouvée (vérification manuelle)"}</p>
${w.isLate ? `<p class="em em-warn"><b>Date de réception déclarée &gt; 14 jours</b> (${Number(w.daysSinceReceipt) || 0} jours).</p>` : ""}
${w.customerEmailError ? `<p class="em em-err"><b>Accusé cliente non envoyé :</b> ${esc(w.customerEmailError)}</p>` : ""}
<p><b>${esc(w.customer.name)}</b> · ${esc(w.customer.email)}<br>Produit : ${esc(w.productName)} · Reçu le : ${esc(w.receivedDate)}${w.note ? `<br>Précisions : ${esc(w.note)}` : ""}</p>
${w.status !== "closed" ? `<form method="post" action="/admin/withdrawal/close"><input type="hidden" name="id" value="${esc(w.id)}"><button>Marquer comme traitée</button></form>` : ""}
</section>`
      )
      .join("") || "<p>Aucune demande de rétractation pour l’instant.</p>";

  const staging = isStagingEnv(env);
  const stagingBanner = staging
    ? `<div class="stg"><b>ENVIRONNEMENT DE STAGING (white-shape-c6a8-staging)</b> — Données de test isolées. Envoi d’e-mails désactivé (aucun e-mail réel ne partira, même si RESEND_API_KEY est définie).</div>`
    : "";

  return res
    .set({
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex",
    })
    .send(
      `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${staging ? "[STAGING] " : ""}Commandes – Claw Lypso</title>
<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:20px auto;padding:0 16px;color:#111}h1{font-size:22px}.stg{background:#fff8e1;border:2px solid #b26a00;color:#6d4100;padding:12px 14px;margin:0 0 20px;font-size:14px}.o{border:1px solid #ddd;padding:14px;margin:14px 0}.o.paid{border:2px solid #6d0f23}.o.refunded{border:2px solid #9e1b32;background:#fdf6f7}.o.shipped{opacity:.6}.o.pending{background:#faf5f5}h2{font-size:16px;margin:0}.d{color:#666;font-size:14px}.it{background:#f6f3f3;padding:8px 10px;margin:8px 0;overflow-wrap:anywhere}.em{padding:8px 10px;margin:8px 0;font-size:13px;overflow-wrap:anywhere}.em-err{background:#fdecea;border-left:3px solid #9e1b32;color:#6d0f23}.em-warn{background:#fff8e1;border-left:3px solid #b26a00;color:#6d4100}button{padding:10px 14px;background:#000;color:#fff;border:0;cursor:pointer}hr{border:0;border-top:1px solid #ddd;margin:32px 0 24px}</style></head>
<body>${stagingBanner}${errBanner}<h1>Commandes (les 25 dernières)</h1>${cards}<hr><h1>Demandes de rétractation (les 25 dernières)</h1>${wCards}</body></html>`
    );
}

app.all("/admin", handleAdmin);
app.all("/admin/*", handleAdmin);

// Serve official root storefront and customisation pages directly
app.get(["/", "/index.html"], (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.get(["/personnalisation", "/personnalisation.html"], (req, res) => {
  res.sendFile(path.join(__dirname, "personnalisation.html"));
});

// Block direct HTTP access to server/config files
const BLOCKED_PATHS = new Set([
  "/server.js",
  "/_worker.js",
  "/_routes.json",
  "/wrangler.jsonc",
  "/wrangler.staging.jsonc",
  "/wrangler.toml",
  "/package.json",
  "/package-lock.json",
  "/bun.lock",
  "/.env",
  "/.env.example",
  "/.assetsignore",
]);

const BLOCKED_PREFIXES = [
  "/explore",
  "/preview",
  "/preview-atelier",
  "/preview-atelier-noir",
  "/preview-editorial",
  "/preview-luxury",
  "/preview-signature",
];
function isBlockedPreview(pathname) {
  let p;
  try { p = decodeURIComponent(pathname).replace(/\/{2,}/g, "/").toLowerCase(); } catch { return true; }
  return BLOCKED_PREFIXES.some((prefix) => p === prefix || p.startsWith(prefix + "/"));
}

app.use((req, res, next) => {
  const p = req.path.toLowerCase();
  if (
    BLOCKED_PATHS.has(p) ||
    p.startsWith("/.git") ||
    p.startsWith("/.env") ||
    p.startsWith("/.dev.vars") ||
    p.startsWith("/.aistudio") ||
    isBlockedPreview(req.path)
  ) {
    return res.status(404).set({ "Cache-Control": "no-store", "X-Robots-Tag": "noindex" }).send("Not found");
  }
  next();
});

app.use(express.static(__dirname));

app.listen(PORT, HOST, () => {
  console.log(`Claw Lypso server listening on http://${HOST}:${PORT}`);
});
