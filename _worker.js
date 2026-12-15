/* Claw Lypso – serveur de la boutique (Cloudflare Pages, mode avancé).
   Réglages à créer dans Cloudflare :
   - ORDERS : liaison vers un espace KV (stocke les commandes)
   - STRIPE_SECRET_KEY (secret) : clé secrète de test Stripe (sk_test_...)
   - STRIPE_PUBLISHABLE_KEY : clé publique de test Stripe (pk_test_...)
   - STRIPE_WEBHOOK_SECRET (secret) : secret de signature du webhook Stripe (whsec_...)
   - ADMIN_PASSWORD (secret) : mot de passe de la page /admin */

const STRIPE_PI = "https://api.stripe.com/v1/payment_intents";
const ID_RE = /^\d{13}-[0-9a-f]{8}$/;
const WEBHOOK_TOLERANCE_SEC = 300;
const bad = (m) => { throw { bad: m }; };
const clean = (s, max) => String(s ?? "").replace(/[\u0000-\u001f]/g, " ").trim().slice(0, max);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const eur = (n) => n.toFixed(2).replace(".", ",") + " €";
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
const enc = new TextEncoder();

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    try {
      if (url.pathname === "/api/checkout" && req.method === "POST") return await checkout(req, env);
      if (url.pathname === "/api/confirm" && req.method === "POST") return await confirmPay(req, env);
      if (url.pathname === "/api/webhook" && req.method === "POST") return await stripeWebhook(req, env);
      if (url.pathname === "/admin" || url.pathname.startsWith("/admin/")) return await admin(req, env, url);
    } catch (e) {
      if (e && e.bad) return json({ error: e.bad }, 400);
      return json({ error: "Erreur serveur. Réessaie dans un instant." }, 500);
    }
    return env.ASSETS.fetch(req);
  },
};

async function catalog(env, req) {
  const r = await env.ASSETS.fetch(new Request(new URL("/products.json", req.url)));
  return r.json();
}

function isTestStripeConfig(env) {
  return (
    typeof env.STRIPE_SECRET_KEY === "string" &&
    env.STRIPE_SECRET_KEY.startsWith("sk_test_") &&
    typeof env.STRIPE_PUBLISHABLE_KEY === "string" &&
    env.STRIPE_PUBLISHABLE_KEY.startsWith("pk_test_")
  );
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

async function stripePaid(env, o) {
  if (!env.STRIPE_SECRET_KEY || !env.STRIPE_SECRET_KEY.startsWith("sk_test_")) return false;
  if (!o.paymentIntentId || !String(o.paymentIntentId).startsWith("pi_")) return false;
  const r = await fetch(STRIPE_PI + "/" + encodeURIComponent(o.paymentIntentId), {
    headers: { Authorization: "Bearer " + env.STRIPE_SECRET_KEY },
  });
  if (!r.ok) return false;
  const pi = await r.json();
  return validPaymentIntentForOrder(pi, o);
}

async function checkout(req, env) {
  if (!env.ORDERS || !env.STRIPE_SECRET_KEY || !env.STRIPE_PUBLISHABLE_KEY) {
    bad("La boutique n’est pas encore configurée.");
  }
  if (!isTestStripeConfig(env)) {
    bad("Seules les clés de test Stripe sont autorisées pour le moment.");
  }
  let b;
  try { b = await req.json(); } catch { bad("Requête invalide."); }
  const cat = await catalog(env, req);
  if (!Array.isArray(b.items) || !b.items.length || b.items.length > 20) bad("Ta commande est vide.");

  // Les prix viennent TOUJOURS du catalogue du serveur, jamais du navigateur.
  const items = [];
  let sub = 0;
  for (const it of b.items) {
    const p = cat.items.find((x) => x.id === it.id);
    if (!p || !p.p) bad("Produit introuvable.");
    const line = { id: p.id, n: p.n, p: p.p, k: p.k };
    if (p.k === "set") {
      if (!cat.shapes.includes(it.shape) || !cat.lengths.includes(it.len)) bad("Forme ou longueur invalide.");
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
      } else line.mode = "kit";
    }
    items.push(line);
    sub += p.p;
  }

  const c = b.customer || {};
  const customer = {
    name: clean(c.name, 80), email: clean(c.email, 120), phone: clean(c.phone, 20),
    address: clean(c.address, 120), zip: clean(c.zip, 10), city: clean(c.city, 60), country: clean(c.country, 40),
  };
  if (!customer.name || !customer.address || !customer.zip || !customer.city || !customer.country) bad("Complète ton adresse de livraison.");
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(customer.email)) bad("Adresse e-mail invalide.");

  const ship = Number(cat.shipping.price) || 0;
  const total = Math.round((sub + ship) * 100) / 100;
  const amountCents = Math.round(total * 100);
  if (amountCents <= 0) bad("Montant invalide.");

  const rev = String(9999999999999 - Date.now()).padStart(13, "0"); // les commandes récentes apparaissent en premier
  const id = rev + "-" + crypto.randomUUID().slice(0, 8);

  const form = new URLSearchParams();
  form.set("amount", String(amountCents));
  form.set("currency", "eur");
  form.set("automatic_payment_methods[enabled]", "true");
  form.set("receipt_email", customer.email);
  form.set("description", "Claw Lypso – commande " + id.slice(-8).toUpperCase());
  form.set("metadata[order_id]", id);

  const r = await fetch(STRIPE_PI, {
    method: "POST",
    headers: {
      Authorization: "Bearer " + env.STRIPE_SECRET_KEY.trim(),
      "Content-Type": "application/x-www-form-urlencoded",
      "Idempotency-Key": "checkout-" + id,
    },
    body: form.toString(),
  });
  if (!r.ok) {
    const errText = await r.text().catch(() => "");
    console.error("Stripe PaymentIntent error", r.status, errText);
    return json({ error: "Le paiement est indisponible pour le moment." }, 502);
  }
  const pi = await r.json();
  if (!pi.id || !pi.client_secret) return json({ error: "Le paiement est indisponible pour le moment." }, 502);

  await env.ORDERS.put("order:" + id, JSON.stringify({
    id, created: new Date().toISOString(), status: "pending", paymentIntentId: pi.id, amountCents, total, sub, ship, customer, items,
  }));
  return json({ orderId: id, clientSecret: pi.client_secret, publishableKey: env.STRIPE_PUBLISHABLE_KEY, total });
}

async function confirmPay(req, env) {
  if (!env.ORDERS || !env.STRIPE_SECRET_KEY) bad("La boutique n’est pas encore configurée.");
  if (!env.STRIPE_SECRET_KEY.startsWith("sk_test_")) bad("Seules les clés de test Stripe sont autorisées pour le moment.");
  const b = await req.json().catch(() => ({}));
  if (!ID_RE.test(b.orderId || "")) bad("Commande invalide.");
  const raw = await env.ORDERS.get("order:" + b.orderId);
  if (!raw) return json({ error: "Commande introuvable." }, 404);
  const o = JSON.parse(raw);
  if (o.status === "pending" && (await stripePaid(env, o))) {
    o.status = "paid";
    o.paidAt = new Date().toISOString();
    await env.ORDERS.put("order:" + o.id, JSON.stringify(o));
  }
  return json({ paid: o.status !== "pending" });
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length || a.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function verifyStripeSignature(payload, sigHeader, secret) {
  if (!sigHeader || !secret) return false;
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

  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const mac = await crypto.subtle.sign("HMAC", key, enc.encode(timestamp + "." + payload));
  const expectedHex = Array.from(new Uint8Array(mac)).map((b) => b.toString(16).padStart(2, "0")).join("");
  return v1Sigs.some((sig) => timingSafeHexEqual(sig, expectedHex));
}

async function stripeWebhook(req, env) {
  if (!env.ORDERS || !env.STRIPE_WEBHOOK_SECRET) {
    return json({ error: "Webhook non configuré." }, 500);
  }
  const rawBody = await req.text();
  const sigHeader = req.headers.get("stripe-signature") || "";
  const valid = await verifyStripeSignature(rawBody, sigHeader, env.STRIPE_WEBHOOK_SECRET);
  if (!valid) return json({ error: "Signature invalide." }, 400);

  let event;
  try { event = JSON.parse(rawBody); } catch { return json({ error: "Payload invalide." }, 400); }

  if (event && event.type === "payment_intent.succeeded") {
    const pi = event.data && event.data.object;
    if (pi && pi.livemode === true) {
      return json({ error: "Mode test uniquement." }, 400);
    }
    const orderId = pi && pi.metadata && pi.metadata.order_id;
    if (ID_RE.test(orderId || "")) {
      const rawOrder = await env.ORDERS.get("order:" + orderId);
      if (rawOrder) {
        const o = JSON.parse(rawOrder);
        if (o.status === "pending" && validPaymentIntentForOrder(pi, o)) {
          o.status = "paid";
          o.paidAt = new Date().toISOString();
          await env.ORDERS.put("order:" + o.id, JSON.stringify(o));
        }
      }
    }
  }
  return json({ received: true });
}

function authed(req, env) {
  const h = req.headers.get("authorization") || "";
  if (!env.ADMIN_PASSWORD || !h.startsWith("Basic ")) return false;
  let p;
  try { p = atob(h.slice(6)).split(":").slice(1).join(":"); } catch { return false; }
  let d = p.length ^ env.ADMIN_PASSWORD.length;
  for (let i = 0; i < p.length; i++) d |= p.charCodeAt(i) ^ (env.ADMIN_PASSWORD.charCodeAt(i) || 0);
  return d === 0;
}

function lines(it) {
  if (it.k !== "set") return ["Accessoire"];
  const l = [it.shape + " · " + it.len.toLowerCase()];
  if (it.mode === "kit") l.push("SIZING KIT OFFERT à ajouter au colis (tailles à recevoir ensuite)");
  else {
    l.push("Tailles en " + (it.unit === "mm" ? "millimètres" : "numéros de capsules"));
    it.sz.forEach((h, i) => l.push((i ? "Main droite : " : "Main gauche : ") + h.join(" · ") + "  (pouce · index · majeur · annulaire · auriculaire)"));
  }
  if (it.req) l.push("Demande : " + it.req);
  return l;
}

async function admin(req, env, url) {
  if (!authed(req, env)) return new Response("Mot de passe requis", { status: 401, headers: { "WWW-Authenticate": 'Basic realm="Claw Lypso", charset="UTF-8"' } });
  if (!env.ORDERS) return new Response("Espace KV « ORDERS » non relié.", { status: 500 });

  if (req.method === "POST" && url.pathname === "/admin/ship") {
    if (req.headers.get("origin") !== url.origin) return new Response("Refusé", { status: 403 });
    const id = (await req.formData()).get("id");
    if (ID_RE.test(id || "")) {
      const raw = await env.ORDERS.get("order:" + id);
      if (raw) { const o = JSON.parse(raw); if (o.status === "paid") { o.status = "shipped"; await env.ORDERS.put("order:" + id, JSON.stringify(o)); } }
    }
    return new Response(null, { status: 303, headers: { Location: "/admin" } });
  }

  const list = await env.ORDERS.list({ prefix: "order:", limit: 25 });
  const orders = [];
  let checks = 0;
  for (const k of list.keys) {
    const raw = await env.ORDERS.get(k.name);
    if (!raw) continue;
    const o = JSON.parse(raw);
    if (o.status === "pending" && checks < 8) { // paiement validé mais page fermée ? on revérifie chez Stripe
      checks++;
      if (await stripePaid(env, o)) { o.status = "paid"; o.paidAt = new Date().toISOString(); await env.ORDERS.put(k.name, JSON.stringify(o)); }
    }
    orders.push(o);
  }
  const label = { paid: "PAYÉE – à préparer", shipped: "Expédiée", pending: "Paiement non terminé" };
  const cards = orders.map((o) => `<section class="o ${o.status}">
<h2>#${esc(o.id.slice(-8).toUpperCase())} · ${esc(label[o.status] || o.status)}</h2>
<p class="d">${esc(new Date(o.created).toLocaleString("fr-FR", { timeZone: "Europe/Paris" }))} · total ${eur(o.total)} (dont livraison ${eur(o.ship)})</p>
<p><b>${esc(o.customer.name)}</b><br>${esc(o.customer.address)}<br>${esc(o.customer.zip)} ${esc(o.customer.city)}, ${esc(o.customer.country)}<br>${esc(o.customer.email)}${o.customer.phone ? " · " + esc(o.customer.phone) : ""}</p>
${o.items.map((it) => `<div class="it"><b>${esc(it.n)}</b> – ${eur(it.p)}<br>${lines(it).map(esc).join("<br>")}</div>`).join("")}
${o.status === "paid" ? `<form method="post" action="/admin/ship"><input type="hidden" name="id" value="${esc(o.id)}"><button>Marquer comme expédiée</button></form>` : ""}
</section>`).join("") || "<p>Aucune commande pour l’instant.</p>";

  return new Response(`<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Commandes – Claw Lypso</title>
<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:20px auto;padding:0 16px;color:#111}h1{font-size:22px}.o{border:1px solid #ddd;padding:14px;margin:14px 0}.o.paid{border:2px solid #6d0f23}.o.shipped{opacity:.6}.o.pending{background:#faf5f5}h2{font-size:16px;margin:0}.d{color:#666;font-size:14px}.it{background:#f6f3f3;padding:8px 10px;margin:8px 0;overflow-wrap:anywhere}button{padding:10px 14px;background:#000;color:#fff;border:0;cursor:pointer}</style></head>
<body><h1>Commandes (les 25 dernières)</h1>${cards}</body></html>`, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex" } });
}
