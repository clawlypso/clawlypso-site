import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT) || 3000;
const HOST = "0.0.0.0";

const STRIPE_PI = "https://api.stripe.com/v1/payment_intents";
const ID_RE = /^\d{13}-[0-9a-f]{8}$/;
const WEBHOOK_TOLERANCE_SEC = 300;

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
  };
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

async function catalog() {
  const raw = await fs.readFile(path.join(__dirname, "products.json"), "utf8");
  return JSON.parse(raw);
}

async function stripePaid(env, o) {
  if (!env.STRIPE_SECRET_KEY || !env.STRIPE_SECRET_KEY.startsWith("sk_test_")) {
    return false;
  }
  if (!o.paymentIntentId || !String(o.paymentIntentId).startsWith("pi_")) {
    return false;
  }
  const r = await fetch(STRIPE_PI + "/" + encodeURIComponent(o.paymentIntentId), {
    headers: { Authorization: "Bearer " + env.STRIPE_SECRET_KEY },
  });
  if (!r.ok) return false;
  const pi = await r.json();
  return validPaymentIntentForOrder(pi, o);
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

const app = express();
app.set("trust proxy", true);

// Raw body MUST be parsed before express.json() for Stripe signature verification
app.post("/api/webhook", express.raw({ type: "application/json" }), async (req, res) => {
  const env = getEnv();
  if (!env.ORDERS || !env.STRIPE_WEBHOOK_SECRET) {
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

  if (event && event.type === "payment_intent.succeeded") {
    const pi = event.data && event.data.object;
    if (pi && pi.livemode === true) {
      return res
        .status(400)
        .set("Cache-Control", "no-store")
        .json({ error: "Mode test uniquement." });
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
    if (!isTestStripeConfig(env)) {
      bad("Seules les clés de test Stripe sont autorisées pour le moment.");
    }
    const b = req.body;
    if (!b || typeof b !== "object") bad("Requête invalide.");
    const cat = await catalog();
    if (!Array.isArray(b.items) || !b.items.length || b.items.length > 20) {
      bad("Ta commande est vide.");
    }

    const items = [];
    let sub = 0;
    for (const it of b.items) {
      const p = cat.items.find((x) => x.id === it.id);
      if (!p || !p.p) bad("Produit introuvable.");
      const line = { id: p.id, n: p.n, p: p.p, k: p.k };
      if (p.k === "set") {
        if (!cat.shapes.includes(it.shape) || !cat.lengths.includes(it.len)) {
          bad("Forme ou longueur invalide.");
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

    const rev = String(9999999999999 - Date.now()).padStart(13, "0");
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
        amountCents,
        total,
        sub,
        ship,
        customer,
        items,
      })
    );
    return res
      .set("Cache-Control", "no-store")
      .json({
        orderId: id,
        clientSecret: pi.client_secret,
        publishableKey: env.STRIPE_PUBLISHABLE_KEY,
        total,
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
    if (!env.STRIPE_SECRET_KEY.startsWith("sk_test_")) {
      bad("Seules les clés de test Stripe sont autorisées pour le moment.");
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
      o.status = "paid";
      o.paidAt = new Date().toISOString();
      await env.ORDERS.put("order:" + o.id, JSON.stringify(o));
    }
    return res
      .set("Cache-Control", "no-store")
      .json({ paid: o.status !== "pending" });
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
    if (origin && origin !== expectedOrigin) {
      return res.status(403).send("Refusé");
    }
    const id = req.body?.id;
    if (ID_RE.test(id || "")) {
      const raw = await env.ORDERS.get("order:" + id);
      if (raw) {
        const o = JSON.parse(raw);
        if (o.status === "paid") {
          o.status = "shipped";
          await env.ORDERS.put("order:" + id, JSON.stringify(o));
        }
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
        o.status = "paid";
        o.paidAt = new Date().toISOString();
        await env.ORDERS.put(k.name, JSON.stringify(o));
      }
    }
    orders.push(o);
  }

  const label = {
    paid: "PAYÉE – à préparer",
    shipped: "Expédiée",
    pending: "Paiement non terminé",
  };
  const cards =
    orders
      .map(
        (o) => `<section class="o ${esc(o.status)}">
<h2>#${esc(o.id.slice(-8).toUpperCase())} · ${esc(label[o.status] || o.status)}</h2>
<p class="d">${esc(new Date(o.created).toLocaleString("fr-FR", { timeZone: "Europe/Paris" }))} · total ${eur(o.total)} (dont livraison ${eur(o.ship)})</p>
<p><b>${esc(o.customer.name)}</b><br>${esc(o.customer.address)}<br>${esc(o.customer.zip)} ${esc(o.customer.city)}, ${esc(o.customer.country)}<br>${esc(o.customer.email)}${o.customer.phone ? " · " + esc(o.customer.phone) : ""}</p>
${o.items.map((it) => `<div class="it"><b>${esc(it.n)}</b> – ${eur(it.p)}<br>${lines(it).map(esc).join("<br>")}</div>`).join("")}
${o.status === "paid" ? `<form method="post" action="/admin/ship"><input type="hidden" name="id" value="${esc(o.id)}"><button>Marquer comme expédiée</button></form>` : ""}
</section>`
      )
      .join("") || "<p>Aucune commande pour l’instant.</p>";

  return res
    .set({
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex",
    })
    .send(
      `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Commandes – Claw Lypso</title>
<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:20px auto;padding:0 16px;color:#111}h1{font-size:22px}.o{border:1px solid #ddd;padding:14px;margin:14px 0}.o.paid{border:2px solid #6d0f23}.o.shipped{opacity:.6}.o.pending{background:#faf5f5}h2{font-size:16px;margin:0}.d{color:#666;font-size:14px}.it{background:#f6f3f3;padding:8px 10px;margin:8px 0;overflow-wrap:anywhere}button{padding:10px 14px;background:#000;color:#fff;border:0;cursor:pointer}</style></head>
<body><h1>Commandes (les 25 dernières)</h1>${cards}</body></html>`
    );
}

app.all("/admin", handleAdmin);
app.all("/admin/*", handleAdmin);

app.get("/personnalisation", (req, res) => {
  res.sendFile(path.join(__dirname, "personnalisation.html"));
});

// Block direct HTTP access to server/config files
const BLOCKED_PATHS = new Set([
  "/server.js",
  "/_worker.js",
  "/_routes.json",
  "/wrangler.jsonc",
  "/package.json",
  "/package-lock.json",
  "/.env",
  "/.env.example",
  "/.assetsignore",
]);

app.use((req, res, next) => {
  if (BLOCKED_PATHS.has(req.path) || req.path.startsWith("/.git")) {
    return res.status(404).send("Not found");
  }
  next();
});

app.use(express.static(__dirname));

app.listen(PORT, HOST, () => {
  console.log(`Claw Lypso server listening on http://${HOST}:${PORT}`);
});
