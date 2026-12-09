/* Claw Lypso – serveur de la boutique (Cloudflare Pages, mode avancé).
   Réglages à créer dans Cloudflare (voir le guide) :
   - ORDERS : liaison vers un espace KV (stocke les commandes)
   - SUMUP_API_KEY (secret) : ta clé d’accès SumUp
   - SUMUP_MERCHANT_CODE : ton code marchand SumUp
   - ADMIN_PASSWORD (secret) : mot de passe de la page /admin */

const SUMUP = "https://api.sumup.com/v0.1/checkouts";
const ID_RE = /^\d{13}-[0-9a-f]{8}$/;
const bad = (m) => { throw { bad: m }; };
const clean = (s, max) => String(s ?? "").replace(/[\u0000-\u001f]/g, " ").trim().slice(0, max);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const eur = (n) => n.toFixed(2).replace(".", ",") + " €";
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    try {
      if (url.pathname === "/api/checkout" && req.method === "POST") return await checkout(req, env);
      if (url.pathname === "/api/confirm" && req.method === "POST") return await confirmPay(req, env);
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

async function sumupPaid(env, o) {
  const r = await fetch(SUMUP + "/" + o.checkoutId, { headers: { Authorization: "Bearer " + env.SUMUP_API_KEY } });
  if (!r.ok) return false;
  const c = await r.json();
  return c.status === "PAID" && Number(c.amount) === Number(o.total) && c.checkout_reference === o.id;
}

async function checkout(req, env) {
  if (!env.ORDERS || !env.SUMUP_API_KEY || !env.SUMUP_MERCHANT_CODE) bad("La boutique n’est pas encore configurée.");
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
  const rev = String(9999999999999 - Date.now()).padStart(13, "0"); // les commandes récentes apparaissent en premier
  const id = rev + "-" + crypto.randomUUID().slice(0, 8);

  const r = await fetch(SUMUP, {
    method: "POST",
    headers: { Authorization: "Bearer " + env.SUMUP_API_KEY, "Content-Type": "application/json" },
    body: JSON.stringify({
      checkout_reference: id, amount: total, currency: "EUR",
      merchant_code: env.SUMUP_MERCHANT_CODE, description: "Claw Lypso – commande " + id.slice(-8).toUpperCase(),
    }),
  });
  if (!r.ok) return json({ error: "Le paiement est indisponible pour le moment." }, 502);
  const sc = await r.json();

  await env.ORDERS.put("order:" + id, JSON.stringify({
    id, created: new Date().toISOString(), status: "pending", checkoutId: sc.id, total, sub, ship, customer, items,
  }));
  return json({ orderId: id, checkoutId: sc.id, total });
}

async function confirmPay(req, env) {
  const b = await req.json().catch(() => ({}));
  if (!ID_RE.test(b.orderId || "")) bad("Commande invalide.");
  const raw = await env.ORDERS.get("order:" + b.orderId);
  if (!raw) return json({ error: "Commande introuvable." }, 404);
  const o = JSON.parse(raw);
  if (o.status === "pending" && (await sumupPaid(env, o))) {
    o.status = "paid";
    o.paidAt = new Date().toISOString();
    await env.ORDERS.put("order:" + o.id, JSON.stringify(o));
  }
  return json({ paid: o.status !== "pending" });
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
    if (o.status === "pending" && checks < 8) { // paiement validé mais page fermée ? on revérifie chez SumUp
      checks++;
      if (await sumupPaid(env, o)) { o.status = "paid"; o.paidAt = new Date().toISOString(); await env.ORDERS.put(k.name, JSON.stringify(o)); }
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
