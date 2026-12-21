/* Claw Lypso – serveur de la boutique (Cloudflare Pages, mode avancé).
   Réglages à créer dans Cloudflare :
   - ORDERS : liaison vers un espace KV (stocke les commandes)
   - STRIPE_SECRET_KEY (secret) : clé secrète Stripe (sk_/rk_ live ou test)
   - STRIPE_PUBLISHABLE_KEY : clé publique Stripe (pk_live_ ou pk_test_) — DOIT être du même mode que la clé secrète
   Les modes test/live sont vérifiés strictement : tout mélange est refusé.
   - STRIPE_WEBHOOK_SECRET (secret) : secret de signature du webhook Stripe (whsec_...)
   - ADMIN_PASSWORD (secret) : mot de passe de la page /admin
   - RESEND_API_KEY (secret) : clé API Resend pour les e-mails de commande */

const STRIPE_PI = "https://api.stripe.com/v1/payment_intents";
const STRIPE_CHARGES = "https://api.stripe.com/v1/charges";
const RESEND_API = "https://api.resend.com/emails";
const EMAIL_FROM = "Clawlypso <commandes@clawlypso.fr>";
const ADMIN_EMAIL = "clawlypso@gmail.com";
const MAX_PERM_EMAIL_ATTEMPTS = 3;
const ID_RE = /^\d{13}-[0-9a-f]{8}$/;
const WEBHOOK_TOLERANCE_SEC = 300;
const CURRENT_CGV_VERSION = "2026-12-21";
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
const bad = (m) => { throw { bad: m }; };
const clean = (s, max) => String(s ?? "").replace(/[\u0000-\u001f]/g, " ").trim().slice(0, max);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const eur = (n) => n.toFixed(2).replace(".", ",") + " €";
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
const enc = new TextEncoder();
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const MEDIA_ID_RE = /^[a-z0-9-]{8,64}$/;
const PRODUCT_ID_RE = /^[a-z0-9][a-z0-9-]{0,59}$/;
const ALLOWED_IMG_URL_RE = /^(\/api\/media\/[a-z0-9-]{8,64}|\/img\/[a-zA-Z0-9._-]+)$/;
const MAX_MEDIA_BYTES = 2 * 1024 * 1024;

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (isBlockedPreview(url.pathname)) {
      return new Response("Not found", { status: 404, headers: { "cache-control": "no-store", "x-robots-tag": "noindex" } });
    }
    try {
      if (url.pathname === "/api/catalog" && req.method === "GET") return await publicCatalog(req, env);
      if (url.pathname.startsWith("/api/media/") && req.method === "GET") return await serveMedia(url.pathname.slice("/api/media/".length), env);
      if (url.pathname === "/api/sizing-eligibility" && req.method === "POST") return await sizingEligibility(req, env);
      if (url.pathname === "/api/checkout" && req.method === "POST") return await checkout(req, env);
      if (url.pathname === "/api/confirm" && req.method === "POST") return await confirmPay(req, env);
      if (url.pathname === "/api/webhook" && req.method === "POST") return await stripeWebhook(req, env);
      if (url.pathname === "/api/withdrawal" && req.method === "POST") return await withdrawal(req, env);
      if (url.pathname === "/admin" || url.pathname.startsWith("/admin/")) return await admin(req, env, url);
    } catch (e) {
      if (e && e.bad) return json({ error: e.bad }, 400);
      return json({ error: "Erreur serveur. Réessaie dans un instant." }, 500);
    }
    return env.ASSETS.fetch(req);
  },
};

async function baseCatalog(env, req) {
  const r = await env.ASSETS.fetch(new Request(new URL("/products.json", req.url)));
  return r.json();
}

async function catalog(env, req) {
  const fallback = await baseCatalog(env, req);
  if (env && env.ORDERS) {
    try {
      const raw = await env.ORDERS.get("catalog:data");
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && Array.isArray(parsed.items) && parsed.items.length) {
          return {
            contact: parsed.contact || fallback.contact,
            shipping: parsed.shipping || fallback.shipping,
            shapes: Array.isArray(parsed.shapes) && parsed.shapes.length ? parsed.shapes : fallback.shapes,
            lengths: Array.isArray(parsed.lengths) && parsed.lengths.length ? parsed.lengths : fallback.lengths,
            shapeLengths: parsed.shapeLengths && typeof parsed.shapeLengths === "object" ? parsed.shapeLengths : fallback.shapeLengths,
            featured: typeof parsed.featured === "string" ? parsed.featured : fallback.featured,
            items: parsed.items,
          };
        }
      }
    } catch {}
  }
  return fallback;
}

async function publicCatalog(req, env) {
  const cat = await catalog(env, req);
  return json({
    ...cat,
    items: (cat.items || []).filter((it) => it && !it.hidden),
  });
}

function sniffImageMime(bytes) {
  if (!bytes || bytes.length < 12) return null;
  if (bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
      bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50) {
    return "image/webp";
  }
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "image/jpeg";
  }
  if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
    return "image/png";
  }
  return null;
}

async function serveMedia(id, env) {
  if (!env || !env.ORDERS || !MEDIA_ID_RE.test(id || "")) {
    return new Response("Not found", { status: 404, headers: { "cache-control": "no-store" } });
  }
  if (typeof env.ORDERS.getWithMetadata === "function") {
    const res = await env.ORDERS.getWithMetadata("img:" + id, "arrayBuffer");
    if (!res || !res.value) return new Response("Not found", { status: 404, headers: { "cache-control": "no-store" } });
    const bytes = new Uint8Array(res.value);
    const mime = (res.metadata && res.metadata.contentType) || sniffImageMime(bytes) || "application/octet-stream";
    if (!["image/webp", "image/jpeg", "image/png"].includes(mime)) {
      return new Response("Not found", { status: 404, headers: { "cache-control": "no-store" } });
    }
    return new Response(bytes, {
      status: 200,
      headers: {
        "content-type": mime,
        "cache-control": "public, max-age=31536000, immutable",
        "x-content-type-options": "nosniff",
      },
    });
  }
  const raw = await env.ORDERS.get("img:" + id);
  if (!raw) return new Response("Not found", { status: 404, headers: { "cache-control": "no-store" } });
  let obj;
  try { obj = JSON.parse(raw); } catch { return new Response("Not found", { status: 404 }); }
  const binStr = atob(obj.data || "");
  const bytes = new Uint8Array(binStr.length);
  for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
  const mime = sniffImageMime(bytes) || obj.contentType || "image/webp";
  return new Response(bytes, {
    status: 200,
    headers: {
      "content-type": mime,
      "cache-control": "public, max-age=31536000, immutable",
      "x-content-type-options": "nosniff",
    },
  });
}

function validateCatalogInput(input, fallback) {
  if (!input || typeof input !== "object" || !Array.isArray(input.items)) bad("Catalogue invalide.");
  if (!input.items.length || input.items.length > 100) bad("Le catalogue doit contenir entre 1 et 100 produits.");
  const seen = new Set();
  const items = [];
  for (const raw of input.items) {
    if (!raw || typeof raw !== "object") bad("Produit invalide.");
    const id = clean(raw.id, 60).toLowerCase();
    if (!PRODUCT_ID_RE.test(id)) bad("Identifiant produit invalide : " + (id || "(vide)"));
    if (seen.has(id)) bad("Identifiant produit en double : " + id);
    seen.add(id);
    const n = clean(raw.n, 80);
    if (!n) bad("Chaque produit doit avoir un nom.");
    const k = raw.k === "acc" ? "acc" : (raw.k === "set" ? "set" : "");
    if (!k) bad("Type de produit invalide pour " + n);
    const pNum = Number(String(raw.p ?? "").replace(",", "."));
    if (!Number.isFinite(pNum) || pNum < 0 || pNum > 5000) bad("Prix invalide pour " + n);
    const p = Math.round(pNum * 100) / 100;
    const c = clean(raw.c, 40);
    const s = clean(raw.s, 4);
    const d = clean(raw.d, 500);
    const img = clean(raw.img, 120);
    if (img && !ALLOWED_IMG_URL_RE.test(img)) bad("URL de photo invalide pour " + n);
    const out = { id, k, n, p, c };
    if (s) out.s = s;
    if (d) out.d = d;
    if (img) out.img = img;
    if (raw.hidden === true) out.hidden = true;
    items.push(out);
  }
  const sizingKit = items.find((x) => x.id === "sizing-kit");
  if (!sizingKit || sizingKit.k !== "acc") {
    bad("Le produit « sizing-kit » (type accessoire) doit rester présent dans le catalogue.");
  }
  const rawContact = clean(input.contact, 200);
  const contact = rawContact && rawContact.startsWith("https://") ? rawContact : fallback.contact;
  const rawShipLabel = clean(input.shipping && input.shipping.label, 60) || fallback.shipping.label;
  const rawShipPrice = input.shipping && input.shipping.price !== undefined
    ? Number(String(input.shipping.price).replace(",", "."))
    : Number(fallback.shipping.price);
  if (!Number.isFinite(rawShipPrice) || rawShipPrice < 0 || rawShipPrice > 100) {
    bad("Frais de livraison invalides.");
  }
  const featured = clean(input.featured, 40);
  return {
    contact,
    shipping: { label: rawShipLabel, price: Math.round(rawShipPrice * 100) / 100 },
    shapes: fallback.shapes,
    lengths: fallback.lengths,
    shapeLengths: fallback.shapeLengths,
    featured,
    items,
  };
}

function renderCatalogAdminPage(staging) {
  const stagingBanner = staging
    ? `<div class="stg"><b>ENVIRONNEMENT DE STAGING (white-shape-c6a8-staging)</b> — Données de test isolées.</div>`
    : "";
  return `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${staging ? "[STAGING] " : ""}Catalogue – Claw Lypso</title>
<style>
*{box-sizing:border-box}
body{font-family:system-ui,sans-serif;max-width:860px;margin:20px auto;padding:0 16px 88px;color:#111;background:#fff}
.nav{display:flex;gap:8px;margin:0 0 18px;border-bottom:1px solid #ddd;padding-bottom:12px;flex-wrap:wrap}
.nav a{padding:8px 14px;text-decoration:none;color:#111;border:1px solid #ccc;font-size:14px;font-weight:600}
.nav a.on{background:#111;color:#fff;border-color:#111}
h1{font-size:22px;margin:0 0 6px}
.lead{color:#555;font-size:14px;margin:0 0 16px;line-height:1.45}
.stg{background:#fff8e1;border:2px solid #b26a00;color:#6d4100;padding:12px 14px;margin:0 0 18px;font-size:14px}
.box{border:1px solid #ddd;padding:14px;margin:14px 0;background:#fafafa}
.card{border:1px solid #ddd;padding:14px;margin:12px 0;background:#fff}
.card.is-hidden{opacity:.62;background:#f7f7f7}
.card-top{display:grid;grid-template-columns:96px 1fr;gap:14px;align-items:start}
@media(max-width:560px){.card-top{grid-template-columns:1fr}}
.thumb{width:96px;height:112px;background:#efefef;border:1px solid #ddd;display:flex;align-items:center;justify-content:center;overflow:hidden;font-size:12px;color:#666;text-align:center;padding:4px}
.thumb img{width:100%;height:100%;object-fit:cover;display:block}
.grid{display:grid;grid-template-columns:1fr 110px 130px;gap:8px}
@media(max-width:560px){.grid{grid-template-columns:1fr 1fr}}
label{display:block;font-size:12px;color:#555;margin-bottom:4px;font-weight:600}
input[type=text],input[type=number],select,textarea{width:100%;padding:8px 10px;border:1px solid #bbb;font-size:15px;font-family:inherit;background:#fff}
textarea{resize:vertical;min-height:58px}
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:10px}
button,.btn-lbl{padding:9px 13px;background:#111;color:#fff;border:0;cursor:pointer;font-size:13px;font-weight:600;display:inline-flex;align-items:center;gap:6px}
button.sec,.btn-lbl.sec{background:#fff;color:#111;border:1px solid #bbb}
button.danger{background:#fff;color:#9e1b32;border:1px solid #e0a7b1}
button:disabled{opacity:.5;cursor:not-allowed}
.chk{display:inline-flex;align-items:center;gap:6px;font-size:13px;color:#222;margin:0;font-weight:500}
.chk input{width:16px;height:16px}
.meta{font-size:12px;color:#666}
.msg{padding:10px 12px;margin:10px 0;font-size:14px;display:none}
.msg.ok{display:block;background:#e8f5e9;border-left:3px solid #2e7d32;color:#1b5e20}
.msg.err{display:block;background:#fdecea;border-left:3px solid #9e1b32;color:#6d0f23}
.bar{position:fixed;left:0;right:0;bottom:0;background:#fff;border-top:1px solid #ddd;padding:12px 16px;display:flex;justify-content:center;gap:10px;align-items:center;z-index:20}
.bar-in{width:100%;max-width:860px;display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.badge{font-size:12px;color:#6d0f23;font-weight:600}
</style></head><body>
${stagingBanner}
<nav class="nav"><a href="/admin">Commandes &amp; Rétractations</a><a href="/admin/catalogue" class="on">Catalogue &amp; Photos</a><a href="/" target="_blank" rel="noopener">Voir la boutique ↗</a></nav>
<h1>Catalogue &amp; Photos</h1>
<p class="lead">Modifie tes sets, prix, descriptions et ajoute tes photos directement depuis ton téléphone ou PC. Chaque photo est compressée automatiquement en WebP (max 1200 px) dans ton navigateur avant l’envoi. Clique sur <b>« Enregistrer le catalogue »</b> pour publier tes changements immédiatement (sans GitHub).</p>
<div id="status" class="msg" role="status"></div>
<div class="box" id="settings-box">
  <div class="grid" style="grid-template-columns:1fr 1fr 120px">
    <div><label for="cfg-featured">Collection mise en avant</label><input id="cfg-featured" type="text" maxlength="40" placeholder="Ex. Noël"></div>
    <div><label for="cfg-ship-label">Libellé livraison</label><input id="cfg-ship-label" type="text" maxlength="60"></div>
    <div><label for="cfg-ship-price">Livraison (€)</label><input id="cfg-ship-price" type="number" step="0.01" min="0" max="100"></div>
  </div>
</div>
<div class="row" style="margin:14px 0">
  <button type="button" id="add-set">+ Ajouter un set</button>
  <button type="button" class="sec" id="add-acc">+ Ajouter un accessoire</button>
</div>
<div id="list"><p class="meta">Chargement du catalogue…</p></div>
<div class="bar"><div class="bar-in"><span id="dirty" class="badge"></span><button type="button" id="save-btn">Enregistrer le catalogue</button></div></div>
<script>
(function(){
  var cat = null, dirty = false, uploading = 0;
  var listEl = document.getElementById("list");
  var statusEl = document.getElementById("status");
  var dirtyEl = document.getElementById("dirty");
  var saveBtn = document.getElementById("save-btn");

  function setStatus(txt, kind){
    statusEl.textContent = txt || "";
    statusEl.className = kind ? "msg " + kind : "msg";
  }
  function markDirty(){
    dirty = true;
    dirtyEl.textContent = "Modifications non enregistrées";
  }
  function clearDirty(){
    dirty = false;
    dirtyEl.textContent = "";
  }
  function fmtSize(n){
    if (n >= 1024*1024) return (n/(1024*1024)).toFixed(1).replace(".",",") + " Mo";
    return Math.max(1, Math.round(n/1024)) + " Ko";
  }
  function slugify(s){
    var base = String(s||"produit").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g,"").replace(/[^a-z0-9]+/g,"-").replace(/^-+|-+$/g,"").slice(0,40) || "produit";
    var id = base, i = 2;
    while (cat.items.some(function(x){ return x.id === id; })) { id = base + "-" + (i++); }
    return id;
  }

  function compressImage(file){
    return new Promise(function(resolve, reject){
      var reader = new FileReader();
      reader.onerror = function(){ reject(new Error("Impossible de lire la photo.")); };
      reader.onload = function(){
        var img = new Image();
        img.onerror = function(){ reject(new Error("Format d’image non pris en charge.")); };
        img.onload = function(){
          var max = 1200, w = img.naturalWidth || img.width, h = img.naturalHeight || img.height;
          if (!w || !h) return reject(new Error("Image invalide."));
          if (w > max || h > max) {
            if (w >= h) { h = Math.round(h * max / w); w = max; }
            else { w = Math.round(w * max / h); h = max; }
          }
          var canvas = document.createElement("canvas");
          canvas.width = w; canvas.height = h;
          var ctx = canvas.getContext("2d");
          ctx.drawImage(img, 0, 0, w, h);
          var webpUrl = canvas.toDataURL("image/webp", 0.82);
          var jpegUrl = canvas.toDataURL("image/jpeg", 0.82);
          var chosen = webpUrl.indexOf("data:image/webp") === 0 && webpUrl.length <= jpegUrl.length ? webpUrl : jpegUrl;
          resolve({ dataUrl: chosen, outBytes: Math.round((chosen.split(",")[1] || "").length * 0.75) });
        };
        img.src = reader.result;
      };
      reader.readAsDataURL(file);
    });
  }

  function uploadPhoto(file, idx, infoEl){
    uploading++;
    saveBtn.disabled = true;
    infoEl.textContent = "Compression et envoi…";
    compressImage(file).then(function(comp){
      return fetch("/admin/api/media", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ dataUrl: comp.dataUrl }),
      }).then(function(r){
        return r.json().then(function(j){ if (!r.ok) throw new Error(j.error || "Erreur d’envoi."); return { j: j, comp: comp }; });
      });
    }).then(function(res){
      cat.items[idx].img = res.j.url;
      markDirty();
      render();
      setStatus("Photo ajoutée (" + fmtSize(file.size) + " → " + fmtSize(res.comp.outBytes) + "). Pense à cliquer sur « Enregistrer le catalogue ».", "ok");
    }).catch(function(err){
      infoEl.textContent = "";
      setStatus(err.message || "Erreur lors de l’ajout de la photo.", "err");
    }).then(function(){
      uploading = Math.max(0, uploading - 1);
      saveBtn.disabled = uploading > 0;
    });
  }

  function render(){
    document.getElementById("cfg-featured").value = cat.featured || "";
    document.getElementById("cfg-ship-label").value = (cat.shipping && cat.shipping.label) || "";
    document.getElementById("cfg-ship-price").value = (cat.shipping && cat.shipping.price !== undefined) ? cat.shipping.price : 4.9;
    listEl.innerHTML = "";
    cat.items.forEach(function(it, idx){
      var card = document.createElement("div");
      card.className = "card" + (it.hidden ? " is-hidden" : "");

      var top = document.createElement("div");
      top.className = "card-top";

      var thumb = document.createElement("div");
      thumb.className = "thumb";
      if (it.img) {
        var im = document.createElement("img");
        im.src = it.img;
        im.alt = it.n || "";
        thumb.appendChild(im);
      } else {
        thumb.textContent = "Aperçu par défaut";
      }
      top.appendChild(thumb);

      var fields = document.createElement("div");
      var grid = document.createElement("div");
      grid.className = "grid";

      var nWrap = document.createElement("div");
      var nLbl = document.createElement("label"); nLbl.textContent = "Nom";
      var nInp = document.createElement("input"); nInp.type = "text"; nInp.maxLength = 80; nInp.value = it.n || "";
      nInp.oninput = function(){ it.n = this.value; markDirty(); };
      nWrap.appendChild(nLbl); nWrap.appendChild(nInp);

      var pWrap = document.createElement("div");
      var pLbl = document.createElement("label"); pLbl.textContent = "Prix (€)";
      var pInp = document.createElement("input"); pInp.type = "number"; pInp.step = "0.01"; pInp.min = "0"; pInp.value = it.p !== undefined ? it.p : 0;
      pInp.oninput = function(){ it.p = this.value; markDirty(); };
      pWrap.appendChild(pLbl); pWrap.appendChild(pInp);

      var kWrap = document.createElement("div");
      var kLbl = document.createElement("label"); kLbl.textContent = "Type";
      var kSel = document.createElement("select");
      [["set","Set"],["acc","Accessoire"]].forEach(function(pair){
        var o = document.createElement("option"); o.value = pair[0]; o.textContent = pair[1];
        if (it.k === pair[0]) o.selected = true;
        kSel.appendChild(o);
      });
      if (it.id === "sizing-kit") kSel.disabled = true;
      kSel.onchange = function(){ it.k = this.value; markDirty(); };
      kWrap.appendChild(kLbl); kWrap.appendChild(kSel);

      grid.appendChild(nWrap); grid.appendChild(pWrap); grid.appendChild(kWrap);
      fields.appendChild(grid);

      var row2 = document.createElement("div");
      row2.className = "grid";
      row2.style.gridTemplateColumns = "1fr 1fr";
      row2.style.marginTop = "8px";
      var cWrap = document.createElement("div");
      var cLbl = document.createElement("label"); cLbl.textContent = "Collection (facultatif)";
      var cInp = document.createElement("input"); cInp.type = "text"; cInp.maxLength = 40; cInp.value = it.c || "";
      cInp.oninput = function(){ it.c = this.value; markDirty(); };
      cWrap.appendChild(cLbl); cWrap.appendChild(cInp);
      var idWrap = document.createElement("div");
      var idLbl = document.createElement("label"); idLbl.textContent = "Identifiant";
      var idMeta = document.createElement("div"); idMeta.className = "meta"; idMeta.style.padding = "9px 0";
      idMeta.textContent = it.id + (it.id === "sizing-kit" ? " (protégé)" : "");
      idWrap.appendChild(idLbl); idWrap.appendChild(idMeta);
      row2.appendChild(cWrap); row2.appendChild(idWrap);
      fields.appendChild(row2);

      var dWrap = document.createElement("div");
      dWrap.style.marginTop = "8px";
      var dLbl = document.createElement("label"); dLbl.textContent = "Description (facultatif)";
      var dInp = document.createElement("textarea"); dInp.maxLength = 500; dInp.placeholder = "Ex. Effet chrome bordeaux, strass faits main…"; dInp.value = it.d || "";
      dInp.oninput = function(){ it.d = this.value; markDirty(); };
      dWrap.appendChild(dLbl); dWrap.appendChild(dInp);
      fields.appendChild(dWrap);

      top.appendChild(fields);
      card.appendChild(top);

      var actions = document.createElement("div");
      actions.className = "row";
      var fileInfo = document.createElement("span");
      fileInfo.className = "meta";

      var upLbl = document.createElement("label");
      upLbl.className = "btn-lbl";
      upLbl.textContent = it.img ? "Changer la photo" : "Ajouter une photo";
      var upInp = document.createElement("input");
      upInp.type = "file"; upInp.accept = "image/*"; upInp.hidden = true;
      upInp.onchange = function(){ if (this.files && this.files[0]) uploadPhoto(this.files[0], idx, fileInfo); };
      upLbl.appendChild(upInp);
      actions.appendChild(upLbl);

      if (it.img) {
        var rmImg = document.createElement("button");
        rmImg.type = "button"; rmImg.className = "sec"; rmImg.textContent = "Retirer photo";
        rmImg.onclick = function(){ it.img = ""; markDirty(); render(); };
        actions.appendChild(rmImg);
      }

      var upBtn = document.createElement("button");
      upBtn.type = "button"; upBtn.className = "sec"; upBtn.textContent = "↑"; upBtn.disabled = idx === 0;
      upBtn.onclick = function(){ var tmp = cat.items[idx-1]; cat.items[idx-1] = cat.items[idx]; cat.items[idx] = tmp; markDirty(); render(); };
      var dnBtn = document.createElement("button");
      dnBtn.type = "button"; dnBtn.className = "sec"; dnBtn.textContent = "↓"; dnBtn.disabled = idx === cat.items.length - 1;
      dnBtn.onclick = function(){ var tmp = cat.items[idx+1]; cat.items[idx+1] = cat.items[idx]; cat.items[idx] = tmp; markDirty(); render(); };
      actions.appendChild(upBtn); actions.appendChild(dnBtn);

      var hideLbl = document.createElement("label"); hideLbl.className = "chk";
      var hideChk = document.createElement("input"); hideChk.type = "checkbox"; hideChk.checked = Boolean(it.hidden);
      hideChk.onchange = function(){ it.hidden = this.checked; markDirty(); render(); };
      hideLbl.appendChild(hideChk); hideLbl.appendChild(document.createTextNode("Masqué"));
      actions.appendChild(hideLbl);

      if (it.id !== "sizing-kit") {
        var delBtn = document.createElement("button");
        delBtn.type = "button"; delBtn.className = "danger"; delBtn.textContent = "Supprimer";
        delBtn.onclick = function(){
          if (confirm("Supprimer « " + (it.n || it.id) + " » du catalogue ?")) {
            cat.items.splice(idx, 1); markDirty(); render();
          }
        };
        actions.appendChild(delBtn);
      }
      actions.appendChild(fileInfo);
      card.appendChild(actions);
      listEl.appendChild(card);
    });
  }

  document.getElementById("cfg-featured").oninput = function(){ cat.featured = this.value; markDirty(); };
  document.getElementById("cfg-ship-label").oninput = function(){ cat.shipping.label = this.value; markDirty(); };
  document.getElementById("cfg-ship-price").oninput = function(){ cat.shipping.price = this.value; markDirty(); };
  document.getElementById("add-set").onclick = function(){
    var n = "nouveau set";
    cat.items.unshift({ id: slugify(n), k: "set", n: n, p: 35, c: cat.featured || "", d: "", img: "", hidden: false });
    markDirty(); render();
  };
  document.getElementById("add-acc").onclick = function(){
    var n = "nouvel accessoire";
    cat.items.push({ id: slugify(n), k: "acc", n: n, p: 10, c: "", d: "", img: "", hidden: false });
    markDirty(); render();
  };
  saveBtn.onclick = function(){
    if (uploading > 0) return;
    saveBtn.disabled = true;
    saveBtn.textContent = "Enregistrement…";
    fetch("/admin/api/catalog", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(cat),
    }).then(function(r){
      return r.json().then(function(j){ if (!r.ok) throw new Error(j.error || "Erreur d’enregistrement."); return j; });
    }).then(function(j){
      cat = j.catalog;
      clearDirty();
      render();
      setStatus("Catalogue enregistré et publié immédiatement sur la boutique.", "ok");
    }).catch(function(err){
      setStatus(err.message || "Impossible d’enregistrer le catalogue.", "err");
    }).then(function(){
      saveBtn.disabled = false;
      saveBtn.textContent = "Enregistrer le catalogue";
    });
  };
  window.addEventListener("beforeunload", function(e){ if (dirty) { e.preventDefault(); e.returnValue = ""; } });

  fetch("/admin/api/catalog").then(function(r){
    return r.json().then(function(j){ if (!r.ok) throw new Error(j.error || "Erreur"); return j; });
  }).then(function(j){
    cat = j.catalog;
    render();
  }).catch(function(err){
    listEl.innerHTML = "";
    setStatus(err.message || "Impossible de charger le catalogue.", "err");
  });
})();
</script></body></html>`;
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

async function stripePaid(env, o) {
  const mode = stripeSecretMode(env.STRIPE_SECRET_KEY);
  if (!mode) return false;
  if (!o.paymentIntentId || !String(o.paymentIntentId).startsWith("pi_")) return false;
  const r = await fetch(STRIPE_PI + "/" + encodeURIComponent(o.paymentIntentId), {
    headers: { Authorization: "Bearer " + env.STRIPE_SECRET_KEY.trim() },
  });
  if (!r.ok) return false;
  const pi = await r.json();
  return matchesStripeLivemode(pi, mode) && validPaymentIntentForOrder(pi, o);
}

function normalizeEmail(email) {
  return clean(email, 120).toLowerCase();
}

async function emailKeyHash(normalizedEmail) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode("clawlypso:email-v1:" + normalizedEmail));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function orderHasFreeSizingKit(o) {
  return Boolean(o && Array.isArray(o.items) && o.items.some((it) => it && it.k === "set" && it.mode === "kit"));
}

async function findFreeKitEligibilityForEmail(env, rawEmail, excludeOrderId = "") {
  const norm = normalizeEmail(rawEmail);
  if (!norm || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(norm) || !env.ORDERS) {
    return { hasGrantedFreeKit: false, freeKitOrderId: null, firstPaidOrderId: null, firstPaidAt: null, hasPaid: false, hash: "" };
  }
  const hash = await emailKeyHash(norm);

  const rawUsed = await env.ORDERS.get("free_kit_used:" + hash);
  if (rawUsed) {
    try {
      const used = JSON.parse(rawUsed);
      if (used && used.orderId && used.orderId !== excludeOrderId) {
        return {
          hasGrantedFreeKit: true,
          freeKitOrderId: used.orderId,
          firstPaidOrderId: used.orderId,
          firstPaidAt: used.grantedAt || null,
          hasPaid: true,
          hash,
        };
      }
    } catch {
      if (rawUsed !== excludeOrderId) {
        return {
          hasGrantedFreeKit: true,
          freeKitOrderId: rawUsed,
          firstPaidOrderId: rawUsed,
          firstPaidAt: null,
          hasPaid: true,
          hash,
        };
      }
    }
  }

  const rawIdx = await env.ORDERS.get("email_paid:" + hash);
  if (rawIdx) {
    try {
      const idx = JSON.parse(rawIdx);
      if (idx && typeof idx.freeKitGranted === "boolean") {
        if (idx.freeKitGranted) {
          const fkId = idx.freeKitOrderId || idx.orderId;
          if (fkId && fkId !== excludeOrderId) {
            await env.ORDERS.put("free_kit_used:" + hash, JSON.stringify({
              orderId: fkId,
              grantedAt: idx.paidAt || new Date().toISOString(),
            }));
            return {
              hasGrantedFreeKit: true,
              freeKitOrderId: fkId,
              firstPaidOrderId: idx.orderId || fkId,
              firstPaidAt: idx.paidAt || null,
              hasPaid: true,
              hash,
            };
          }
        } else {
          const hasOtherPaid = Boolean(idx.orderId && idx.orderId !== excludeOrderId);
          return {
            hasGrantedFreeKit: false,
            freeKitOrderId: null,
            firstPaidOrderId: hasOtherPaid ? idx.orderId : null,
            firstPaidAt: hasOtherPaid ? (idx.paidAt || null) : null,
            hasPaid: hasOtherPaid,
            hash,
          };
        }
      }
    } catch {}
  }

  let firstPaid = null;
  let firstFreeKit = null;
  let cursor;
  do {
    const list = await env.ORDERS.list({ prefix: "order:", limit: 1000, cursor });
    for (const k of list.keys) {
      const rawOrder = await env.ORDERS.get(k.name);
      if (!rawOrder) continue;
      let o;
      try { o = JSON.parse(rawOrder); } catch { continue; }
      if (!o || o.id === excludeOrderId) continue;
      if (o.status !== "paid" && o.status !== "shipped") continue;
      if (normalizeEmail(o.customer && o.customer.email) !== norm) continue;
      const oTs = Date.parse(o.paidAt || o.created || "") || 0;
      const fpTs = firstPaid ? (Date.parse(firstPaid.paidAt || firstPaid.created || "") || 0) : Infinity;
      if (!firstPaid || oTs < fpTs) {
        firstPaid = o;
      }
      if (!o.duplicateFreeKitConflict && orderHasFreeSizingKit(o)) {
        const fkTs = firstFreeKit ? (Date.parse(firstFreeKit.paidAt || firstFreeKit.created || "") || 0) : Infinity;
        if (!firstFreeKit || oTs < fkTs) {
          firstFreeKit = o;
        }
      }
    }
    cursor = list.list_complete ? undefined : list.cursor;
  } while (cursor);

  const firstPaidAt = firstPaid ? (firstPaid.paidAt || firstPaid.created || new Date().toISOString()) : null;
  if (firstFreeKit) {
    await env.ORDERS.put("free_kit_used:" + hash, JSON.stringify({
      orderId: firstFreeKit.id,
      grantedAt: firstFreeKit.paidAt || firstFreeKit.created || new Date().toISOString(),
    }));
  }
  if (firstPaid) {
    await env.ORDERS.put("email_paid:" + hash, JSON.stringify({
      orderId: firstPaid.id,
      paidAt: firstPaidAt,
      freeKitGranted: Boolean(firstFreeKit),
      freeKitOrderId: firstFreeKit ? firstFreeKit.id : null,
    }));
  }
  return {
    hasGrantedFreeKit: Boolean(firstFreeKit),
    freeKitOrderId: firstFreeKit ? firstFreeKit.id : null,
    firstPaidOrderId: firstPaid ? firstPaid.id : null,
    firstPaidAt,
    hasPaid: Boolean(firstPaid),
    hash,
  };
}

async function clearPendingFreeKitLockIfOwned(env, hash, orderId) {
  if (!hash || !orderId || !env.ORDERS) return;
  const rawLock = await env.ORDERS.get("free_kit_pending:" + hash);
  if (!rawLock) return;
  let lock;
  try { lock = JSON.parse(rawLock); } catch { lock = null; }
  if (lock && lock.orderId === orderId && typeof env.ORDERS.delete === "function") {
    await env.ORDERS.delete("free_kit_pending:" + hash);
  } else if (lock && lock.orderId === orderId) {
    await env.ORDERS.put("free_kit_pending:" + hash, JSON.stringify({ released: true, orderId }));
  }
}

async function sizingEligibility(req, env) {
  if (!env.ORDERS) bad("La boutique n’est pas encore configurée.");
  let b;
  try { b = await req.json(); } catch { bad("Requête invalide."); }
  const email = normalizeEmail(b && b.email);
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
    bad("Adresse e-mail invalide.");
  }
  const res = await findFreeKitEligibilityForEmail(env, email);
  return json({ eligible: !res.hasGrantedFreeKit });
}

async function checkout(req, env) {
  if (!env.ORDERS || !env.STRIPE_SECRET_KEY || !env.STRIPE_PUBLISHABLE_KEY) {
    bad("La boutique n’est pas encore configurée.");
  }
  const stripeMode = getStripeMode(env);
  if (!stripeMode) {
    bad("Configuration Stripe incohérente : la clé secrète et la clé publique doivent être toutes deux en mode test ou toutes deux en mode live.");
  }
  let b;
  try { b = await req.json(); } catch { bad("Requête invalide."); }
  const cat = await catalog(env, req);
  if (!b.cgv || b.cgv.accepted !== true || b.cgv.version !== CURRENT_CGV_VERSION) {
    bad("Tu dois accepter les Conditions Générales de Vente pour passer commande.");
  }
  if (!Array.isArray(b.items) || !b.items.length || b.items.length > 20) bad("Ta commande est vide.");

  const hasPaidSizingKitItem = b.items.some((it) => it && typeof it === "object" && it.id === "sizing-kit");

  // Les prix viennent TOUJOURS du catalogue du serveur, jamais du navigateur.
  const items = [];
  let sub = 0;
  let wantsFreeKit = false;
  let hasPaidKitSet = false;
  for (const it of b.items) {
    if (!it || typeof it !== "object") bad("Produit invalide.");
    const p = cat.items.find((x) => x.id === it.id);
    if (!p || !p.p || p.hidden === true) bad("Produit introuvable.");
    const line = { id: p.id, n: p.n, p: p.p, k: p.k };
    if (p.k === "set" || p.id === "sizing-kit") {
      if (!cat.shapes.includes(it.shape) || !cat.lengths.includes(it.len)) bad("Forme ou longueur invalide.");
      const allowedLengths =
        cat.shapeLengths && Array.isArray(cat.shapeLengths[it.shape])
          ? cat.shapeLengths[it.shape]
          : cat.lengths;
      if (!allowedLengths.includes(it.len)) bad("Longueur invalide pour cette forme.");
      line.shape = it.shape;
      line.len = it.len;
      line.req = clean(it.req, 300);
      if (p.k === "set") {
        if (it.mode === "has") {
          if (!Array.isArray(it.sz) || it.sz.length !== 2) bad("Tailles invalides.");
          line.mode = "has";
          line.unit = it.unit === "mm" ? "mm" : "caps";
          line.sz = it.sz.map((h) => {
            if (!Array.isArray(h) || h.length !== 5) bad("Tailles invalides.");
            return h.map((v) => clean(v, 5));
          });
          if (line.sz.flat().some((v) => !v)) bad("Renseigne tes 10 tailles.");
        } else if (it.mode === "paid_kit") {
          if (!hasPaidSizingKitItem) {
            bad("Un sizing kit payant (6,00 €) doit être ajouté à ta commande pour utiliser cette option.");
          }
          line.mode = "paid_kit";
          hasPaidKitSet = true;
        } else if (it.mode === "kit") {
          line.mode = "kit";
          wantsFreeKit = true;
        } else {
          bad("Option de tailles invalide.");
        }
      }
    }
    items.push(line);
    sub += p.p;
  }

  const c = b.customer || {};
  const customer = {
    name: clean(c.name, 80), email: clean(c.email, 120), phone: clean(c.phone, 20),
    address: clean(c.address, 120), address2: clean(c.address2, 120), zip: clean(c.zip, 10), city: clean(c.city, 60), country: clean(c.country, 40),
  };
  if (!customer.name || !customer.address || !customer.zip || !customer.city || !customer.country) bad("Complète ton adresse de livraison.");
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(customer.email)) bad("Adresse e-mail invalide.");

  const elig = await findFreeKitEligibilityForEmail(env, customer.email);
  if (wantsFreeKit && elig.hasGrantedFreeKit) {
    return json({
      error: "Tu as déjà bénéficié de ton sizing kit offert. Tu peux renseigner directement tes tailles ou ajouter un sizing kit à ta commande.",
      code: "FREE_KIT_INELIGIBLE",
    }, 409);
  }
  const sizingKitOffer = {
    eligibleAtCheckout: !elig.hasGrantedFreeKit,
    choice: wantsFreeKit ? "free_kit" : (hasPaidKitSet ? "paid_kit" : "has_sizes"),
    freeKitQty: wantsFreeKit ? 1 : 0,
  };

  const ship = Number(cat.shipping.price) || 0;
  const total = Math.round((sub + ship) * 100) / 100;
  const amountCents = Math.round(total * 100);
  if (amountCents <= 0) bad("Montant invalide.");

  const cgvAcceptedAt = new Date().toISOString();
  const stripeHeaders = {
    Authorization: "Bearer " + env.STRIPE_SECRET_KEY.trim(),
    "Content-Type": "application/x-www-form-urlencoded",
  };

  // Réutilisation sécurisée d'une commande pending existante (empêche les PaymentIntents orphelins après #pback)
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
              return json({ error: "Ta commande précédente est déjà payée ou en cours de traitement. Actualise la page pour éviter un double paiement." }, 409);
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
                return json({ error: "Impossible de mettre à jour le paiement en cours. Réessaie dans un instant." }, 409);
              }
              const updatedPi = await piUpd.json();
              if (!updatedPi.id || !updatedPi.client_secret || Number(updatedPi.amount) !== amountCents) {
                return json({ error: "Impossible de mettre à jour le paiement en cours. Réessaie dans un instant." }, 409);
              }
              await env.ORDERS.put("order:" + existing.id, JSON.stringify({
                ...existing,
                updatedAt: cgvAcceptedAt,
                amountCents,
                total,
                sub,
                ship,
                customer,
                items,
                sizingKitOffer,
                cgvAccepted: true,
                cgvVersion: CURRENT_CGV_VERSION,
                cgvAcceptedAt,
              }));
              if (existing.customer && existing.customer.email && normalizeEmail(existing.customer.email) !== normalizeEmail(customer.email)) {
                const prevHash = await emailKeyHash(normalizeEmail(existing.customer.email));
                await clearPendingFreeKitLockIfOwned(env, prevHash, existing.id);
              }
              if (wantsFreeKit && elig.hash) {
                await env.ORDERS.put("free_kit_pending:" + elig.hash, JSON.stringify({
                  orderId: existing.id,
                  paymentIntentId: existing.paymentIntentId,
                  updatedAt: cgvAcceptedAt,
                }));
              } else if (elig.hash) {
                await clearPendingFreeKitLockIfOwned(env, elig.hash, existing.id);
              }
              if (!(await env.ORDERS.get("pi:" + existing.paymentIntentId))) {
                await env.ORDERS.put("pi:" + existing.paymentIntentId, existing.id);
              }
              return json({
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
                await env.ORDERS.put("order:" + existing.id, JSON.stringify({
                  ...existing,
                  updatedAt: cgvAcceptedAt,
                  customer,
                  items,
                  sizingKitOffer,
                  cgvAccepted: true,
                  cgvVersion: CURRENT_CGV_VERSION,
                  cgvAcceptedAt,
                }));
                if (wantsFreeKit && elig.hash) {
                  await env.ORDERS.put("free_kit_pending:" + elig.hash, JSON.stringify({
                    orderId: existing.id,
                    paymentIntentId: existing.paymentIntentId,
                    updatedAt: cgvAcceptedAt,
                  }));
                } else if (elig.hash) {
                  await clearPendingFreeKitLockIfOwned(env, elig.hash, existing.id);
                }
                if (!(await env.ORDERS.get("pi:" + existing.paymentIntentId))) {
                  await env.ORDERS.put("pi:" + existing.paymentIntentId, existing.id);
                }
                return json({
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
                return json({ error: "Un paiement est déjà en cours pour cette commande. Patiente un instant ou actualise la page." }, 409);
              }
              const canceledPi = await piCancel.json();
              if (!canceledPi || canceledPi.status !== "canceled") {
                return json({ error: "Un paiement est déjà en cours pour cette commande. Patiente un instant ou actualise la page." }, 409);
              }
              await env.ORDERS.put("order:" + existing.id, JSON.stringify({
                ...existing,
                status: "canceled",
                canceledAt: cgvAcceptedAt,
                canceledReason: "replaced",
              }));
              if (elig.hash) await clearPendingFreeKitLockIfOwned(env, elig.hash, existing.id);
            } else if (livePi.status === "canceled") {
              await env.ORDERS.put("order:" + existing.id, JSON.stringify({
                ...existing,
                status: "canceled",
                canceledAt: cgvAcceptedAt,
                canceledReason: "replaced",
              }));
              if (elig.hash) await clearPendingFreeKitLockIfOwned(env, elig.hash, existing.id);
            } else {
              return json({ error: "Un paiement est déjà en cours pour cette commande. Patiente un instant ou actualise la page." }, 409);
            }
          }
        } else if (piGet.status !== 404) {
          return json({ error: "Le paiement est indisponible pour le moment." }, 502);
        }
      }
    }
  }

  // Protection contre les sessions simultanées : un seul PaymentIntent pending actif avec sizing kit offert par e-mail
  if (wantsFreeKit && elig.hash) {
    const rawLock = await env.ORDERS.get("free_kit_pending:" + elig.hash);
    let lock = null;
    if (rawLock) {
      try { lock = JSON.parse(rawLock); } catch { lock = null; }
    }
    if (lock && !lock.released && lock.orderId && lock.orderId !== existingOrderId) {
      const rawOther = await env.ORDERS.get("order:" + lock.orderId);
      if (rawOther) {
        let other = null;
        try { other = JSON.parse(rawOther); } catch { other = null; }
        if (other && (other.status === "paid" || other.status === "shipped")) {
          const checkGrant = await findFreeKitEligibilityForEmail(env, customer.email);
          if (checkGrant.hasGrantedFreeKit) {
            return json({
              error: "Tu as déjà bénéficié de ton sizing kit offert. Tu peux renseigner directement tes tailles ou ajouter un sizing kit à ta commande.",
              code: "FREE_KIT_INELIGIBLE",
            }, 409);
          }
        } else if (other && other.status === "pending" && other.paymentIntentId && String(other.paymentIntentId).startsWith("pi_")) {
          const otherPiRes = await fetch(STRIPE_PI + "/" + encodeURIComponent(other.paymentIntentId), {
            headers: { Authorization: "Bearer " + env.STRIPE_SECRET_KEY.trim() },
          });
          if (otherPiRes.ok) {
            const otherPi = await otherPiRes.json();
            if (otherPi && matchesStripeLivemode(otherPi, stripeMode)) {
              if (otherPi.status === "succeeded") {
                if (validPaymentIntentForOrder(otherPi, other)) {
                  await markOrderPaid(env, other);
                }
                const checkGrantAfter = await findFreeKitEligibilityForEmail(env, customer.email);
                if (checkGrantAfter.hasGrantedFreeKit) {
                  return json({
                    error: "Tu as déjà bénéficié de ton sizing kit offert. Tu peux renseigner directement tes tailles ou ajouter un sizing kit à ta commande.",
                    code: "FREE_KIT_INELIGIBLE",
                  }, 409);
                }
              }
              if (otherPi.status === "processing" || otherPi.status === "requires_confirmation" || otherPi.status === "requires_action") {
                return json({
                  error: "Un paiement utilisant le sizing kit offert est déjà en cours pour cette adresse e-mail. Patiente un instant ou termine-le avant de réessayer.",
                  code: "FREE_KIT_IN_PROGRESS",
                }, 409);
              }
              if (otherPi.status === "requires_payment_method") {
                const cancelRes = await fetch(STRIPE_PI + "/" + encodeURIComponent(other.paymentIntentId) + "/cancel", {
                  method: "POST",
                  headers: stripeHeaders,
                });
                if (!cancelRes.ok) {
                  return json({ error: "Un paiement utilisant le sizing kit offert est déjà ouvert pour cette adresse e-mail. Réessaie dans un instant." }, 409);
                }
                const canceledOther = await cancelRes.json();
                if (!canceledOther || canceledOther.status !== "canceled") {
                  return json({ error: "Un paiement utilisant le sizing kit offert est déjà ouvert pour cette adresse e-mail. Réessaie dans un instant." }, 409);
                }
                await env.ORDERS.put("order:" + other.id, JSON.stringify({
                  ...other,
                  status: "canceled",
                  canceledAt: cgvAcceptedAt,
                  canceledReason: "replaced_concurrent_free_kit",
                }));
              } else if (otherPi.status === "canceled") {
                await env.ORDERS.put("order:" + other.id, JSON.stringify({
                  ...other,
                  status: "canceled",
                  canceledAt: cgvAcceptedAt,
                  canceledReason: "stripe_canceled",
                }));
              }
            }
          } else if (otherPiRes.status !== 404) {
            return json({ error: "Le paiement est indisponible pour le moment." }, 502);
          }
        }
      }
    }
  }

  const rev = String(9999999999999 - Date.now()).padStart(13, "0"); // les commandes récentes apparaissent en premier
  const id = rev + "-" + crypto.randomUUID().slice(0, 8);
  const checkoutToken = (crypto.randomUUID() + crypto.randomUUID()).replace(/-/g, "");

  const form = new URLSearchParams();
  form.set("amount", String(amountCents));
  form.set("currency", "eur");
  form.set("automatic_payment_methods[enabled]", "true");
  if (!areEmailsDisabled(env)) {
    form.set("receipt_email", customer.email);
  }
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
    return json({ error: "Le paiement est indisponible pour le moment." }, 502);
  }
  const pi = await r.json();
  if (!pi.id || !pi.client_secret) return json({ error: "Le paiement est indisponible pour le moment." }, 502);

  await env.ORDERS.put("order:" + id, JSON.stringify({
    id, created: new Date().toISOString(), status: "pending", paymentIntentId: pi.id, checkoutToken, amountCents, total, sub, ship, customer, items,
    sizingKitOffer,
    cgvAccepted: true, cgvVersion: CURRENT_CGV_VERSION, cgvAcceptedAt,
  }));
  await env.ORDERS.put("pi:" + pi.id, id);
  if (wantsFreeKit && elig.hash) {
    await env.ORDERS.put("free_kit_pending:" + elig.hash, JSON.stringify({
      orderId: id,
      paymentIntentId: pi.id,
      updatedAt: cgvAcceptedAt,
    }));
  }
  return json({ orderId: id, clientSecret: pi.client_secret, publishableKey: env.STRIPE_PUBLISHABLE_KEY.trim(), total, checkoutToken });
}

async function confirmPay(req, env) {
  if (!env.ORDERS || !env.STRIPE_SECRET_KEY) bad("La boutique n’est pas encore configurée.");
  if (!stripeSecretMode(env.STRIPE_SECRET_KEY)) bad("Clé secrète Stripe invalide.");
  const b = await req.json().catch(() => ({}));
  if (!ID_RE.test(b.orderId || "")) bad("Commande invalide.");
  const raw = await env.ORDERS.get("order:" + b.orderId);
  if (!raw) return json({ error: "Commande introuvable." }, 404);
  const o = JSON.parse(raw);
  if (o.status === "pending" && (await stripePaid(env, o))) {
    await markOrderPaid(env, o);
  } else if (o.status === "paid" && (o.emailPending === true || (o.duplicateFreeKitConflict === true && !o.duplicateFreeKitAlertSentAt))) {
    await markOrderPaid(env, o);
  }
  return json({ paid: o.status === "paid" || o.status === "shipped", canceled: o.status === "canceled" });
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

async function stripeWebhook(req, env) {
  const secretMode = stripeSecretMode(env.STRIPE_SECRET_KEY);
  if (!env.ORDERS || !env.STRIPE_WEBHOOK_SECRET || !secretMode) {
    return json({ error: "Webhook non configuré." }, 500);
  }
  const rawBody = await req.text();
  const sigHeader = req.headers.get("stripe-signature") || "";
  const valid = await verifyStripeSignature(rawBody, sigHeader, env.STRIPE_WEBHOOK_SECRET);
  if (!valid) return json({ error: "Signature invalide." }, 400);

  let event;
  try { event = JSON.parse(rawBody); } catch { return json({ error: "Payload invalide." }, 400); }

  // Le mode de l'événement (test/live) doit être le même que celui de nos clés.
  if (!matchesStripeLivemode(event, secretMode)) {
    return json({ error: "Mode Stripe incohérent." }, 400);
  }

  if (event && event.type === "payment_intent.succeeded") {
    const pi = event.data && event.data.object;
    if (!matchesStripeLivemode(pi, secretMode)) {
      return json({ error: "Mode Stripe incohérent." }, 400);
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
          } else if (o.status === "paid" && (o.emailPending === true || (o.duplicateFreeKitConflict === true && !o.duplicateFreeKitAlertSentAt))) {
            await markOrderPaid(env, o);
          }
        }
      }
    }
  } else if (event && event.type === "payment_intent.canceled") {
    const pi = event.data && event.data.object;
    if (!matchesStripeLivemode(pi, secretMode)) {
      return json({ error: "Mode Stripe incohérent." }, 400);
    }
    await handlePaymentIntentCanceled(env, pi);
  } else if (event && event.type === "charge.refunded") {
    const charge = event.data && event.data.object;
    if (!matchesStripeLivemode(charge, secretMode)) {
      return json({ error: "Mode Stripe incohérent." }, 400);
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
          return json({ error: "Stripe indisponible." }, 502);
        }
        if (chRes.ok) {
          const charge = await chRes.json();
          if (!matchesStripeLivemode(charge, secretMode)) {
            return json({ error: "Mode Stripe incohérent." }, 400);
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
          return json({ error: "Stripe indisponible." }, 502);
        }
      }
    }
  }
  return json({ received: true });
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
  const shipLabel = o.shippingLabel || "Livraison en Lettre Suivie";
  const addressHtml = hasAddress
    ? `<p><b>${esc(c.name || "")}</b><br>${esc(c.address || "")}${c.address2 ? "<br>" + esc(c.address2) : ""}<br>${esc(c.zip || "")} ${esc(c.city || "")}, ${esc(c.country || "")}${c.phone ? "<br>Tél. : " + esc(c.phone) : ""}</p>`
    : "<p>Adresse non renseignée.</p>";
  const addressText = hasAddress
    ? `${c.name || ""}\n${c.address || ""}${c.address2 ? "\n" + c.address2 : ""}\n${c.zip || ""} ${c.city || ""}, ${c.country || ""}${c.phone ? "\nTél. : " + c.phone : ""}`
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

  const itemsHtml = items.map((it, idx) => {
    const qty = Number(it.qty) > 0 ? Number(it.qty) : 1;
    const unitPrice = Number(it.p) || 0;
    const lineTotal = unitPrice * qty;
    const details = lines(it, o, idx).map(esc).join("<br>");
    return `<div style="background:#f6f3f3;padding:10px 12px;margin:8px 0;border-left:3px solid #6d0f23">
      <div><b>${esc(it.n)}</b> · Qté : ${qty} · Prix unitaire : ${esc(eur(unitPrice))} · Total ligne : <b>${esc(eur(lineTotal))}</b></div>
      <div style="margin-top:4px;font-size:14px;color:#333">${details}</div>
    </div>`;
  }).join("");

  const itemsText = items.map((it, idx) => {
    const qty = Number(it.qty) > 0 ? Number(it.qty) : 1;
    const unitPrice = Number(it.p) || 0;
    const lineTotal = unitPrice * qty;
    return `- ${it.n} | Qté : ${qty} | Prix unitaire : ${eur(unitPrice)} | Total : ${eur(lineTotal)}\n  ` + lines(it, o, idx).join("\n  ");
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

  const hasAnyWaitingKit = !o.duplicateFreeKitConflict && items.some((it) => it && it.k === "set" && (it.mode === "kit" || it.mode === "paid_kit"));
  const customerClosingHtml = o.duplicateFreeKitConflict
    ? `<p style="margin-top:20px">Le sizing kit offert étant limité à une seule attribution gratuite par cliente, notre équipe te contactera par e-mail concernant tes tailles pour cette commande. Pour toute question, réponds à cet e-mail ou écris à <a href="mailto:${ADMIN_EMAIL}">${ADMIN_EMAIL}</a>.</p>`
    : (hasAnyWaitingKit
      ? `<p style="margin-top:20px">Dès réception de ton sizing kit, essaie tes capsules et réponds simplement à cet e-mail (ou écris à <a href="mailto:${ADMIN_EMAIL}">${ADMIN_EMAIL}</a>) pour me transmettre tes tailles.</p>`
      : `<p style="margin-top:20px">Si tu as la moindre question, réponds simplement à cet e-mail ou écris-moi à <a href="mailto:${ADMIN_EMAIL}">${ADMIN_EMAIL}</a>.</p>`);
  const customerClosingText = o.duplicateFreeKitConflict
    ? `Le sizing kit offert étant limité à une seule attribution gratuite par cliente, je te contacterai concernant tes tailles. Pour toute question, réponds à cet e-mail ou écris à ${ADMIN_EMAIL}.`
    : (hasAnyWaitingKit
      ? `Dès réception de ton sizing kit, essaie tes capsules et réponds à cet e-mail (ou écris à ${ADMIN_EMAIL}) pour me transmettre tes tailles.`
      : `Si tu as la moindre question, réponds à cet e-mail ou écris à ${ADMIN_EMAIL}.`);

  const adminConflictHtml = o.duplicateFreeKitConflict
    ? `<p style="background:#fdecea;border-left:4px solid #9e1b32;color:#6d0f23;padding:10px 12px;font-size:13px"><b>ANOMALIE SIZING KIT OFFERT :</b> la cliente a déjà bénéficié d’un sizing kit gratuit sur une commande antérieure (#${esc(String(o.duplicateFreeKitFirstOrderId || "").slice(-8).toUpperCase())}). <b>NE PAS AJOUTER DE 2e SIZING KIT GRATUIT au colis.</b> Paiement conservé normalement (sans remboursement automatique).</p>`
    : "";
  const adminConflictText = o.duplicateFreeKitConflict
    ? `[ANOMALIE SIZING KIT OFFERT] Sizing kit gratuit déjà attribué sur #${String(o.duplicateFreeKitFirstOrderId || "").slice(-8).toUpperCase()} — NE PAS AJOUTER DE 2e SIZING KIT GRATUIT au colis. Paiement conservé.`
    : "";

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
      ${customerClosingHtml}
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
      customerClosingText,
      ``,
      `À très vite,`,
      `Clawlypso`,
    ].join("\n"),
  };

  const adminPayload = {
    from: EMAIL_FROM,
    to: [ADMIN_EMAIL],
    reply_to: c.email,
    subject: `${o.duplicateFreeKitConflict ? "[ANOMALIE KIT] " : ""}Nouvelle commande payée #${code} – ${c.name || "Cliente"} (${eur(Number(o.total) || 0)})`,
    html: `<!DOCTYPE html><html lang="fr"><body style="font-family:system-ui,-apple-system,sans-serif;color:#111;max-width:620px;margin:0 auto;padding:20px;line-height:1.55">
      <h1 style="font-size:20px;margin:0 0 10px">Nouvelle commande payée #${esc(code)}</h1>
      ${adminConflictHtml}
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
      adminConflictText,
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

async function sendDuplicateFreeKitAlert(env, o) {
  if (!o || !o.duplicateFreeKitConflict || o.duplicateFreeKitAlertSentAt) return;
  if (areEmailsDisabled(env)) return;
  const apiKey = typeof env.RESEND_API_KEY === "string" ? env.RESEND_API_KEY.trim() : "";
  if (!apiKey) return;

  const code = orderCode(o);
  const firstCode = String(o.duplicateFreeKitFirstOrderId || "").slice(-8).toUpperCase() || "INCONNUE";
  const c = o.customer || {};
  const payload = {
    from: EMAIL_FROM,
    to: [ADMIN_EMAIL],
    subject: `ALERTE ANOMALIE – Double sizing kit offert détecté (#${code})`,
    html: `<!DOCTYPE html><html lang="fr"><body style="font-family:system-ui,-apple-system,sans-serif;color:#111;max-width:620px;margin:0 auto;padding:20px;line-height:1.55">
      <h1 style="font-size:20px;color:#6d0f23;margin:0 0 12px">Alerte anomalie – Double sizing kit offert (#${esc(code)})</h1>
      <p>Deux commandes payées avec demande de <b>sizing kit offert</b> ont été confirmées quasi simultanément pour la même adresse e-mail :</p>
      <ul>
        <li><b>Commande ayant conservé l’offre :</b> #${esc(firstCode)}</li>
        <li><b>Seconde commande en anomalie :</b> #${esc(code)} (${esc(eur(Number(o.total) || 0))})</li>
        <li><b>Cliente :</b> ${esc(c.name || "")} (${esc(c.email || "")})</li>
      </ul>
      <p style="background:#fdecea;border-left:4px solid #9e1b32;padding:10px 12px"><b>Action à suivre :</b><br>1. <b>Ne pas préparer ni ajouter de 2e sizing kit gratuit</b> dans le colis #${esc(code)}.<br>2. Le paiement de la commande #${esc(code)} reste enregistré normalement (aucun remboursement automatique n’a été déclenché).<br>3. Contacte la cliente si nécessaire pour obtenir ses tailles ou lui proposer un sizing kit payant à 6,00 €.</p>
    </body></html>`,
    text: [
      `ALERTE ANOMALIE - Double sizing kit offert (#${code})`,
      ``,
      `Deux commandes payées avec sizing kit offert ont été confirmées pour la même adresse e-mail :`,
      `- Commande ayant conservé l'offre : #${firstCode}`,
      `- Seconde commande en anomalie : #${code} (${eur(Number(o.total) || 0)})`,
      `- Cliente : ${c.name || ""} (${c.email || ""})`,
      ``,
      `Action à suivre :`,
      `1. NE PAS préparer ni ajouter de 2e sizing kit gratuit dans le colis #${code}.`,
      `2. Le paiement de la commande #${code} est conservé normalement (pas de remboursement automatique).`,
      `3. Contacte la cliente pour ses tailles.`,
    ].join("\n"),
  };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const r = await fetch(RESEND_API, {
      method: "POST",
      headers: {
        Authorization: "Bearer " + apiKey,
        "Content-Type": "application/json",
        "Idempotency-Key": "dup-kit-alert-" + o.id,
      },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    if (r.ok) {
      await r.text().catch(() => "");
      const rawLatest = await env.ORDERS.get("order:" + o.id);
      if (rawLatest) {
        const cur = JSON.parse(rawLatest);
        cur.duplicateFreeKitAlertSentAt = new Date().toISOString();
        await env.ORDERS.put("order:" + cur.id, JSON.stringify(cur));
        Object.assign(o, cur);
      }
    } else {
      const errText = await r.text().catch(() => "");
      console.error("Duplicate kit alert Resend error", o.id, r.status, errText);
    }
  } catch (err) {
    console.error("Duplicate kit alert fetch error", o.id, err && err.message ? err.message : String(err));
  } finally {
    clearTimeout(timer);
  }
}

async function markOrderPaid(env, o) {
  const rawLatest = await env.ORDERS.get("order:" + o.id);
  const latest = rawLatest ? JSON.parse(rawLatest) : o;
  if (latest.status === "pending") {
    const paidAt = new Date().toISOString();
    const elig = await findFreeKitEligibilityForEmail(env, latest.customer && latest.customer.email, latest.id);
    const hasFreeKit = orderHasFreeSizingKit(latest);
    const isDuplicateFreeKit = Boolean(
      hasFreeKit &&
      elig.hasGrantedFreeKit &&
      elig.freeKitOrderId &&
      elig.freeKitOrderId !== latest.id
    );

    latest.status = "paid";
    latest.paidAt = paidAt;
    latest.emailPending = true;
    if (isDuplicateFreeKit) {
      latest.duplicateFreeKitConflict = true;
      latest.duplicateFreeKitFirstOrderId = elig.freeKitOrderId;
      latest.duplicateFreeKitDetectedAt = paidAt;
    }

    await env.ORDERS.put("order:" + latest.id, JSON.stringify(latest));

    if (elig.hash) {
      if (hasFreeKit && !isDuplicateFreeKit) {
        await env.ORDERS.put("free_kit_used:" + elig.hash, JSON.stringify({
          orderId: latest.id,
          grantedAt: paidAt,
        }));
        await env.ORDERS.put("email_paid:" + elig.hash, JSON.stringify({
          orderId: elig.firstPaidOrderId || latest.id,
          paidAt: elig.firstPaidAt || paidAt,
          freeKitGranted: true,
          freeKitOrderId: latest.id,
        }));
      } else if (!elig.hasPaid) {
        await env.ORDERS.put("email_paid:" + elig.hash, JSON.stringify({
          orderId: latest.id,
          paidAt,
          freeKitGranted: false,
          freeKitOrderId: null,
        }));
      }
      await clearPendingFreeKitLockIfOwned(env, elig.hash, latest.id);
    }
  }
  Object.assign(o, latest);
  if (o.status === "paid" && o.emailPending === true) {
    await sendOrderEmails(env, o);
  }
  if ((o.status === "paid" || o.status === "shipped") && o.duplicateFreeKitConflict === true && !o.duplicateFreeKitAlertSentAt) {
    await sendDuplicateFreeKitAlert(env, o);
  }
}

function adminDuplicateKitNotice(o) {
  if (!o || !o.duplicateFreeKitConflict) return "";
  const firstCode = String(o.duplicateFreeKitFirstOrderId || "").slice(-8).toUpperCase() || "antérieure";
  return `<p class="em em-err"><b>ANOMALIE SIZING KIT OFFERT :</b> un sizing kit gratuit a déjà été attribué sur #${esc(firstCode)}. <b>Ne pas ajouter de 2e sizing kit gratuit au colis</b> (paiement conservé sans remboursement automatique).</p>`;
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

function authed(req, env) {
  const h = req.headers.get("authorization") || "";
  if (!env.ADMIN_PASSWORD || !h.startsWith("Basic ")) return false;
  let p;
  try { p = atob(h.slice(6)).split(":").slice(1).join(":"); } catch { return false; }
  let d = p.length ^ env.ADMIN_PASSWORD.length;
  for (let i = 0; i < p.length; i++) d |= p.charCodeAt(i) ^ (env.ADMIN_PASSWORD.charCodeAt(i) || 0);
  return d === 0;
}

function lines(it, o = null, itemIdx = -1) {
  if (it.k !== "set") {
    if (it.shape && it.len) {
      const l = [it.shape + " · " + it.len.toLowerCase()];
      if (it.req) l.push("Demande : " + it.req);
      return l;
    }
    return ["Accessoire"];
  }
  const l = [it.shape + " · " + it.len.toLowerCase()];
  if (it.mode === "kit") {
    if (o && o.duplicateFreeKitConflict) {
      l.push("ANOMALIE – Sizing kit offert déjà utilisé (NE PAS ajouter de 2e sizing kit gratuit au colis ; tailles à vérifier)");
    } else {
      const firstKitIdx = o && Array.isArray(o.items)
        ? o.items.findIndex((x) => x && x.k === "set" && x.mode === "kit")
        : -1;
      if (itemIdx > -1 && firstKitIdx > -1 && itemIdx > firstKitIdx) {
        l.push("Tailles à recevoir via le sizing kit offert de cette commande (1 seul sizing kit gratuit inclus)");
      } else {
        l.push("SIZING KIT OFFERT (1 seul par cliente) à ajouter au colis (tailles à recevoir ensuite)");
      }
    }
  } else if (it.mode === "paid_kit") {
    l.push("SIZING KIT PAYANT (6,00 €) inclus dans la commande — tailles à recevoir ensuite");
  } else {
    l.push("Tailles en " + (it.unit === "mm" ? "millimètres" : "numéros de capsules"));
    it.sz.forEach((h, i) => l.push((i ? "Main droite : " : "Main gauche : ") + h.join(" · ") + "  (pouce · index · majeur · annulaire · auriculaire)"));
  }
  if (it.req) l.push("Demande : " + it.req);
  return l;
}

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

async function withdrawal(req, env) {
  if (!env.ORDERS) bad("La boutique n’est pas encore configurée.");
  let b;
  try { b = await req.json(); } catch { bad("Requête invalide."); }
  if (!b || typeof b !== "object") bad("Requête invalide.");

  if (clean(b.website, 100)) {
    return json({ ok: true, ref: "ENREGISTRE", submittedAtFr: new Date().toLocaleString("fr-FR", { timeZone: "Europe/Paris" }), emailSent: true });
  }

  const cat = await catalog(env, req);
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

  return json({
    ok: true,
    ref,
    submittedAt,
    submittedAtFr,
    productName: p.n,
    emailSent: Boolean(cRes.ok),
  });
}

function orderStatusLabel(o) {
  const label = { paid: "PAYÉE – à préparer", shipped: "Expédiée", pending: "Paiement non terminé", canceled: "Annulée (remplacée)" };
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

async function admin(req, env, url) {
  if (!authed(req, env)) return new Response("Mot de passe requis", { status: 401, headers: { "WWW-Authenticate": 'Basic realm="Claw Lypso", charset="UTF-8"' } });
  if (!env.ORDERS) return new Response("Espace KV « ORDERS » non relié.", { status: 500 });

  if (url.pathname === "/admin/catalogue" && req.method === "GET") {
    return new Response(renderCatalogAdminPage(isStagingEnv(env)), {
      headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex" },
    });
  }

  if (url.pathname === "/admin/api/catalog" && req.method === "GET") {
    const cat = await catalog(env, req);
    return json({ catalog: cat });
  }

  if (url.pathname === "/admin/api/catalog" && req.method === "POST") {
    if (req.headers.get("origin") !== url.origin) return json({ error: "Refusé." }, 403);
    let body;
    try { body = await req.json(); } catch { bad("Requête invalide."); }
    const fallback = await baseCatalog(env, req);
    const cleaned = validateCatalogInput(body, fallback);
    await env.ORDERS.put("catalog:data", JSON.stringify(cleaned));
    return json({ ok: true, catalog: cleaned });
  }

  if (url.pathname === "/admin/api/media" && req.method === "POST") {
    if (req.headers.get("origin") !== url.origin) return json({ error: "Refusé." }, 403);
    let body;
    try { body = await req.json(); } catch { bad("Requête invalide."); }
    const dataUrl = typeof body?.dataUrl === "string" ? body.dataUrl : "";
    const m = dataUrl.match(/^data:(image\/(?:webp|jpeg|png));base64,([A-Za-z0-9+/=]+)$/);
    if (!m) bad("Format d’image invalide (WebP, JPEG ou PNG uniquement).");
    const declaredMime = m[1];
    const b64 = m[2];
    if (b64.length > Math.ceil(MAX_MEDIA_BYTES * 1.4)) bad("Image trop volumineuse (max 2 Mo après compression).");
    let bin;
    try { bin = atob(b64); } catch { bad("Image invalide."); }
    if (!bin.length || bin.length > MAX_MEDIA_BYTES) bad("Image trop volumineuse (max 2 Mo après compression).");
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const sniffed = sniffImageMime(bytes);
    if (!sniffed || !["image/webp", "image/jpeg", "image/png"].includes(sniffed)) {
      bad("Contenu d’image invalide (WebP, JPEG ou PNG requis).");
    }
    const contentType = sniffed || declaredMime;
    const id = crypto.randomUUID().toLowerCase();
    await env.ORDERS.put("img:" + id, bytes, { metadata: { contentType } });
    return json({ id, url: "/api/media/" + id, contentType, sizeBytes: bytes.length });
  }

  if (req.method === "POST" && url.pathname === "/admin/ship") {
    if (req.headers.get("origin") !== url.origin) return new Response("Refusé", { status: 403 });
    const id = (await req.formData()).get("id");
    if (ID_RE.test(id || "")) {
      const raw = await env.ORDERS.get("order:" + id);
      if (raw) {
        const o = JSON.parse(raw);
        if (o.refundStatus === "full") {
          return new Response(null, { status: 303, headers: { Location: "/admin?err=refunded" } });
        }
        if (o.status === "paid") {
          o.status = "shipped";
          await env.ORDERS.put("order:" + id, JSON.stringify(o));
        }
      }
    }
    return new Response(null, { status: 303, headers: { Location: "/admin" } });
  }

  if (req.method === "POST" && url.pathname === "/admin/withdrawal/close") {
    if (req.headers.get("origin") !== url.origin) return new Response("Refusé", { status: 403 });
    const id = (await req.formData()).get("id");
    if (ID_RE.test(id || "")) {
      const raw = await env.ORDERS.get("withdrawal:" + id);
      if (raw) { const w = JSON.parse(raw); w.status = "closed"; w.closedAt = new Date().toISOString(); await env.ORDERS.put("withdrawal:" + id, JSON.stringify(w)); }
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
      if (await stripePaid(env, o)) { await markOrderPaid(env, o); }
    } else if (o.status === "paid" && o.emailPending === true && checks < 8) {
      checks++;
      await sendOrderEmails(env, o);
    }
    orders.push(o);
  }
  const errBanner = url.searchParams.get("err") === "refunded"
    ? `<p class="em em-err"><b>Action refusée :</b> cette commande est intégralement remboursée et ne peut pas être marquée comme expédiée.</p>`
    : "";
  const cards = orders.map((o) => `<section class="o ${esc(o.status)}${o.refundStatus === "full" ? " refunded" : ""}">
<h2>#${esc(o.id.slice(-8).toUpperCase())} · ${esc(orderStatusLabel(o))}${o.refundStatus === "full" ? " · REMBOURSÉE" : (o.refundStatus === "partial" ? " · Remboursement partiel" : "")}${o.duplicateFreeKitConflict ? " · ANOMALIE KIT" : ""}</h2>
<p class="d">${esc(new Date(o.created).toLocaleString("fr-FR", { timeZone: "Europe/Paris" }))} · total ${eur(o.total)} (dont livraison ${eur(o.ship)})${o.cgvVersion ? ` · CGV v${esc(o.cgvVersion)} acceptées${o.cgvAcceptedAt ? " le " + esc(new Date(o.cgvAcceptedAt).toLocaleString("fr-FR", { timeZone: "Europe/Paris" })) : ""}` : ""}</p>
${adminDuplicateKitNotice(o)}
${adminRefundNotice(o)}
${adminEmailNotice(o)}
<p><b>${esc(o.customer.name)}</b><br>${esc(o.customer.address)}${o.customer.address2 ? "<br>" + esc(o.customer.address2) : ""}<br>${esc(o.customer.zip)} ${esc(o.customer.city)}, ${esc(o.customer.country)}<br>${esc(o.customer.email)}${o.customer.phone ? " · " + esc(o.customer.phone) : ""}</p>
${o.items.map((it, idx) => `<div class="it"><b>${esc(it.n)}</b> – ${eur(it.p)}<br>${lines(it, o, idx).map(esc).join("<br>")}</div>`).join("")}
${o.status === "paid" && o.refundStatus !== "full" ? `<form method="post" action="/admin/ship"><input type="hidden" name="id" value="${esc(o.id)}"><button>Marquer comme expédiée</button></form>` : ""}
</section>`).join("") || "<p>Aucune commande pour l’instant.</p>";

  const wList = await env.ORDERS.list({ prefix: "withdrawal:", limit: 25 });
  const withdrawals = [];
  for (const k of wList.keys) {
    const raw = await env.ORDERS.get(k.name);
    if (raw) withdrawals.push(JSON.parse(raw));
  }
  const wCards = withdrawals.map((w) => `<section class="o ${w.status === "closed" ? "shipped" : "paid"}">
<h2>Rétractation #${esc(w.ref || String(w.id).slice(-8).toUpperCase())} · ${w.status === "closed" ? "Traitée" : "À traiter"}</h2>
<p class="d">${esc(w.submittedAtFr || w.submittedAt)} · Commande indiquée : ${esc(w.orderCode)} · ${w.matchedOrderId ? "Correspondance : #" + esc(w.matchedOrderId.slice(-8).toUpperCase()) : "Non retrouvée (vérification manuelle)"}</p>
${w.isLate ? `<p class="em em-warn"><b>Date de réception déclarée &gt; 14 jours</b> (${Number(w.daysSinceReceipt) || 0} jours).</p>` : ""}
${w.customerEmailError ? `<p class="em em-err"><b>Accusé cliente non envoyé :</b> ${esc(w.customerEmailError)}</p>` : ""}
<p><b>${esc(w.customer.name)}</b> · ${esc(w.customer.email)}<br>Produit : ${esc(w.productName)} · Reçu le : ${esc(w.receivedDate)}${w.note ? `<br>Précisions : ${esc(w.note)}` : ""}</p>
${w.status !== "closed" ? `<form method="post" action="/admin/withdrawal/close"><input type="hidden" name="id" value="${esc(w.id)}"><button>Marquer comme traitée</button></form>` : ""}
</section>`).join("") || "<p>Aucune demande de rétractation pour l’instant.</p>";

  const staging = isStagingEnv(env);
  const stagingBanner = staging
    ? `<div class="stg"><b>ENVIRONNEMENT DE STAGING (white-shape-c6a8-staging)</b> — Données de test isolées. Envoi d’e-mails désactivé (aucun e-mail réel ne partira, même si RESEND_API_KEY est définie).</div>`
    : "";

  return new Response(`<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${staging ? "[STAGING] " : ""}Commandes – Claw Lypso</title>
<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:20px auto;padding:0 16px;color:#111}h1{font-size:22px}.nav{display:flex;gap:8px;margin:0 0 18px;border-bottom:1px solid #ddd;padding-bottom:12px;flex-wrap:wrap}.nav a{padding:8px 14px;text-decoration:none;color:#111;border:1px solid #ccc;font-size:14px;font-weight:600}.nav a.on{background:#111;color:#fff;border-color:#111}.stg{background:#fff8e1;border:2px solid #b26a00;color:#6d4100;padding:12px 14px;margin:0 0 20px;font-size:14px}.o{border:1px solid #ddd;padding:14px;margin:14px 0}.o.paid{border:2px solid #6d0f23}.o.refunded{border:2px solid #9e1b32;background:#fdf6f7}.o.shipped{opacity:.6}.o.pending{background:#faf5f5}h2{font-size:16px;margin:0}.d{color:#666;font-size:14px}.it{background:#f6f3f3;padding:8px 10px;margin:8px 0;overflow-wrap:anywhere}.em{padding:8px 10px;margin:8px 0;font-size:13px;overflow-wrap:anywhere}.em-err{background:#fdecea;border-left:3px solid #9e1b32;color:#6d0f23}.em-warn{background:#fff8e1;border-left:3px solid #b26a00;color:#6d4100}button{padding:10px 14px;background:#000;color:#fff;border:0;cursor:pointer}hr{border:0;border-top:1px solid #ddd;margin:32px 0 24px}</style></head>
<body>${stagingBanner}<nav class="nav"><a href="/admin" class="on">Commandes &amp; Rétractations</a><a href="/admin/catalogue">Catalogue &amp; Photos</a><a href="/" target="_blank" rel="noopener">Voir la boutique ↗</a></nav>${errBanner}<h1>Commandes (les 25 dernières)</h1>${cards}<hr><h1>Demandes de rétractation (les 25 dernières)</h1>${wCards}</body></html>`, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex" } });
}



