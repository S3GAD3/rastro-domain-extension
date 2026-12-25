// Utilidades de nombres de dominio: extracción tolerante, validación,
// dominio registrable, plataformas de alojamiento de terceros, IDN/punycode
// e indicadores léxicos de phishing. Sin red: se puede probar con Node.

import { isIPv4, isIPv6, refang } from "./ip.js";

export function sanitizeHost(h) {
  return String(h || "").trim().replace(/\.$/, "").replace(/^\[|\]$/g, "").toLowerCase();
}

// Convierte etiquetas unicode a punycode usando el parser de URL del motor.
function toAscii(host) {
  if (/^[\x00-\x7f]*$/.test(host)) return host;
  try { return new URL(`http://${host}`).hostname; } catch { return host; }
}

// Reconoce, por orden: dirección de correo (cabeceras "Nombre <a@b.com>"
// incluidas), URL con esquema, host suelto con ruta/puerto o un dominio dentro
// de texto copiado. Admite formas desactivadas (ejemplo[.]com, hxxps://).
export function extractHost(raw) {
  const text = refang(raw).trim();
  if (!text) return "";
  const email = text.match(/<?[^\s<>@"]+@([^\s<>@"]+\.[^\s<>@"]+?)>?$/) || text.match(/[^\s<>@"(),;:]+@([a-z0-9.-]+\.[a-z0-9-]{2,63})/i);
  if (email && !/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) return toAscii(sanitizeHost(email[1].replace(/[>\]).,;]+$/, "")));
  let candidate = text;
  try {
    candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? new URL(text).hostname : new URL(`http://${text.replace(/^\/+/, "").split(/\s/)[0]}`).hostname;
  } catch {
    candidate = text.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").split(/[\s/?#]/)[0].split(":")[0];
    if (candidate.includes("@")) candidate = candidate.split("@").pop();
  }
  candidate = sanitizeHost(candidate);
  if (isValidDomain(candidate) || isIPv4(candidate) || isIPv6(candidate)) return candidate;
  // Último recurso: primer dominio con aspecto válido dentro del texto.
  const hit = (text.match(/(?:[a-z0-9¡-￿](?:[a-z0-9¡-￿-]{0,61}[a-z0-9¡-￿])?\.)+(?:xn--[a-z0-9-]{2,59}|[a-z¡-￿]{2,63})/gi) || [])
    .map((h) => toAscii(sanitizeHost(h))).find(isValidDomain);
  return hit || candidate;
}

export function isValidDomain(host) {
  if (!host || host.length > 253 || isIPv4(host) || isIPv6(host)) return false;
  const labels = host.split(".");
  if (labels.length < 2) return false;
  const labelRe = /^(?!-)[a-z0-9_-]{1,63}(?<!-)$/i;
  if (!labels.every((l) => labelRe.test(l))) return false;
  return /^([a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i.test(labels[labels.length - 1]);
}

// Sufijos públicos de segundo nivel más frecuentes (subconjunto de la Public
// Suffix List). El informe muestra siempre host y dominio registrable para
// que el analista pueda corregirlo.
const PUBLIC_SUFFIXES = new Set(`
co.uk org.uk gov.uk ac.uk me.uk ltd.uk plc.uk net.uk sch.uk nhs.uk police.uk
com.au net.au org.au gov.au edu.au id.au asn.au
com.br net.br org.br gov.br edu.br
com.mx org.mx gob.mx edu.mx net.mx
com.ar org.ar gob.ar net.ar
com.co org.co gov.co net.co edu.co
com.pe org.pe gob.pe net.pe
com.cl gob.cl
com.ve gob.ve com.ec gob.ec com.uy gub.uy com.py com.bo com.do com.gt com.pa com.sv com.hn com.ni co.cr
com.es org.es gob.es nom.es edu.es
com.pt gov.pt
co.jp ne.jp or.jp ac.jp go.jp
co.kr or.kr go.kr
com.cn net.cn org.cn gov.cn
com.tw com.hk com.sg com.my com.ph com.vn co.th co.id or.id
co.in net.in org.in gov.in ac.in
co.nz org.nz govt.nz
co.za org.za gov.za
com.tr gov.tr
com.ru org.ru com.ua gov.ua
co.il org.il gov.il
com.eg com.sa com.ng com.pk com.bd
`.trim().split(/\s+/));

// Plataformas donde cada cliente obtiene un subdominio propio: el titular del
// dominio registrable es la plataforma, no quien publica el contenido.
const PLATFORMS = [
  ["github.io", "GitHub Pages"], ["gitlab.io", "GitLab Pages"], ["blogspot.com", "Blogger (Google)"],
  ["wordpress.com", "WordPress.com"], ["wixsite.com", "Wix"], ["weebly.com", "Weebly"], ["webflow.io", "Webflow"],
  ["netlify.app", "Netlify"], ["vercel.app", "Vercel"], ["pages.dev", "Cloudflare Pages"], ["workers.dev", "Cloudflare Workers"],
  ["r2.dev", "Cloudflare R2"], ["web.app", "Firebase Hosting"], ["firebaseapp.com", "Firebase Hosting"], ["appspot.com", "Google App Engine"],
  ["herokuapp.com", "Heroku"], ["onrender.com", "Render"], ["fly.dev", "Fly.io"], ["glitch.me", "Glitch"], ["repl.co", "Replit"], ["replit.app", "Replit"],
  ["azurewebsites.net", "Microsoft Azure App Service"], ["azurestaticapps.net", "Azure Static Web Apps"], ["blob.core.windows.net", "Azure Blob Storage"], ["web.core.windows.net", "Azure Storage"],
  ["cloudfront.net", "Amazon CloudFront"], ["s3.amazonaws.com", "Amazon S3"], ["amplifyapp.com", "AWS Amplify"],
  ["000webhostapp.com", "000webhost"], ["godaddysites.com", "GoDaddy Sites"], ["square.site", "Square Online"], ["myshopify.com", "Shopify"],
  ["carrd.co", "Carrd"], ["framer.website", "Framer"], ["framer.app", "Framer"], ["mystrikingly.com", "Strikingly"], ["tumblr.com", "Tumblr"],
  ["ngrok-free.app", "ngrok (túnel)"], ["ngrok.io", "ngrok (túnel)"], ["ngrok.app", "ngrok (túnel)"], ["trycloudflare.com", "Cloudflare Tunnel"], ["loca.lt", "localtunnel"], ["serveo.net", "Serveo (túnel)"],
  ["duckdns.org", "DuckDNS (DNS dinámico)"], ["ddns.net", "No-IP (DNS dinámico)"], ["hopto.org", "No-IP (DNS dinámico)"], ["zapto.org", "No-IP (DNS dinámico)"],
  ["no-ip.org", "No-IP (DNS dinámico)"], ["sytes.net", "No-IP (DNS dinámico)"], ["servebeer.com", "No-IP (DNS dinámico)"], ["dynu.net", "Dynu (DNS dinámico)"],
  ["freedns.afraid.org", "FreeDNS (DNS dinámico)"], ["ipfs.dweb.link", "IPFS gateway"], ["ipfs.io", "IPFS gateway"], ["sites.google.com", "Google Sites"],
  ["notion.site", "Notion"], ["gitbook.io", "GitBook"], ["webnode.page", "Webnode"], ["jimdosite.com", "Jimdo"], ["yolasite.com", "Yola"]
];

export function platformOf(host) {
  for (const [suffix, name] of PLATFORMS) {
    if (host === suffix || host.endsWith(`.${suffix}`)) {
      const rest = host === suffix ? "" : host.slice(0, -suffix.length - 1);
      return { suffix, name, account: rest.split(".").pop() || "", dynamicDns: /DNS dinámico/.test(name), tunnel: /túnel|Tunnel|localtunnel/.test(name) };
    }
  }
  return null;
}

// Dominio registrable ICANN (el objeto que existe en el WHOIS/RDAP).
export function registrableDomainOf(host) {
  const labels = host.split(".");
  if (labels.length <= 2) return host;
  const lastTwo = labels.slice(-2).join(".");
  if (PUBLIC_SUFFIXES.has(lastTwo)) return labels.slice(-3).join(".");
  return lastTwo;
}

export const tldOf = (host) => host.split(".").pop();

// ---- Punycode (RFC 3492), solo decodificación, para mostrar la forma unicode.
function punyDecode(input) {
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
  let n = 128, i = 0, bias = 72;
  const out = [];
  let basic = input.lastIndexOf("-");
  if (basic < 0) basic = 0;
  for (let j = 0; j < basic; j++) out.push(input.charCodeAt(j));
  const adapt = (delta, num, first) => {
    delta = first ? Math.floor(delta / damp) : delta >> 1;
    delta += Math.floor(delta / num);
    let k = 0;
    while (delta > ((base - tMin) * tMax) >> 1) { delta = Math.floor(delta / (base - tMin)); k += base; }
    return k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
  };
  for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length;) {
    const oldi = i;
    for (let w = 1, k = base; ; k += base) {
      const c = input.charCodeAt(idx++);
      const digit = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : base;
      if (digit >= base) throw new Error("punycode inválido");
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
    }
    bias = adapt(i - oldi, out.length + 1, oldi === 0);
    n += Math.floor(i / (out.length + 1));
    i %= out.length + 1;
    out.splice(i++, 0, n);
  }
  return String.fromCodePoint(...out);
}

export function toUnicode(host) {
  return host.split(".").map((l) => {
    if (!/^xn--/i.test(l)) return l;
    try { return punyDecode(l.slice(4).toLowerCase()); } catch { return l; }
  }).join(".");
}

// Alfabetos presentes en el nombre (para detectar homógrafos: "аpple" con
// "а" cirílica, etc.).
export function scriptsOf(text) {
  const s = new Set();
  for (const ch of text) {
    if (/[a-z]/i.test(ch)) s.add("latino");
    else if (/\p{Script=Cyrillic}/u.test(ch)) s.add("cirílico");
    else if (/\p{Script=Greek}/u.test(ch)) s.add("griego");
    else if (/\p{Script=Latin}/u.test(ch)) s.add("latino");
    else if (/\p{Script=Arabic}/u.test(ch)) s.add("árabe");
    else if (/\p{Script=Han}/u.test(ch)) s.add("chino");
    else if (/\p{Script=Armenian}/u.test(ch)) s.add("armenio");
  }
  return [...s];
}

// Términos y marcas habituales en dominios de phishing (indicador léxico,
// nunca concluyente: el dominio legítimo de la marca también los contiene).
const SENSITIVE_TERMS = ["login", "signin", "sign-in", "logon", "verify", "verific", "secure", "segur", "account", "cuenta", "update", "actualiz",
  "banking", "banca", "wallet", "support", "soporte", "auth", "password", "contrasena", "webmail", "recover", "recuper", "unlock", "desbloq",
  "payment", "pago", "invoice", "factura", "refund", "reembolso", "delivery", "envio", "paquete", "aduana", "tracking", "incidencia", "alerta", "confirm"];
const BRANDS = ["paypal", "apple", "icloud", "microsoft", "office365", "outlook", "hotmail", "netflix", "amazon", "google", "gmail", "facebook", "instagram",
  "whatsapp", "santander", "bbva", "caixabank", "lacaixa", "sabadell", "bankinter", "unicaja", "kutxabank", "abanca", "ibercaja", "openbank", "ingdirect",
  "bizum", "correos", "seur", "mrw", "gls", "dhl", "fedex", "ups", "nacex", "hacienda", "aeat", "agenciatributaria", "seg-social", "dgt", "sepe",
  "movistar", "vodafone", "orange", "iberdrola", "endesa", "naturgy", "binance", "coinbase", "metamask", "wallapop", "booking", "airbnb", "docusign", "dropbox"];
const ABUSED_TLDS = new Set(["tk", "ml", "ga", "cf", "gq", "zip", "mov", "top", "xyz", "icu", "sbs", "cfd", "cyou", "rest", "click", "buzz", "monster", "lol", "quest", "bond"]);

export function lexicalIndicators(host, registrable) {
  const name = host.toLowerCase();
  const regLabel = registrable.split(".")[0];
  const terms = SENSITIVE_TERMS.filter((t) => name.includes(t));
  // Una marca cuenta solo si no es exactamente el dominio registrable (bbva.es).
  const brands = BRANDS.filter((b) => name.includes(b) && regLabel !== b);
  const hyphens = (host.match(/-/g) || []).length;
  return { terms, brands, hyphens, long: host.length > 40, deep: host.split(".").length > 4, abusedTld: ABUSED_TLDS.has(tldOf(host)) };
}
