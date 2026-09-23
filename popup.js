"use strict";

const $ = (id) => document.getElementById(id);
const state = {
  domain: "", tld: "", isSubdomain: false, time: "", caseRef: "",
  primaryIp: "", ipVersion: "", data: {}, sources: [], warnings: [], hash: ""
};

const SOURCE_LABELS = {
  rdap: ["RDAP", "Registro WHOIS estructurado del dominio"],
  dnsA: ["Google DoH", "Registros A"],
  dnsAAAA: ["Google DoH", "Registros AAAA"],
  dnsNS: ["Google DoH", "Registros NS"],
  dnsMX: ["Google DoH", "Registros MX"],
  dnsTXT: ["Google DoH", "Registros TXT"],
  geo: ["IPWhois", "Geolocalización del servidor"],
  network: ["RIPEstat", "Prefijo y ASN del servidor"],
  abuse: ["RIPEstat", "Contactos de abuso del servidor"],
  iprdap: ["RDAP", "Registro del rango IP del servidor"]
};

// Misma heurística orientativa que RASTRO IP: nunca es prueba por sí sola,
// solo evita dar por hecho que un servidor pertenece a un alojamiento dedicado.
const INFRA_KEYWORDS = [
  "amazon", "aws", "google cloud", "google llc", "microsoft azure", "microsoft corporation",
  "digitalocean", "linode", "akamai", "ovh", "hetzner", "vultr", "scaleway", "contabo",
  "cloudflare", "fastly", "oracle cloud", "alibaba", "tencent", "leaseweb", "m247",
  "vpn", "proxy", "tor exit", "hosting", "datacenter", "data center", "colocation", "server"
];

// Heurística orientativa sobre el nombre de los servidores DNS/correo para
// reconocer proveedores habituales. Nunca sustituye una comprobación real.
const DNS_PROVIDER_PATTERNS = [
  [/cloudflare/i, "Cloudflare"],
  [/awsdns/i, "Amazon Web Services (Route 53)"],
  [/azure-dns/i, "Microsoft Azure DNS"],
  [/googledomains|ns-cloud.*google|google\.com$/i, "Google (Cloud DNS / Domains)"],
  [/domaincontrol\.com/i, "GoDaddy"],
  [/dinahosting/i, "Dinahosting"],
  [/ovh\.(net|com)/i, "OVHcloud"],
  [/gandi\.net/i, "Gandi"],
  [/registrar-servers\.com|namecheaphosting/i, "Namecheap"],
  [/dondominio/i, "DonDominio"],
  [/ionos|1and1/i, "IONOS (1&1)"],
  [/digitalocean/i, "DigitalOcean"],
  [/hetzner/i, "Hetzner"],
  [/dreamhost/i, "DreamHost"],
  [/bluehost/i, "Bluehost"],
  [/siteground/i, "SiteGround"],
  [/wixdns|wix\.com/i, "Wix"],
  [/shopify/i, "Shopify"],
  [/squarespace/i, "Squarespace"],
  [/akamai/i, "Akamai"],
  [/fastly/i, "Fastly"]
];
const MAIL_PROVIDER_PATTERNS = [
  [/aspmx.*google|google\.com$/i, "Google Workspace / Gmail"],
  [/protection\.outlook\.com$|outlook\.com$/i, "Microsoft 365 / Outlook"],
  [/zoho\.com$/i, "Zoho Mail"],
  [/proton\.me$|protonmail/i, "Proton Mail"],
  [/mailgun/i, "Mailgun"],
  [/sendgrid/i, "SendGrid"],
  [/ionos|1and1/i, "IONOS (1&1) Mail"],
  [/ovh\.(net|com)/i, "OVHcloud Mail"],
  [/dinahosting/i, "Dinahosting Mail"],
  [/dondominio/i, "DonDominio Mail"],
  [/secureserver\.net/i, "GoDaddy Mail"]
];

const HISTORY_KEY = "history";
const HISTORY_LIMIT = 50;

document.addEventListener("DOMContentLoaded", async () => {
  bindEvents();
  const saved = await chrome.storage.local.get(["lastDomain", "lastCaseRef", "pendingQuery"]);
  if (saved.lastCaseRef) $("caseRefInput").value = saved.lastCaseRef;

  if (saved.pendingQuery) {
    // Llega desde el menú contextual (clic derecho → "Analizar en RASTRO DOMAIN").
    await chrome.storage.local.remove("pendingQuery");
    chrome.action?.setBadgeText?.({ text: "" });
    $("domainInput").value = saved.pendingQuery;
    analyze(saved.pendingQuery);
    return;
  }
  if (saved.lastDomain) $("domainInput").value = saved.lastDomain;
  $("domainInput").focus();
  renderHistory();
});

function bindEvents() {
  $("searchForm").addEventListener("submit", (e) => { e.preventDefault(); analyze($("domainInput").value); });
  $("pasteBtn").addEventListener("click", async () => {
    try {
      const text = await navigator.clipboard.readText();
      $("domainInput").value = text.trim();
      analyze(text);
    } catch { showError("No se pudo leer el portapapeles. Pega el dominio manualmente con Ctrl+V."); }
  });
  document.querySelectorAll(".tab").forEach((button) => button.addEventListener("click", () => openTab(button.dataset.tab)));
  $("newBtn").addEventListener("click", reset);
  $("copyBtn").addEventListener("click", copySummary);
  $("txtBtn").addEventListener("click", () => downloadReport("txt"));
  $("htmlBtn").addEventListener("click", () => downloadReport("html"));
  $("pdfBtn").addEventListener("click", openPrintableReport);
  $("clearHistoryBtn").addEventListener("click", clearHistory);
}

function isIPv4(ip) {
  const p = ip.split(".");
  return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x) && Number(x) >= 0 && Number(x) <= 255 && String(Number(x)) === x);
}

function isIPv6(ip) {
  if (!ip.includes(":") || /[^0-9a-fA-F:.]/.test(ip)) return false;
  if ((ip.match(/::/g) || []).length > 1) return false;
  const sides = ip.split("::");
  const count = (s) => s ? s.split(":").reduce((n, part) => n + (part.includes(".") && isIPv4(part) ? 2 : /^[0-9a-fA-F]{1,4}$/.test(part) ? 1 : 99), 0) : 0;
  const total = count(sides[0]) + count(sides[1] || "");
  return sides.length === 2 ? total < 8 : total === 8;
}

function sanitizeHost(h) {
  return String(h || "").replace(/\.$/, "").replace(/^\[|\]$/g, "").toLowerCase();
}

// Reconoce, por este orden: una dirección de correo (se queda con el
// dominio del remitente/destinatario, muy útil para phishing), una URL con
// esquema, un host suelto con o sin ruta/puerto, o un host embebido dentro
// de texto copiado (log, correo pegado, etc.).
function extractHost(raw) {
  const original = String(raw || "").trim();
  if (!original) return "";

  const emailMatch = original.match(/^[^\s@]+@([^\s@]+\.[^\s@]+)$/);
  if (emailMatch) return sanitizeHost(emailMatch[1]);

  let candidate = original;
  try {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)) {
      candidate = new URL(candidate).hostname;
    } else {
      candidate = new URL(`http://${candidate.replace(/^\/+/, "")}`).hostname;
    }
  } catch {
    candidate = original.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").split(/[\s/?#]/)[0].split(":")[0];
    if (candidate.includes("@")) candidate = candidate.split("@").pop();
  }
  return sanitizeHost(candidate);
}

function isValidDomain(host) {
  if (!host || host.length > 253 || isIPv4(host) || isIPv6(host)) return false;
  const labels = host.split(".");
  if (labels.length < 2) return false;
  const labelRe = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;
  if (!labels.every((l) => labelRe.test(l))) return false;
  return /^([a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i.test(labels[labels.length - 1]);
}

// Sufijos de dos niveles habituales (ccTLD "compuestos") en los que el
// dominio registrable son las tres últimas etiquetas y no las dos últimas
// (p. ej. "empresa.co.uk", no "co.uk"). Lista deliberadamente acotada a los
// casos más frecuentes en investigación: no sustituye a la Public Suffix
// List completa, y el propio informe distingue el host investigado del
// dominio registrable calculado para que el analista pueda corregirlo.
const TWO_LEVEL_SUFFIXES = new Set([
  "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk", "plc.uk",
  "com.au", "net.au", "org.au", "gov.au", "edu.au",
  "com.br", "net.br", "gov.br",
  "com.mx", "com.ar", "com.co", "com.pe", "com.cl",
  "com.es", "org.es", "gob.es", "nom.es",
  "co.jp", "co.kr", "com.cn", "com.tw", "com.sg", "co.in", "co.nz", "co.za", "com.hk"
]);

// Aproxima el dominio "registrable" (el objeto que existe en el WHOIS/RDAP)
// a partir de un host completo que puede incluir subdominios, p. ej.
// "login.soporte-banco.com" → "soporte-banco.com".
function registrableDomainOf(host) {
  const labels = host.split(".");
  if (labels.length <= 2) return host;
  const lastTwo = labels.slice(-2).join(".");
  if (TWO_LEVEL_SUFFIXES.has(lastTwo) && labels.length > 2) return labels.slice(-3).join(".");
  return labels.slice(-2).join(".");
}

async function analyze(raw) {
  const host = extractHost(raw);
  hideError();
  if (isIPv4(host) || isIPv6(host)) return showError("Eso parece una dirección IP, no un dominio. Usa RASTRO IP para analizarla.");
  if (!isValidDomain(host)) return showError("No se ha detectado un nombre de dominio válido.");

  const registrable = registrableDomainOf(host);
  state.domain = host;
  state.registrableDomain = registrable;
  state.isSubdomain = host !== registrable;
  state.tld = registrable.includes(".") ? registrable.slice(registrable.indexOf(".") + 1) : registrable;
  state.time = new Date().toISOString();
  state.caseRef = $("caseRefInput").value.trim();
  state.data = {};
  state.sources = [];
  state.warnings = [];
  state.primaryIp = "";
  state.ipVersion = "";
  state.hash = "";
  $("domainInput").value = host;
  await chrome.storage.local.set({ lastDomain: host, lastCaseRef: state.caseRef });
  $("results").hidden = true;
  $("loading").hidden = false;
  $("loadingText").textContent = "Consultando WHOIS/RDAP y registros DNS…";

  const calls = [
    fetchJson(`https://rdap.org/domain/${encodeURIComponent(registrable)}`, "rdap", { Accept: "application/rdap+json" }),
    fetchJson(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`, "dnsA"),
    fetchJson(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=AAAA`, "dnsAAAA"),
    fetchJson(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=NS`, "dnsNS"),
    fetchJson(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=MX`, "dnsMX"),
    fetchJson(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=TXT`, "dnsTXT")
  ];
  const settled = await Promise.all(calls);
  for (const item of settled) {
    state.sources.push(item.source);
    if (item.ok) state.data[item.key] = item.value;
  }

  const nxdomain = [state.data.dnsA, state.data.dnsAAAA, state.data.dnsNS].some((r) => r?.Status === 3);
  if (nxdomain && !(state.data.dnsA?.Answer?.length) && !(state.data.dnsAAAA?.Answer?.length)) {
    state.warnings.push("La resolución DNS indica NXDOMAIN: el host no existe o no está delegado actualmente. Comprueba la ortografía o si ha sido dado de baja/suspendido.");
  }
  if (state.isSubdomain) {
    state.warnings.push(`Has investigado el host completo "${host}". El WHOIS/RDAP corresponde al dominio registrable "${registrable}", que puede pertenecer a un titular distinto del que controla el subdominio (frecuente en phishing alojado sobre un dominio legítimo comprometido o en plataformas de subdominios gratuitos).`);
  }

  const aIps = (state.data.dnsA?.Answer || []).filter((x) => x.type === 1).map((x) => x.data);
  const aaaaIps = (state.data.dnsAAAA?.Answer || []).filter((x) => x.type === 28).map((x) => x.data);
  if (aIps.length) { state.primaryIp = aIps[0]; state.ipVersion = "IPv4"; }
  else if (aaaaIps.length) { state.primaryIp = aaaaIps[0]; state.ipVersion = "IPv6"; }

  if (state.primaryIp) {
    $("loadingText").textContent = "Identificando la empresa que aloja el servidor…";
    const ip = state.primaryIp;
    const ipCalls = [
      fetchJson(`https://ipwho.is/${encodeURIComponent(ip)}?lang=es`, "geo"),
      fetchJson(`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`, "network"),
      fetchJson(`https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${encodeURIComponent(ip)}`, "abuse")
    ];
    const ipSettled = await Promise.all(ipCalls);
    for (const item of ipSettled) {
      state.sources.push(item.source);
      if (item.ok) state.data[item.key] = item.value;
    }
    $("loadingText").textContent = "Localizando el registro RDAP del rango IP…";
    const rir = state.data.abuse?.data?.authoritative_rir;
    const iprdap = await fetchJson(rdapUrl(ip, rir), "iprdap");
    state.sources.push(iprdap.source);
    if (iprdap.ok) state.data.iprdap = iprdap.value;
  } else {
    state.warnings.push("No se ha podido resolver una IP pública para el dominio (sin registros A/AAAA). No se ha consultado la empresa del servidor.");
  }

  state.hash = await sha256Hex(buildText());
  await pushHistory();

  $("loading").hidden = true;
  render();
}

function rdapUrl(ip, rir) {
  const endpoints = {
    arin: "https://rdap.arin.net/registry/ip/",
    ripe: "https://rdap.db.ripe.net/ip/",
    apnic: "https://rdap.apnic.net/ip/",
    lacnic: "https://rdap.lacnic.net/rdap/ip/",
    afrinic: "https://rdap.afrinic.net/rdap/ip/"
  };
  const key = String(rir || "").toLowerCase().replace(/[^a-z]/g, "");
  return `${endpoints[key] || endpoints.arin}${encodeURIComponent(ip)}`;
}

async function fetchJson(url, key, extraHeaders) {
  const started = performance.now();
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);
  try {
    const response = await fetch(url, { signal: controller.signal, headers: { Accept: "application/json", ...(extraHeaders || {}) } });
    const text = await response.text();
    let value = null;
    try { value = text ? JSON.parse(text) : null; } catch { value = null; }
    if (!response.ok) throw new Error(value?.title || (Array.isArray(value?.description) ? value.description[0] : "") || `HTTP ${response.status}`);
    if (key === "geo" && value?.success === false) throw new Error(value.message || "respuesta no disponible");
    return { key, ok: true, value, source: { key, ok: true, ms: Math.round(performance.now() - started), url } };
  } catch (error) {
    return { key, ok: false, source: { key, ok: false, ms: Math.round(performance.now() - started), url, error: error.name === "AbortError" ? "tiempo de espera agotado" : error.message } };
  } finally { clearTimeout(timeout); }
}

async function sha256Hex(text) {
  try {
    const buffer = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
    return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
  } catch { return ""; }
}

function detectInfraFlag(g, r) {
  const haystack = [g.connection?.isp, g.connection?.org, g.connection?.domain, r?.name]
    .filter(Boolean).join(" ").toLowerCase();
  if (!haystack) return null;
  return INFRA_KEYWORDS.find((word) => haystack.includes(word)) || null;
}

function detectProvider(hostname, patterns) {
  const h = String(hostname || "").toLowerCase();
  const hit = patterns.find(([re]) => re.test(h));
  return hit ? hit[1] : null;
}

async function pushHistory() {
  const { history = [] } = await chrome.storage.local.get(HISTORY_KEY);
  history.unshift({ domain: state.domain, type: state.isSubdomain ? `subdominio de ${state.registrableDomain}` : `.${state.tld}`, time: state.time, caseRef: state.caseRef, hash: state.hash });
  await chrome.storage.local.set({ history: history.slice(0, HISTORY_LIMIT) });
}

async function clearHistory() {
  await chrome.storage.local.set({ history: [] });
  renderHistory();
}

async function renderHistory() {
  const { history = [] } = await chrome.storage.local.get(HISTORY_KEY);
  const list = $("historyList");
  if (!list) return;
  list.innerHTML = history.length
    ? history.map((h) => `<div class="history-row"><strong>${esc(h.domain)}</strong><span>${esc(h.type)}${h.caseRef ? ` · Exp. ${esc(h.caseRef)}` : ""}</span><em>${esc(String(h.time).replace("T", " ").replace(".000Z", "Z"))}</em></div>`).join("")
    : '<div class="history-row"><span>Sin consultas registradas en este navegador todavía.</span></div>';
}

// --- Extracción de datos RDAP -------------------------------------------

function parseEntities(list, depth = 0) {
  if (depth > 3) return [];
  return list.flatMap((entity) => {
    const card = entity.vcardArray?.[1] || [];
    const values = (name) => card.filter((x) => x[0] === name).map((x) => Array.isArray(x[3]) ? x[3].filter(Boolean).join(", ") : x[3]).filter(Boolean);
    const own = {
      handle: entity.handle || "", roles: entity.roles || [], names: values("fn"),
      emails: values("email"), addresses: values("adr"), tel: values("tel"),
      publicIds: (entity.publicIds || []).map((p) => `${p.type}: ${p.identifier}`)
    };
    return [own, ...parseEntities(entity.entities || [], depth + 1)];
  });
}

function entityHtml(e) {
  const title = e.names[0] || e.handle || "Entidad sin nombre";
  const meta = [e.roles.join(", "), e.handle, e.publicIds.join(", "), e.addresses.join(" · ")].filter(Boolean).join(" · ");
  const mails = e.emails.map((x) => `<a href="mailto:${escAttr(x)}">${esc(x)}</a>`).join(" · ");
  return `<div class="entity"><strong>${esc(title)}</strong><span>${esc(meta || "Rol no indicado")}</span>${mails ? `<span>${mails}</span>` : ""}</div>`;
}

function eventDate(events, action) {
  const hit = (events || []).find((e) => String(e.eventAction || "").toLowerCase() === action);
  return hit?.eventDate || "";
}

function formatAge(fromIso) {
  if (!fromIso) return "";
  const from = new Date(fromIso);
  if (isNaN(from)) return "";
  const days = Math.floor((Date.now() - from.getTime()) / 86400000);
  if (days < 0) return "fecha futura";
  if (days === 0) return "hoy";
  if (days < 31) return `${days} día(s)`;
  const totalMonths = Math.floor(days / 30.44);
  const years = Math.floor(totalMonths / 12);
  const months = totalMonths % 12;
  if (years >= 1) return `${years} año(s)${months ? ` y ${months} mes(es)` : ""}`;
  return `${totalMonths} mes(es)`;
}

function daysUntil(toIso) {
  if (!toIso) return null;
  const to = new Date(toIso);
  if (isNaN(to)) return null;
  return Math.floor((to.getTime() - Date.now()) / 86400000);
}

// --- Render ---------------------------------------------------------------

function render() {
  const r = state.data.rdap || {};
  const g = state.data.geo || {};
  const n = state.data.network?.data || {};
  const a = state.data.abuse?.data || {};
  const rIp = state.data.iprdap || {};
  const conn = g.connection || {};
  const asns = n.asns || [];

  const entities = parseEntities(r.entities || []);
  const registrar = entities.find((e) => (e.roles || []).map((x) => x.toLowerCase()).includes("registrar"));
  const registrarIanaId = registrar?.publicIds?.find((p) => /iana/i.test(p)) || "";
  const infraFlag = detectInfraFlag(g, rIp);

  const regDate = eventDate(r.events, "registration");
  const updDate = eventDate(r.events, "last changed") || eventDate(r.events, "last update of rdap database");
  const expDate = eventDate(r.events, "expiration");
  const ageText = formatAge(regDate);
  const expiryDays = daysUntil(expDate);
  const dnssecText = r.secureDNS?.delegationSigned ? "Delegación firmada (DNSSEC activo)" : "Sin DNSSEC / no firmado";

  const aIps = (state.data.dnsA?.Answer || []).filter((x) => x.type === 1).map((x) => x.data);
  const aaaaIps = (state.data.dnsAAAA?.Answer || []).filter((x) => x.type === 28).map((x) => x.data);
  const nsList = (state.data.dnsNS?.Answer || []).filter((x) => x.type === 2).map((x) => String(x.data).replace(/\.$/, ""));
  const mxList = (state.data.dnsMX?.Answer || []).filter((x) => x.type === 15).map((x) => {
    const parts = String(x.data).replace(/\.$/, "").split(" ");
    return { pref: parts[0], host: parts.slice(1).join(" ") };
  });
  // Los registros TXT largos (p. ej. SPF con muchos "include:") llegan
  // fragmentados en varias cadenas entrecomilladas; se unen en una sola.
  const txtList = (state.data.dnsTXT?.Answer || []).filter((x) => x.type === 16).map((x) => String(x.data).replace(/^"|"$/g, "").replace(/" "/g, ""));

  setText("caseDomain", state.domain, true);
  setText("caseType", state.isSubdomain ? `Subdominio · raíz ${state.registrableDomain}` : `Dominio · .${state.tld}`, true);
  $("caseTime").textContent = state.time.replace("T", " ").replace(".000Z", "Z");
  $("sourceCount").textContent = `${state.sources.filter((x) => x.ok).length}/${state.sources.length}`;

  setText("mRegistrar", registrar?.names[0] || "No disponible", true);
  $("mRegistrarId").textContent = registrarIanaId || "ID IANA no informado";
  $("mAge").textContent = ageText ? `Creado hace ${ageText}` : "Fecha de creación no disponible";
  $("mExpiry").textContent = expDate ? `Expira: ${expDate.slice(0, 10)}${expiryDays !== null ? ` (${expiryDays >= 0 ? `${expiryDays} días` : "vencido"})` : ""}` : "Sin fecha de expiración publicada";
  setText("mIp", state.primaryIp || "Sin IP resuelta", true);
  $("mIpLocation").textContent = joinDefined([g.country, g.region, g.city], " · ") || "Ubicación no disponible";
  setText("mHostOrg", conn.isp || conn.org || "No disponible", true);
  $("mAsn").textContent = asns.length ? asns.map((x) => `AS${x}`).join(", ") : conn.asn ? `AS${conn.asn}` : "ASN no disponible";

  const infraBox = $("infraFlag");
  if (infraFlag) {
    infraBox.hidden = false;
    infraBox.textContent = `El servidor coincide heurísticamente con infraestructura de nube pública, VPN, proxy, hosting o CDN ("${infraFlag}"). Es probable que aloje múltiples dominios de distintos titulares: no atribuyas el contenido solo por el hosting compartido.`;
  } else {
    infraBox.hidden = true;
  }

  fillFacts($("mainFacts"), [
    ["Host investigado", state.domain],
    ["Dominio registrable (WHOIS)", state.isSubdomain ? state.registrableDomain : ""],
    ["Forma unicode", r.unicodeName && r.unicodeName !== state.registrableDomain ? r.unicodeName : ""],
    ["Registrador", registrar?.names[0]],
    ["ID IANA del registrador", registrarIanaId],
    ["Fecha de creación", regDate ? regDate.slice(0, 10) : ""],
    ["Última actualización", updDate ? updDate.slice(0, 10) : ""],
    ["Fecha de expiración", expDate ? expDate.slice(0, 10) : ""],
    ["Estado RDAP", (r.status || []).join(", ")],
    ["DNSSEC", dnssecText],
    ["IP principal", state.primaryIp],
    ["Empresa/ISP del servidor", conn.isp || conn.org],
    ["País del servidor", g.country]
  ]);

  fillFacts($("rdapFacts"), [
    ["Dominio registrable consultado", r.ldhName || state.registrableDomain],
    ["Dominio (unicode)", r.unicodeName],
    ["Handle RDAP", r.handle],
    ["Registrador", registrar?.names[0]],
    ["ID IANA del registrador", registrarIanaId],
    ["WHOIS del registrador (puerto 43)", r.port43],
    ["Estado", (r.status || []).join(", ")],
    ["Fecha de creación", regDate],
    ["Última actualización", updDate],
    ["Fecha de expiración", expDate],
    ["DNSSEC", dnssecText],
    ["Servidores de nombre (RDAP)", (r.nameservers || []).map((x) => x.ldhName).filter(Boolean).join(", ")],
    ["Avisos", (r.notices || []).map((x) => x.title).filter(Boolean).join(" · ")]
  ]);
  $("rdapRaw").href = state.sources.find((x) => x.key === "rdap")?.url || `https://rdap.org/domain/${encodeURIComponent(state.registrableDomain)}`;
  $("entities").innerHTML = entities.length ? entities.map(entityHtml).join("") : '<div class="entity"><strong>Sin entidades legibles</strong><span>El registrador puede ocultar los datos del titular por privacidad, o consulta la respuesta RDAP completa.</span></div>';

  fillFacts($("dnsFacts"), [
    ["Registros A", aIps.join(", ")],
    ["Registros AAAA", aaaaIps.join(", ")],
    ["Registros NS (DNS)", nsList.join(", ")],
    ["Registros MX", mxList.map((x) => `${x.host} (pref. ${x.pref})`).join(", ")],
    ["Registros TXT", txtList.join(" | ")]
  ]);

  const hostBadge = $("hostBadge");
  if (state.primaryIp) {
    fillFacts($("hostFacts"), [
      ["IP analizada", state.primaryIp],
      ["Versión", state.ipVersion],
      ["ISP", conn.isp],
      ["Organización", conn.org || rIp.name],
      ["Dominio del operador", conn.domain],
      ["ASN", asns.length ? asns.map((x) => `AS${x}`).join(", ") : conn.asn ? `AS${conn.asn}` : ""],
      ["Prefijo anunciado", n.prefix],
      ["Ubicación aproximada", joinDefined([g.city, g.region, g.country], ", ")],
      ["Rango RDAP del bloque", rangeText(rIp)]
    ]);
    const contacts = [...new Set(a.abuse_contacts || [])];
    $("hostAbuse").textContent = contacts.length ? `Contactos de abuso del alojamiento: ${contacts.join(", ")}. Verifica antes de remitir una solicitud formal.` : "No se ha localizado un contacto de abuso específico para este rango.";
    hostBadge.textContent = infraFlag ? "POSIBLE HOSTING COMPARTIDO" : "IDENTIFICADA";
    hostBadge.className = `badge ${infraFlag ? "warn" : "good"}`;
  } else {
    fillFacts($("hostFacts"), []);
    $("hostAbuse").textContent = "No fue posible determinar la empresa del servidor sin una IP resuelta.";
    hostBadge.textContent = "SIN DATOS";
    hostBadge.className = "badge neutral";
  }

  const providerRows = [];
  nsList.forEach((h) => {
    const p = detectProvider(h, DNS_PROVIDER_PATTERNS);
    if (p) providerRows.push(`<div class="entity"><strong>${esc(p)}</strong><span>Servidor de nombres (NS): ${esc(h)}</span></div>`);
  });
  mxList.forEach((m) => {
    const p = detectProvider(m.host, MAIL_PROVIDER_PATTERNS);
    if (p) providerRows.push(`<div class="entity"><strong>${esc(p)}</strong><span>Correo (MX): ${esc(m.host)}</span></div>`);
  });
  $("providerList").innerHTML = providerRows.length ? providerRows.join("") : '<div class="entity"><strong>Sin coincidencias reconocidas</strong><span>Ninguno de los NS/MX coincide con proveedores habituales conocidos.</span></div>';

  renderAssessment({ registrar, ageText, regDate, expDate, expiryDays, dnssecText, infraFlag, g, conn, entities });
  renderPivots();
  renderSources();
  renderWarnings();
  renderHistory();
  $("results").hidden = false;
  openTab("summary");
}

function renderAssessment({ registrar, ageText, regDate, expDate, expiryDays, dnssecText, infraFlag, g, conn, entities }) {
  const items = [];
  items.push(registrar?.names[0] ? `El dominio está gestionado por el registrador <strong>${esc(registrar.names[0])}</strong>.` : "No se ha podido identificar el registrador en la respuesta RDAP.");

  if (regDate) {
    const days = Math.floor((Date.now() - new Date(regDate).getTime()) / 86400000);
    if (days >= 0 && days < 30) items.push(`El dominio se registró hace solo <strong>${esc(ageText)}</strong>. La antigüedad muy baja es un indicador habitual (no concluyente) en campañas de phishing, fraude o infraestructura de usar y tirar: contrástalo con el resto de la evidencia.`);
    else items.push(`El dominio tiene una antigüedad de <strong>${esc(ageText)}</strong>, lo que por sí solo no confirma ni descarta un uso malicioso.`);
  } else {
    items.push("No se ha publicado la fecha de creación del dominio en el registro RDAP consultado.");
  }

  if (expDate) {
    if (expiryDays !== null && expiryDays < 0) items.push("El dominio figura como <strong>expirado</strong> según la fecha de expiración publicada; verifica su estado actual antes de actuar.");
    else if (expiryDays !== null && expiryDays < 30) items.push(`El dominio vence en <strong>${expiryDays} día(s)</strong>. Si el caso lo requiere, valora solicitar la preservación de la evidencia antes de la posible baja.`);
  }

  const hasRegistrantData = entities.some((e) => (e.roles || []).map((x) => x.toLowerCase()).includes("registrant") && (e.names.length || e.emails.length));
  items.push(hasRegistrantData ? "Se han obtenido datos del titular en el registro RDAP; verifica su vigencia y considera que pueden ser proporcionados por el propio abonado." : "No hay datos visibles del titular (registrant): es habitual que estén ocultos por un servicio de privacidad del registrador o por normativa de protección de datos, no implica necesariamente ocultación intencionada por parte del investigado.");

  items.push(`${esc(dnssecText)}.`);

  if (state.primaryIp) {
    const location = joinDefined([g.city, g.region, g.country], ", ");
    if (location) items.push(`El servidor resuelto (<strong>${esc(state.primaryIp)}</strong>) se ubica aproximadamente en <strong>${esc(location)}</strong>; no equivale a la ubicación del responsable del dominio.`);
    if (conn.isp || conn.org) items.push(`La empresa/ISP que aloja el servidor es <strong>${esc(conn.isp || conn.org)}</strong>.`);
    if (infraFlag) items.push(`Coincidencia heurística con infraestructura de alojamiento/VPN/proxy/CDN ("${esc(infraFlag)}"). Es probable que el servidor sea compartido por múltiples dominios: solicita al proveedor los logs de conexión asociados a este dominio concreto antes de cualquier atribución.`);
  } else {
    items.push("No se ha resuelto una IP pública para el dominio, por lo que no se ha podido identificar la empresa que aloja el servidor.");
  }

  items.push("Para una solicitud formal, dirígete al registrador (datos de abonado, medios de pago si constan) y, por separado, al proveedor de hosting (logs de conexión), aportando siempre el dominio o la IP, la fecha y hora exactas, y la zona horaria del hecho investigado.");
  $("assessment").innerHTML = `<ul><li>${items.join("</li><li>")}</li></ul>`;
}

function renderPivots() {
  const domain = encodeURIComponent(state.domain);
  const pivots = [
    ["ICANN Lookup", "WHOIS oficial ICANN", `https://lookup.icann.org/en/lookup?q=${domain}`],
    ["who.is", "WHOIS agregado", `https://who.is/whois/${domain}`],
    ["DomainTools Whois", "Histórico WHOIS", `https://whois.domaintools.com/${domain}`],
    ["crt.sh", "Certificados TLS emitidos (subdominios)", `https://crt.sh/?q=${domain}`],
    ["VirusTotal", "Detecciones y relaciones del dominio", `https://www.virustotal.com/gui/domain/${domain}`],
    ["URLScan", "Análisis y capturas históricas", `https://urlscan.io/domains/domain/${domain}`],
    ["Wayback Machine", "Versiones históricas del sitio", `https://web.archive.org/web/*/${domain}`],
    ["MXToolbox", "WHOIS, DNS y salud de correo", `https://mxtoolbox.com/SuperTool.aspx?action=whois%3a${domain}`],
    ["SecurityTrails", "Histórico DNS y subdominios", `https://securitytrails.com/domain/${domain}/dns`],
    ["Spamhaus DBL", "Lista de bloqueo de dominios", `https://check.spamhaus.org/results/?query=${domain}`],
    ["Google (site:)", "Indexación y contenido público", `https://www.google.com/search?q=site%3A${domain}`]
  ];
  if (state.primaryIp) {
    const ip = encodeURIComponent(state.primaryIp);
    pivots.push(["VirusTotal (IP)", `Reputación de ${state.primaryIp}`, `https://www.virustotal.com/gui/ip-address/${ip}`]);
    pivots.push(["AbuseIPDB", `Reportes del servidor ${state.primaryIp}`, `https://www.abuseipdb.com/check/${ip}`]);
    pivots.push(["Shodan", `Servicios expuestos en ${state.primaryIp}`, `https://www.shodan.io/host/${ip}`]);
  }
  $("pivotGrid").innerHTML = pivots.map(([name, desc, url]) => `<a class="pivot" href="${url}" target="_blank" rel="noreferrer"><strong>${esc(name)} ↗</strong><span>${esc(desc)}</span></a>`).join("");
}

function renderSources() {
  $("sourceList").innerHTML = state.sources.map((s) => {
    const label = SOURCE_LABELS[s.key] || [s.key, ""];
    return `<div class="source"><strong>${esc(label[0])}</strong><span>${esc(label[1])} · ${s.ms} ms${s.error ? ` · ${esc(s.error)}` : ""}</span><em class="${s.ok ? "ok" : "fail"}">${s.ok ? "OBTENIDA" : "FALLO"}</em></div>`;
  }).join("");
  $("reportHash").textContent = state.hash ? `SHA-256: ${state.hash}` : "SHA-256: no disponible";
}

function renderWarnings() {
  const failed = state.sources.filter((x) => !x.ok);
  const messages = [...state.warnings];
  if (failed.length) messages.push(`${failed.length} fuente(s) no respondieron o el registro no admite consulta entre orígenes. El informe conserva los datos obtenidos y señala cada fallo en "Fuentes".`);
  $("warnings").innerHTML = messages.map((x) => `<div class="warning">${esc(x)}</div>`).join("");
}

function fillFacts(node, rows) {
  const filtered = rows.filter(([, value]) => value !== undefined && value !== null && String(value).trim() !== "");
  node.innerHTML = filtered.length ? filtered.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(String(v))}</dd>`).join("") : "<dt>Resultado</dt><dd>No disponible</dd>";
}

function openTab(name) {
  document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x.dataset.tab === name));
  document.querySelectorAll(".tab-panel").forEach((x) => x.classList.toggle("active", x.id === `tab-${name}`));
}

function buildText() {
  const r = state.data.rdap || {};
  const g = state.data.geo || {}, n = state.data.network?.data || {}, a = state.data.abuse?.data || {};
  const entities = parseEntities(r.entities || []);
  const registrar = entities.find((e) => (e.roles || []).map((x) => x.toLowerCase()).includes("registrar"));
  const regDate = eventDate(r.events, "registration");
  const updDate = eventDate(r.events, "last changed") || eventDate(r.events, "last update of rdap database");
  const expDate = eventDate(r.events, "expiration");
  const nsList = (state.data.dnsNS?.Answer || []).filter((x) => x.type === 2).map((x) => String(x.data).replace(/\.$/, ""));
  const aIps = (state.data.dnsA?.Answer || []).filter((x) => x.type === 1).map((x) => x.data);
  const aaaaIps = (state.data.dnsAAAA?.Answer || []).filter((x) => x.type === 28).map((x) => x.data);
  const mxList = (state.data.dnsMX?.Answer || []).filter((x) => x.type === 15).map((x) => String(x.data).replace(/\.$/, ""));

  const lines = [
    "RASTRO · DOMAIN — INFORME DE APOYO A LA INVESTIGACIÓN", "=",
    `Expediente/referencia: ${state.caseRef || "No indicado"}`,
    `Objetivo (host investigado): ${state.domain}`,
    state.isSubdomain ? `Dominio registrable (WHOIS): ${state.registrableDomain}` : `Tipo: Dominio (.${state.tld})`,
    `Consulta UTC: ${state.time}`, "",
    "REGISTRO / WHOIS",
    `Registrador: ${registrar?.names[0] || "No disponible"}`,
    `Fecha de creación: ${regDate || "No disponible"}`,
    `Última actualización: ${updDate || "No disponible"}`,
    `Fecha de expiración: ${expDate || "No disponible"}`,
    `Estado RDAP: ${(r.status || []).join(", ") || "No disponible"}`,
    `DNSSEC: ${r.secureDNS?.delegationSigned ? "activo" : "no activo / no informado"}`, "",
    "DNS",
    `Registros A: ${aIps.join(", ") || "Ninguno"}`,
    `Registros AAAA: ${aaaaIps.join(", ") || "Ninguno"}`,
    `Registros NS: ${nsList.join(", ") || "Ninguno"}`,
    `Registros MX: ${mxList.join(", ") || "Ninguno"}`, "",
    "EMPRESA DEL SERVIDOR",
    `IP principal: ${state.primaryIp || "No resuelta"}`,
    `ISP/Organización: ${g.connection?.isp || g.connection?.org || "No disponible"}`,
    `ASN: ${(n.asns || []).map((x) => `AS${x}`).join(", ") || "No disponible"}`,
    `Ubicación aproximada: ${joinDefined([g.city, g.region, g.country], ", ") || "No disponible"}`,
    `Contactos de abuso del hosting: ${(a.abuse_contacts || []).join(", ") || "No disponibles"}`, "",
    "FUENTES", ...state.sources.map((s) => `- ${SOURCE_LABELS[s.key]?.[0] || s.key}: ${s.ok ? "obtenida" : "fallo"}${s.error ? ` (${s.error})` : ""}`), "",
    "LÍMITES", "El WHOIS/RDAP de un dominio puede estar oculto por privacidad. Una IP resuelta no identifica por sí sola a una persona; puede corresponder a hosting compartido, VPN, proxy o CDN. Para atribución deben solicitarse al registrador y al proveedor de hosting los registros correspondientes, aportando dominio/IP, fecha, hora exacta y zona horaria.", "", "Creado por S3GAD3"
  ];
  return lines.join("\n");
}

async function copySummary() {
  try { await navigator.clipboard.writeText(buildText()); flashButton($("copyBtn"), "COPIADO"); }
  catch { showError("No se pudo copiar el resumen."); }
}

function downloadReport(type) {
  const stamp = state.time.replace(/[:.]/g, "-");
  let content, mime, ext;
  const hashLine = state.hash ? `\n<p style="color:#657687;font-size:11px">SHA-256 del informe (integridad): ${esc(state.hash)}</p>` : "";
  if (type === "html") {
    content = `<!doctype html><html lang="es"><meta charset="utf-8"><title>RASTRO-DOMAIN ${esc(state.domain)}</title><style>body{font:14px Segoe UI,Arial;max-width:900px;margin:40px auto;color:#182532}h1{color:#071a33;border-bottom:4px solid #1976c5;padding-bottom:8px}pre{white-space:pre-wrap;background:#f2f5f7;border:1px solid #ccd6df;padding:18px;line-height:1.5}</style><h1>RASTRO · DOMAIN</h1><pre>${esc(buildText())}</pre>${hashLine}</html>`;
    mime = "text/html;charset=utf-8"; ext = "html";
  } else { content = buildText() + (state.hash ? `\n\nSHA-256 del informe (integridad): ${state.hash}` : ""); mime = "text/plain;charset=utf-8"; ext = "txt"; }
  const url = URL.createObjectURL(new Blob([content], { type: mime }));
  const a = document.createElement("a"); a.href = url; a.download = `rastro-domain-${state.domain.replace(/[^a-z0-9.-]/gi, "_")}-${stamp}.${ext}`; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// No se genera un PDF binario dentro del propio popup (evita añadir
// dependencias externas a una herramienta de seguridad). En su lugar se abre
// una pestaña con el informe formateado para imprimir / "Guardar como PDF".
function openPrintableReport() {
  if (!state.domain) return;
  const html = `<!doctype html><html lang="es"><head><meta charset="utf-8"><title>RASTRO-DOMAIN ${esc(state.domain)}</title>
  <style>
    body{font:14px/1.5 "Segoe UI",Arial,sans-serif;max-width:820px;margin:32px auto;color:#182532;padding:0 20px}
    h1{color:#071a33;border-bottom:4px solid #1976c5;padding-bottom:8px}
    pre{white-space:pre-wrap;background:#f6f8fa;border:1px solid #ccd6df;padding:16px;line-height:1.55;font-size:13px}
    .hash{color:#657687;font-size:11px;word-break:break-all;margin-top:10px}
    .printbar{margin:14px 0}
    button{background:#1976c5;color:#fff;border:0;border-radius:3px;padding:9px 16px;font-weight:700;cursor:pointer}
    @media print{.printbar{display:none}}
  </style></head><body>
  <h1>RASTRO · DOMAIN — Informe de apoyo a la investigación</h1>
  <div class="printbar"><button onclick="window.print()">IMPRIMIR / GUARDAR COMO PDF</button></div>
  <pre>${esc(buildText())}</pre>
  <p class="hash">SHA-256 del informe (integridad): ${esc(state.hash || "no disponible")}</p>
  </body></html>`;
  const url = URL.createObjectURL(new Blob([html], { type: "text/html;charset=utf-8" }));
  window.open(url, "_blank", "noopener");
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}

function reset() {
  $("results").hidden = true; $("loading").hidden = true; $("domainInput").value = ""; hideError(); $("domainInput").focus();
}

function rangeText(r) { return r.startAddress && r.endAddress ? `${r.startAddress} – ${r.endAddress}` : ""; }
function joinDefined(values, sep) { return values.filter((x) => x !== undefined && x !== null && String(x).trim()).join(sep); }
function esc(value) { return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]); }
function escAttr(value) { return esc(value); }
function setText(id, text, useTitle) { const el = $(id); el.textContent = text; if (useTitle) el.title = text; }
function showError(message) { $("errorBox").textContent = message; $("errorBox").hidden = false; }
function hideError() { $("errorBox").hidden = true; $("errorBox").textContent = ""; }
function flashButton(button, text) { const before = button.textContent; button.textContent = text; setTimeout(() => button.textContent = before, 1200); }
