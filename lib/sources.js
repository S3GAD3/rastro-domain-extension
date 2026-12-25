// Fuentes OSINT consultadas automáticamente (sin claves API). Todo sale en
// paralelo; solo dependen de otra respuesta:
//  - RDAP del registrador → enlace "related" del RDAP del registro.
//  - Fuentes del servidor (IP) → en cuanto llega el registro A/AAAA.

import { isIPv4, cidrContains, ipClass, reverseName } from "./ip.js";

export const SOURCES = {
  rdap:     { name: "RDAP registro",   desc: "WHOIS estructurado del registro del TLD" },
  rdapReg:  { name: "RDAP registrador", desc: "WHOIS del registrador (datos ampliados)" },
  dnsA:     { name: "DNS A",           desc: "Direcciones IPv4 del host" },
  dnsAAAA:  { name: "DNS AAAA",        desc: "Direcciones IPv6 del host" },
  dnsCNAME: { name: "DNS CNAME",       desc: "Alias del host (plataformas / CDN)" },
  dnsNS:    { name: "DNS NS",          desc: "Servidores de nombres" },
  dnsSOA:   { name: "DNS SOA",         desc: "Servidor primario y contacto técnico" },
  dnsMX:    { name: "DNS MX",          desc: "Servidores de correo" },
  dnsTXT:   { name: "DNS TXT",         desc: "SPF y tokens de verificación" },
  dnsDMARC: { name: "DNS DMARC",       desc: "Política DMARC (_dmarc)" },
  ct:       { name: "crt.sh",          desc: "Certificados TLS emitidos (transparencia)" },
  wayback:  { name: "Wayback Machine", desc: "Primera y última captura archivada" },
  geo:      { name: "IPWhois",         desc: "Ubicación y empresa del servidor" },
  ipapi:    { name: "ipapi.is",        desc: "Centro de datos / VPN / proxy del servidor" },
  network:  { name: "RIPEstat",        desc: "Prefijo y ASN del servidor" },
  prefix:   { name: "RIPEstat",        desc: "Titular del ASN del servidor" },
  abuse:    { name: "RIPEstat",        desc: "Contacto de abuso del alojamiento" },
  iprdap:   { name: "RDAP IP",         desc: "Registro del rango IP del servidor" },
  ptr:      { name: "DNS PTR",         desc: "DNS inverso del servidor" }
};
export const SOURCE_KEYS = Object.keys(SOURCES);
const IP_KEYS = ["geo", "ipapi", "network", "prefix", "abuse", "iprdap", "ptr"];

const BOOTSTRAP_TTL = 7 * 24 * 3600 * 1000;
const enc = encodeURIComponent;
const store = () => globalThis.chrome?.storage?.local;

export async function fetchJson(url, { signal, accept = "application/json", validate, fetchImpl = fetch, timeout = 10000 } = {}) {
  const started = performance.now();
  const ctrl = new AbortController();
  const onAbort = () => ctrl.abort();
  signal?.addEventListener("abort", onAbort, { once: true });
  const timer = setTimeout(() => ctrl.abort("timeout"), timeout);
  const ms = () => Math.round(performance.now() - started);
  try {
    const res = await fetchImpl(url, { signal: ctrl.signal, headers: { Accept: accept }, credentials: "omit", cache: "no-store" });
    let value = null;
    const text = await res.text();
    try { value = text ? JSON.parse(text) : null; } catch { value = null; }
    if (res.status === 404 && accept.includes("rdap")) throw new Error("no encontrado en el registro (HTTP 404)");
    if (res.status === 429) throw new Error("límite de consultas alcanzado (HTTP 429)");
    if (!res.ok) throw new Error(value?.title || (Array.isArray(value?.description) ? value.description[0] : "") || `HTTP ${res.status}`);
    if (value === null && text) throw new Error("respuesta no JSON");
    const problem = validate?.(value);
    if (problem) throw new Error(problem);
    return { ok: true, value, ms: ms(), url: res.url || url };
  } catch (err) {
    const aborted = err?.name === "AbortError" || ctrl.signal.aborted;
    const error = signal?.aborted ? "cancelada" : aborted ? "tiempo de espera agotado" : (err?.message || String(err));
    return { ok: false, error, ms: ms(), url };
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onAbort);
  }
}

const DOH = [
  ["Google", (n, t) => `https://dns.google/resolve?name=${enc(n)}&type=${t}&do=1`],
  ["Cloudflare", (n, t) => `https://cloudflare-dns.com/dns-query?name=${enc(n)}&type=${t}&do=1`]
];
const dohValidate = (v) => (v.Status === 0 || v.Status === 3 ? null : `DNS rcode ${v.Status}`);

export async function doh(name, type, opts = {}) {
  let last;
  for (const [provider, url] of DOH) {
    last = await fetchJson(url(name, type), { ...opts, accept: "application/dns-json", validate: dohValidate });
    if (last.ok) { last.via = provider; return last; }
    if (opts.signal?.aborted) break;
  }
  return last;
}

async function bootstrap(kind, opts) {
  const key = `rdapBootstrap_${kind}`;
  let cache = (await store()?.get(key))?.[key];
  if (!cache || Date.now() - cache.ts > BOOTSTRAP_TTL) {
    const r = await fetchJson(`https://data.iana.org/rdap/${kind}.json`, opts);
    if (r.ok && Array.isArray(r.value?.services)) {
      cache = { ts: Date.now(), services: r.value.services };
      await store()?.set({ [key]: cache });
    }
  }
  return cache?.services || null;
}

// Servidor RDAP del TLD según IANA. "" = el TLD no publica RDAP;
// null = no se pudo obtener el bootstrap (se usará rdap.org).
export async function rdapDomainBase(domain, opts = {}) {
  const services = await bootstrap("dns", opts);
  if (!services) return null;
  const labels = domain.toLowerCase().split(".");
  let best = null, bestLen = 0;
  for (const [tlds, urls] of services) {
    for (const t of tlds) {
      const tl = t.toLowerCase().split(".");
      if (tl.length > bestLen && labels.slice(-tl.length).join(".") === tl.join(".")) { best = urls; bestLen = tl.length; }
    }
  }
  return best ? (best.find((u) => u.startsWith("https://")) || best[0]) : "";
}

export async function rdapIpBase(ip, opts = {}) {
  const services = await bootstrap(isIPv4(ip) ? "ipv4" : "ipv6", opts);
  if (!services) return "";
  let best = null, bestLen = -1;
  for (const [cidrs, urls] of services) for (const c of cidrs) {
    const len = Number(c.split("/")[1]);
    if (len > bestLen && cidrContains(c, ip)) { best = urls; bestLen = len; }
  }
  return best ? (best.find((u) => u.startsWith("https://")) || best[0]) : "";
}

const join = (base, path) => `${base.replace(/\/?$/, "/")}${path}`;

async function rdapDomain(domain, opts) {
  const base = await rdapDomainBase(domain, opts);
  if (base === "") return { ok: false, noRdap: true, error: `el registro de .${domain.split(".").pop()} no publica RDAP`, ms: 0, url: "" };
  const url = base ? join(base, `domain/${enc(domain)}`) : `https://rdap.org/domain/${enc(domain)}`;
  return fetchJson(url, { ...opts, accept: "application/rdap+json, application/json" });
}

// Enlace al RDAP del registrador en registros "thin" (.com, .net...).
export function registrarRdapLink(rdap) {
  const self = (rdap?.links || []).find((l) => l.rel === "self")?.href || "";
  const rel = (rdap?.links || []).find((l) => l.rel === "related" && /rdap|domain\//i.test(l.href || "") && (!l.type || /json/.test(l.type)) && l.href !== self);
  return rel?.href || "";
}

function wayback(host, opts) {
  const base = `https://web.archive.org/cdx/search/cdx?url=${enc(host)}&output=json&fl=timestamp,statuscode,original`;
  return Promise.all([fetchJson(`${base}&limit=1`, { ...opts, timeout: 15000 }), fetchJson(`${base}&limit=-1`, { ...opts, timeout: 15000 })])
    .then(([first, last]) => {
      const row = (r) => (r.ok && Array.isArray(r.value) && r.value.length > 1 ? r.value[1] : null);
      if (!first.ok && !last.ok) return first;
      return { ok: true, value: { first: row(first), last: row(last) }, ms: Math.max(first.ms, last.ms), url: `${base}&limit=1` };
    });
}

function ct(domain, opts) {
  return fetchJson(`https://crt.sh/?q=${enc(`%.${domain}`)}&output=json&deduplicate=Y`, { ...opts, timeout: 20000 })
    .then((r) => {
      if (!r.ok || !Array.isArray(r.value)) return r.ok ? { ...r, value: [] } : r;
      // Se reduce en el momento para no guardar respuestas de varios MB.
      const certs = r.value.slice(0, 20000);
      const names = new Set();
      let first = "", last = "";
      const issuers = new Map();
      for (const c of certs) {
        String(c.name_value || "").split("\n").forEach((n) => names.add(n.trim().toLowerCase().replace(/^\*\./, "")));
        if (c.not_before && (!first || c.not_before < first)) first = c.not_before;
        if (c.not_before && (!last || c.not_before > last)) last = c.not_before;
        const iss = (String(c.issuer_name || "").match(/O=([^,]+)/) || [])[1];
        if (iss) issuers.set(iss.replace(/"/g, ""), (issuers.get(iss) || 0) + 1);
      }
      return { ...r, value: { count: r.value.length, truncated: r.value.length > certs.length, names: [...names].filter((n) => n && !n.includes(" ")).sort(), first, last, issuers: [...issuers].sort((a, b) => b[1] - a[1]).slice(0, 4).map(([n]) => n) } };
    });
}

// Ejecuta las fuentes indicadas. Devuelve { data, sources, ip }.
export async function collect(host, registrable, { keys = SOURCE_KEYS, signal, onProgress, fetchImpl, knownIp } = {}) {
  const opts = { signal, fetchImpl };
  const data = {}, sources = {};
  let done = 0;
  const total = keys.length;
  const want = (k) => keys.includes(k);
  const record = (key, r) => {
    sources[key] = { key, ...SOURCES[key], ok: r.ok, ms: r.ms || 0, url: r.url || "", error: r.error || "", via: r.via || "", skipped: !!r.skipped };
    if (r.ok) data[key] = r.value;
    onProgress?.(++done, total, SOURCES[key].name);
    return r;
  };
  const run = (key, fn) => (want(key) ? fn().then((r) => record(key, r)) : Promise.resolve(null));
  const dnsName = { dnsA: host, dnsAAAA: host, dnsCNAME: host, dnsMX: host, dnsTXT: host, dnsNS: registrable, dnsSOA: registrable, dnsDMARC: `_dmarc.${registrable}` };
  const dnsType = { dnsA: "A", dnsAAAA: "AAAA", dnsCNAME: "CNAME", dnsMX: "MX", dnsTXT: "TXT", dnsNS: "NS", dnsSOA: "SOA", dnsDMARC: "TXT" };

  const tasks = [];
  // Registro + registrador
  tasks.push(run("rdap", () => rdapDomain(registrable, opts)).then(async (r) => {
    if (!want("rdapReg")) return;
    const link = r?.ok ? registrarRdapLink(r.value) : "";
    if (link) await run("rdapReg", () => fetchJson(link, { ...opts, accept: "application/rdap+json, application/json" }));
    else record("rdapReg", { ok: false, skipped: true, error: r?.ok ? "el registro no enlaza un RDAP de registrador (registro «thick»)" : "depende del RDAP del registro" });
  }));
  // DNS
  const dnsP = {};
  for (const k of Object.keys(dnsName)) dnsP[k] = run(k, () => doh(dnsName[k], dnsType[k], opts));
  tasks.push(...Object.values(dnsP));
  tasks.push(run("ct", () => ct(registrable, opts)), run("wayback", () => wayback(host, opts)));

  // Servidor: arranca en cuanto hay una IP (prefiere IPv4).
  let ip = knownIp || "";
  const ipStage = (async () => {
    if (!IP_KEYS.some(want)) return;
    if (!ip) {
      const a = await dnsP.dnsA;
      ip = (a?.value?.Answer || []).find((x) => x.type === 1)?.data || "";
      if (!ip) {
        const aaaa = await dnsP.dnsAAAA;
        ip = (aaaa?.value?.Answer || []).find((x) => x.type === 28)?.data || "";
      }
    }
    if (!ip || !ipClass(ip).routable) {
      const why = ip ? `la IP ${ip} no es pública` : "sin IP resuelta";
      IP_KEYS.filter(want).forEach((k) => record(k, { ok: false, skipped: true, error: why }));
      return;
    }
    const ripe = (ep) => `https://stat.ripe.net/data/${ep}/data.json?resource=${enc(ip)}&sourceapp=rastro-domain`;
    await Promise.all([
      run("geo", () => fetchJson(`https://ipwho.is/${enc(ip)}?lang=es`, { ...opts, validate: (v) => (v?.success === false ? v.message || "respuesta no disponible" : null) })),
      run("ipapi", () => fetchJson(`https://api.ipapi.is/?q=${enc(ip)}`, { ...opts, validate: (v) => (v?.error ? String(v.error) : null) })),
      run("network", () => fetchJson(ripe("network-info"), opts)),
      run("prefix", () => fetchJson(ripe("prefix-overview"), opts)),
      run("abuse", () => fetchJson(ripe("abuse-contact-finder"), opts)),
      run("iprdap", async () => {
        const base = await rdapIpBase(ip, opts);
        return fetchJson(base ? join(base, `ip/${enc(ip)}`) : `https://rdap.org/ip/${enc(ip)}`, { ...opts, accept: "application/rdap+json, application/json" });
      }),
      run("ptr", () => doh(reverseName(ip), "PTR", opts))
    ]);
  })();
  tasks.push(ipStage);
  await Promise.all(tasks);
  return { data, sources, ip };
}
