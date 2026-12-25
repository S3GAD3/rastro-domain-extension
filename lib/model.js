// Modelo normalizado del dominio. La interfaz, TXT/HTML, la captura PNG/PDF
// y el hash salen de aquí: todos los formatos dicen exactamente lo mismo.

import { ipClass } from "./ip.js";
import { toUnicode, scriptsOf, lexicalIndicators, platformOf, tldOf } from "./domain.js";
import { SOURCE_KEYS } from "./sources.js";
import { joinDefined, fmtUtc, fmtLocal, plain, VERSION } from "./util.js";

const DAY = 86400000;
const fmtDate = (s) => (s ? String(s).slice(0, 10) : "");
const norm = (s) => String(s || "").toLowerCase();
const answers = (r, type) => (r?.Answer || []).filter((x) => x.type === type).map((x) => String(x.data).replace(/\.$/, ""));
const txtJoin = (s) => String(s).replace(/^"|"$/g, "").replace(/"\s*"/g, "");
const REDACTED = /redact|privacy|private|withheld|not disclosed|data protected|gdpr|contact privacy|whoisguard|domains by proxy|perfect privacy|statutory masking|proxy/i;

export function formatAge(fromIso, now = Date.now()) {
  const from = new Date(fromIso);
  if (!fromIso || isNaN(from)) return "";
  const days = Math.floor((now - from.getTime()) / DAY);
  if (days < 0) return "fecha futura";
  if (days === 0) return "hoy";
  if (days < 31) return `${days} día(s)`;
  const months = Math.floor(days / 30.44), years = Math.floor(months / 12);
  return years >= 1 ? `${years} año(s)${months % 12 ? ` y ${months % 12} mes(es)` : ""}` : `${months} mes(es)`;
}

const STATUS_ES = {
  "active": "activo", "ok": "activo", "inactive": "sin delegación DNS",
  "client hold": "SUSPENDIDO por el registrador (no resuelve)", "server hold": "SUSPENDIDO por el registro (no resuelve)",
  "client transfer prohibited": "transferencia bloqueada (registrador)", "server transfer prohibited": "transferencia bloqueada (registro)",
  "client delete prohibited": "borrado bloqueado (registrador)", "server delete prohibited": "borrado bloqueado (registro)",
  "client update prohibited": "modificación bloqueada (registrador)", "server update prohibited": "modificación bloqueada (registro)",
  "client renew prohibited": "renovación bloqueada (registrador)", "server renew prohibited": "renovación bloqueada (registro)",
  "redemption period": "PERIODO DE REDENCIÓN (caducado)", "pending delete": "PENDIENTE DE BORRADO", "pending transfer": "transferencia en curso",
  "pending create": "alta en curso", "pending renew": "renovación en curso", "pending update": "modificación en curso", "auto renew period": "periodo de renovación automática",
  "add period": "periodo de gracia de alta", "renew period": "periodo de gracia de renovación", "transfer period": "periodo de gracia de transferencia"
};
const statusEs = (s) => STATUS_ES[norm(s).replace(/([a-z])([A-Z])/g, "$1 $2")] || s;

function parseEntities(list, depth = 0) {
  if (!Array.isArray(list) || depth > 3) return [];
  return list.flatMap((e) => {
    const card = e.vcardArray?.[1] || [];
    const values = (name) => card.filter((x) => x[0] === name).map((x) => {
      if (name === "adr" && x[1]?.label) return String(x[1].label).replace(/\s*\n\s*/g, ", ");
      return Array.isArray(x[3]) ? x[3].flat().filter(Boolean).join(", ") : x[3];
    }).filter(Boolean).map((v) => String(v).replace(/^(mailto|tel):/i, ""));
    const own = {
      handle: e.handle || "", roles: (e.roles || []).map(norm), names: values("fn"), orgs: values("org"), emails: values("email"),
      addresses: values("adr"), phones: values("tel"), publicIds: (e.publicIds || []).map((p) => `${p.type}: ${p.identifier}`),
      url: (e.links || []).find((l) => /about|related|self/.test(l.rel) && /^https?:/.test(l.href || "") && !/rdap/i.test(l.href))?.href || "",
      parentRoles: []
    };
    const kids = parseEntities(e.entities, depth + 1).map((k) => ({ ...k, parentRoles: own.roles }));
    return [own, ...kids];
  });
}

const PROVIDERS = {
  ns: [[/cloudflare/i, "Cloudflare"], [/awsdns/i, "Amazon Route 53"], [/azure-dns/i, "Microsoft Azure DNS"], [/googledomains|google\.com$|ns-cloud/i, "Google Cloud DNS"],
    [/domaincontrol\.com/i, "GoDaddy"], [/dinahosting/i, "Dinahosting"], [/ovh\.(net|com)|anycast\.me/i, "OVHcloud"], [/gandi\.net/i, "Gandi"],
    [/registrar-servers\.com|namecheaphosting/i, "Namecheap"], [/dondominio/i, "DonDominio"], [/ui-dns|ionos|1and1/i, "IONOS"], [/digitalocean/i, "DigitalOcean"],
    [/hetzner|your-server\.de/i, "Hetzner"], [/hostinger|dns-parking/i, "Hostinger"], [/siteground/i, "SiteGround"], [/wixdns/i, "Wix"], [/shopify/i, "Shopify"],
    [/squarespace/i, "Squarespace"], [/akam|akamai/i, "Akamai"], [/nsone|ns1\./i, "NS1"], [/dnsmadeeasy/i, "DNS Made Easy"], [/raiola/i, "Raiola Networks"],
    [/webempresa/i, "Webempresa"], [/arsys/i, "Arsys"], [/cdmon/i, "CDmon"], [/strato/i, "Strato"], [/hostgator/i, "HostGator"], [/bluehost/i, "Bluehost"], [/vercel-dns/i, "Vercel"], [/netlify/i, "Netlify"]],
  mx: [[/google\.com$|googlemail/i, "Google Workspace / Gmail"], [/outlook\.com$/i, "Microsoft 365"], [/zoho/i, "Zoho Mail"], [/proton/i, "Proton Mail"],
    [/privateemail/i, "Namecheap Private Email"], [/titan\.email/i, "Titan Mail"], [/mailgun/i, "Mailgun"], [/sendgrid/i, "SendGrid"], [/amazonses/i, "Amazon SES"], [/mimecast/i, "Mimecast"], [/pphosted|proofpoint/i, "Proofpoint"],
    [/ionos|1and1|kundenserver/i, "IONOS Mail"], [/ovh/i, "OVHcloud Mail"], [/dinahosting/i, "Dinahosting Mail"], [/secureserver\.net/i, "GoDaddy Mail"],
    [/yandex/i, "Yandex Mail"], [/mail\.ru/i, "Mail.ru"], [/icloud/i, "iCloud Mail"], [/hostinger/i, "Hostinger Mail"], [/arsys/i, "Arsys Mail"]],
  cname: [[/cloudfront\.net/i, "Amazon CloudFront"], [/elb\.amazonaws|amazonaws\.com/i, "Amazon Web Services"], [/azurewebsites|azureedge|trafficmanager|cloudapp/i, "Microsoft Azure"],
    [/herokudns|herokuapp/i, "Heroku"], [/github\.io/i, "GitHub Pages"], [/netlify/i, "Netlify"], [/vercel/i, "Vercel"], [/myshopify|shops\.myshopify/i, "Shopify"],
    [/wixdns|wix\.com/i, "Wix"], [/squarespace/i, "Squarespace"], [/ghs\.googlehosted|googleusercontent/i, "Google"], [/fastly/i, "Fastly"], [/akamai|edgekey|edgesuite/i, "Akamai"],
    [/cdn77/i, "CDN77"], [/cloudflare/i, "Cloudflare"], [/wpengine/i, "WP Engine"], [/pantheon/i, "Pantheon"], [/zendesk/i, "Zendesk"], [/hubspot/i, "HubSpot"], [/webflow/i, "Webflow"]],
  parking: /parkingcrew|sedoparking|bodis|above\.com|dan\.com|afternic|parklogic|uniregistrymarket|namebrightdns|cashparking|ztomy|hugedomains|undeveloped/i,
  sinkhole: /sinkhole|abuse\.ch|shadowserver|microsoftinternetsafety|suspended-domain|ns\d*\.registry-lock/i
};
const CDN = /cloudflare|akamai|fastly|cloudfront|incapsula|imperva|sucuri|stackpath|cdn77|bunny|edgecast|limelight|ddos-guard|qrator/i;
const detect = (list, value) => (list.find(([re]) => re.test(value)) || [])[1] || "";

export function buildModel(state, now = Date.now()) {
  const { host, registrable, time, caseRef, eventTime, eventTz } = state;
  const D = state.data || {};
  const rr = D.rdap || {};
  const rg = D.rdapReg || {};
  const g = D.geo || {}, x = D.ipapi || {}, n = D.network?.data || {}, pfx = D.prefix?.data || {}, ab = D.abuse?.data || {}, ri = D.iprdap || {};
  const conn = g.connection || {};
  const sources = SOURCE_KEYS.map((k) => state.sources?.[k]).filter(Boolean);
  const okCount = sources.filter((s) => s.ok).length;
  const ip = state.ip || "";
  const platform = platformOf(host);
  const unicode = toUnicode(host);
  const isIdn = unicode !== host;
  const scripts = isIdn ? scriptsOf(unicode.replace(/\./g, "")) : [];
  const lex = lexicalIndicators(unicode, registrable);

  // --- Registro (el RDAP del registro es autoritativo para fechas/estado;
  //     el del registrador suele añadir titular y abuso)
  const entities = [...parseEntities(rr.entities), ...parseEntities(rg.entities)];
  const registrarEnt = entities.find((e) => e.roles.includes("registrar"));
  const registrar = registrarEnt?.names[0] || registrarEnt?.orgs[0] || "";
  const ianaId = (registrarEnt?.publicIds || []).find((p) => /iana/i.test(p))?.replace(/^.*?:\s*/, "") || "";
  const regAbuse = entities.find((e) => e.roles.includes("abuse") && (e.parentRoles.includes("registrar") || !e.parentRoles.length) && (e.emails.length || e.phones.length));
  const registrant = entities.find((e) => e.roles.includes("registrant"));
  const registrantName = registrant ? joinDefined([registrant.orgs[0], registrant.names[0]], " · ") : "";
  const registrantHidden = !registrant || !registrantName || REDACTED.test(`${registrantName} ${registrant.emails.join(" ")}`);
  const ev = (name) => {
    const find = (r) => (r.events || []).find((e) => norm(e.eventAction) === name)?.eventDate || "";
    return find(rr) || find(rg);
  };
  const created = ev("registration"), updated = ev("last changed"), expires = ev("expiration");
  const ageDays = created ? Math.floor((now - new Date(created).getTime()) / DAY) : null;
  const expDays = expires ? Math.floor((new Date(expires).getTime() - now) / DAY) : null;
  const statuses = [...new Set([...(rr.status || []), ...(rg.status || [])].map(norm))];
  const statusText = statuses.map(statusEs).join(", ");
  const hold = statuses.some((s) => /hold/.test(s));
  const dying = statuses.some((s) => /redemption|pending delete/.test(s));
  const dnssecSigned = rr.secureDNS?.delegationSigned === true;
  const noRdap = state.sources?.rdap && !state.sources.rdap.ok && /no publica RDAP/.test(state.sources.rdap.error);
  const rdapNotFound = state.sources?.rdap && !state.sources.rdap.ok && /404|no encontrado/.test(state.sources.rdap.error);

  // --- DNS
  const nx = [D.dnsA, D.dnsAAAA].some((r) => r?.Status === 3);
  const aIps = answers(D.dnsA, 1), aaaaIps = answers(D.dnsAAAA, 28);
  const cnames = answers(D.dnsA, 5).concat(answers(D.dnsCNAME, 5)).filter((v, i, arr) => arr.indexOf(v) === i);
  const ns = (answers(D.dnsNS, 2).length ? answers(D.dnsNS, 2) : (rr.nameservers || []).map((s) => norm(s.ldhName))).filter(Boolean);
  const soaRaw = answers(D.dnsSOA, 6)[0] || "";
  const soaParts = soaRaw.split(/\s+/);
  const soa = soaRaw ? { primary: soaParts[0]?.replace(/\.$/, ""), email: (soaParts[1] || "").replace(/\.$/, "").replace(/^([^.]*(?:\\\.[^.]*)*)\./, "$1@").replace(/\\\./g, "."), serial: soaParts[2] } : null;
  const mx = answers(D.dnsMX, 15).map((v) => { const [pref, ...h] = v.split(" "); return { pref: Number(pref), host: h.join(" ").replace(/\.$/, "") }; }).sort((a, b) => a.pref - b.pref);
  const nullMx = mx.length === 1 && (mx[0].host === "" || mx[0].host === ".");
  const txt = answers(D.dnsTXT, 16).map(txtJoin);
  const spf = txt.find((t) => /^v=spf1/i.test(t)) || "";
  const dmarc = answers(D.dnsDMARC, 16).map(txtJoin).find((t) => /^v=DMARC1/i.test(t)) || "";
  const dmarcPolicy = (dmarc.match(/;\s*p=([a-z]+)/i) || [])[1] || "";
  const tokens = txt.filter((t) => /^[a-z0-9_.-]*(verification|verify|site-verification|domain-verification)[a-z0-9_-]*[=:]|^MS=|^docusign=|^atlassian-domain/i.test(t));
  const otherTxt = txt.filter((t) => t !== spf && !tokens.includes(t));
  const dnsAd = !!(D.dnsA?.AD || D.dnsNS?.AD);

  // --- Proveedores
  const nsProvider = [...new Set(ns.map((h) => detect(PROVIDERS.ns, h)).filter(Boolean))];
  const mxProvider = [...new Set(mx.map((m) => detect(PROVIDERS.mx, m.host)).filter(Boolean))];
  const cnameProvider = [...new Set(cnames.map((c) => detect(PROVIDERS.cname, c)).filter(Boolean))];
  const parked = ns.some((h) => PROVIDERS.parking.test(h)) || cnames.some((c) => PROVIDERS.parking.test(c));
  const sinkholed = ns.some((h) => PROVIDERS.sinkhole.test(h));

  // --- Servidor
  const holders = Object.fromEntries((pfx.asns || []).map((h) => [String(h.asn), h.holder]));
  let asnList = (n.asns || []).map(String);
  if (!asnList.length && x.asn?.asn) asnList = [String(x.asn.asn)];
  if (!asnList.length && conn.asn) asnList = [String(conn.asn)];
  const asnText = asnList.map((a) => (holders[a] || (String(x.asn?.asn) === a && x.asn?.org) ? `AS${a} · ${holders[a] || x.asn.org}` : `AS${a}`)).join(" | ");
  const hostIsp = conn.isp || x.company?.name || conn.org || ri.name || "";
  const hostLoc = joinDefined([g.city, g.region, g.country], ", ") || joinDefined([x.location?.city, x.location?.country], ", ");
  const ptr = answers(D.ptr, 12);
  const ipCls = ip ? ipClass(ip) : null;
  const cdn = CDN.test(`${hostIsp} ${conn.org || ""} ${asnText} ${cnameProvider.join(" ")}`) ? (detect([[/cloudflare/i, "Cloudflare"], [/akamai/i, "Akamai"], [/fastly/i, "Fastly"], [/cloudfront/i, "Amazon CloudFront"], [/incapsula|imperva/i, "Imperva"], [/sucuri/i, "Sucuri"], [/ddos-guard/i, "DDoS-Guard"], [/.*/, hostIsp]], `${hostIsp} ${asnText} ${cnameProvider.join(" ")}`)) : "";
  const datacenter = x.is_datacenter === true;

  // --- Histórico
  const ctv = D.ct || null;
  const wb = D.wayback || null;
  const wbDate = (row) => (row ? `${row[0].slice(0, 4)}-${row[0].slice(4, 6)}-${row[0].slice(6, 8)}` : "");
  const wbFirst = wbDate(wb?.first), wbLast = wbDate(wb?.last);
  const reRegistered = created && wbFirst && new Date(wbFirst).getTime() < new Date(created).getTime() - 30 * DAY;
  const subdomains = (ctv?.names || []).filter((s) => s !== registrable && s.endsWith(`.${registrable}`));

  // --- Contactos de abuso
  const abuse = [];
  const addAbuse = (who, email, phone, from) => { if (email || phone) abuse.push({ who, email: email || "", phone: phone || "", from }); };
  if (regAbuse) addAbuse(`Registrador${registrar ? ` (${registrar})` : ""}`, regAbuse.emails[0], regAbuse.phones[0], "RDAP");
  const hostMails = new Map();
  (ab.abuse_contacts || []).forEach((m) => hostMails.set(norm(m), "RIPEstat"));
  parseEntities(ri.entities).filter((e) => e.roles.includes("abuse")).forEach((e) => e.emails.forEach((m) => hostMails.set(norm(m), hostMails.get(norm(m)) ? `${hostMails.get(norm(m))}, RDAP` : "RDAP")));
  if (x.abuse?.email) hostMails.set(norm(x.abuse.email), hostMails.get(norm(x.abuse.email)) ? `${hostMails.get(norm(x.abuse.email))}, ipapi.is` : "ipapi.is");
  [...hostMails].forEach(([m, from]) => addAbuse(`Alojamiento${hostIsp ? ` (${hostIsp})` : ""}`, m, "", from));

  // --- Alertas
  const flags = [];
  const add = (level, text) => flags.push({ level, text });
  if (nx && !aIps.length && !aaaaIps.length) add("alta", "NXDOMAIN: el host no existe o no está delegado ahora mismo (¿baja, suspensión o error de escritura?).");
  if (hold) add("alta", `Dominio SUSPENDIDO (${statuses.filter((s) => /hold/.test(s)).map(statusEs).join(", ")}).`);
  if (dying) add("alta", "Dominio caducado en proceso de borrado: valorar preservación urgente de evidencias.");
  if (ageDays !== null && ageDays >= 0 && ageDays < 30) add("alta", `Registrado hace solo ${formatAge(created, now)} (${fmtDate(created)}).`);
  else if (ageDays !== null && ageDays < 180) add("media", `Dominio reciente: ${formatAge(created, now)} de antigüedad.`);
  if (expDays !== null && expDays < 0 && !dying) add("alta", `Fecha de expiración superada (${fmtDate(expires)}).`);
  else if (expDays !== null && expDays < 30) add("media", `Expira en ${expDays} día(s) (${fmtDate(expires)}): valorar preservación.`);
  if (platform) add(platform.dynamicDns || platform.tunnel ? "alta" : "media", `Alojado en ${platform.name}: el titular del dominio es la plataforma; el responsable es la cuenta «${platform.account || "?"}». Requerir a la plataforma.`);
  if (isIdn && scripts.length > 1) add("alta", `Nombre internacionalizado que mezcla alfabetos (${scripts.join(" + ")}): posible homógrafo. Forma visible: ${unicode}`);
  else if (isIdn) add("media", `Nombre internacionalizado (IDN). Forma visible: ${unicode}`);
  if (lex.brands.length) add("media", `Contiene marca(s) conocida(s) sin ser su dominio: ${lex.brands.join(", ")}.`);
  if (lex.terms.length) add(lex.brands.length ? "media" : "info", `Términos habituales en phishing en el nombre: ${lex.terms.slice(0, 6).join(", ")}.`);
  if (cdn) add("media", `La IP pertenece a ${cdn} (CDN / proxy inverso): el servidor de origen está oculto. Requerir a ${cdn}.`);
  if (ipCls && !ipCls.routable) add("media", `El host resuelve a una IP no pública (${ip}, ${ipCls.label}): posible sinkhole, aparcamiento o configuración interna.`);
  if (sinkholed) add("media", "Los servidores de nombres apuntan a un sinkhole: el dominio pudo ser intervenido o neutralizado.");
  if (parked) add("info", "Dominio aparcado o en venta (NS/CNAME de servicio de parking).");
  if (reRegistered) add("info", `Wayback archiva contenido desde ${wbFirst}, antes del alta actual (${fmtDate(created)}): posible re-registro de un dominio caducado (otro titular anterior).`);
  if (noRdap) add("media", `El registro de .${tldOf(registrable)} no publica RDAP: consultar su WHOIS oficial (ver Pivotes).`);
  else if (rdapNotFound) add("media", "El registro RDAP no encuentra el dominio: puede no estar registrado o haberse borrado.");
  if (host !== registrable && !platform) add("info", `Subdominio: el WHOIS corresponde a «${registrable}», que puede tener otro titular que quien controla el subdominio.`);
  if (datacenter && !cdn) add("info", `Servidor en centro de datos${x.datacenter?.datacenter ? ` (${x.datacenter.datacenter})` : ""}: probable alojamiento compartido.`);
  if (lex.abusedTld) add("info", `TLD .${tldOf(host)} frecuente en campañas de abuso (indicador débil).`);
  if (lex.hyphens >= 3 || lex.long || lex.deep) add("info", "Nombre largo, con muchos guiones o niveles: patrón habitual en dominios de phishing.");

  // --- Valoración operativa
  const items = [];
  items.push(registrar ? `Dominio gestionado por el registrador **${registrar}**${ianaId ? ` (IANA ${ianaId})` : ""}.` : (noRdap ? `El registro de .${tldOf(registrable)} no publica RDAP: el registrador debe consultarse en su WHOIS oficial.` : "No se ha podido identificar el registrador."));
  if (created) items.push(ageDays < 30 ? `Registrado hace solo **${formatAge(created, now)}** (${fmtDate(created)}). La baja antigüedad es un indicador habitual, no concluyente, de phishing o infraestructura de usar y tirar.` : `Antigüedad de **${formatAge(created, now)}** (alta ${fmtDate(created)}); por sí sola no confirma ni descarta un uso ilícito.`);
  items.push(registrantHidden ? "Datos del titular **ocultos** (privacidad del registrador o GDPR): habitual y no implica ocultación intencionada; el registrador los conserva y puede facilitarlos por requerimiento." : `El RDAP muestra como titular a **${registrantName}**; son datos declarados por el propio cliente y deben verificarse.`);
  if (platform) items.push(`El contenido está en **${platform.name}**: el WHOIS de «${registrable}» identifica a la plataforma, no al autor. Requerir a la plataforma los datos de la cuenta **${platform.account || host}**.`);
  if (ip) items.push(`El host resuelve a **${ip}**${aIps.length + aaaaIps.length > 1 ? ` (y ${aIps.length + aaaaIps.length - 1} dirección(es) más)` : ""}${hostIsp ? `, alojada por **${hostIsp}**` : ""}${hostLoc ? ` en ${hostLoc}` : ""}. La ubicación del servidor no es la del responsable.`);
  else items.push("No se ha resuelto ninguna IP: no se ha podido identificar el alojamiento.");
  if (cdn) items.push(`**${cdn}** actúa como intermediario: la IP visible no es la del servidor real. ${cdn} puede facilitar la IP de origen y los datos del cliente por requerimiento.`);
  if (mx.length && !nullMx) items.push(`Correo gestionado por **${mxProvider.join(", ") || mx[0].host}**${dmarcPolicy ? ` · DMARC p=${dmarcPolicy}` : " · sin DMARC"}${spf ? " · con SPF" : " · sin SPF"}.`);
  if (subdomains.length) items.push(`Los certificados TLS revelan **${subdomains.length} subdominio(s)**${ctv.first ? `; el primero se emitió el ${fmtDate(ctv.first)}` : ""}. Útil para descubrir infraestructura relacionada.`);
  if (tokens.length) items.push(`Hay **${tokens.length} token(s) de verificación** en TXT (Google, Microsoft, Facebook...): buscarlos en otros dominios puede vincular infraestructura del mismo responsable.`);
  if (reRegistered) items.push(`El archivo web tiene capturas desde **${wbFirst}**, anteriores al alta vigente: el contenido antiguo puede corresponder a otro titular.`);
  const evTxt = eventTime ? `${fmtLocal(eventTime, eventTz)} / ${fmtUtc(eventTime)}` : "la fecha y hora exactas del hecho (con zona horaria)";
  items.push(`Requerimientos: al **registrador**${registrar ? ` (${registrar})` : ""} datos de alta, medios de pago e IP de acceso al panel; ${cdn ? `a **${cdn}** la IP de origen, el cliente contratante y los registros de conexión` : `al **proveedor de alojamiento**${hostIsp ? ` (${hostIsp})` : ""} el cliente contratante y los registros de conexión`}. Aportar dominio, IP y ${evTxt}.`);

  // --- Secciones comunes a todos los formatos
  const kindTxt = platform ? `Subdominio en plataforma ${platform.name}` : host !== registrable ? `Subdominio de ${registrable}` : `Dominio .${tldOf(host)}`;
  const sections = [
    { id: "id", title: "IDENTIFICACIÓN DE LA CONSULTA", rows: [
      ["Expediente / ref.", caseRef || "No indicado"],
      ["Host investigado", host],
      ["Forma visible (IDN)", isIdn ? unicode : ""],
      ["Dominio registrable", host !== registrable ? registrable : ""],
      ["Tipo", kindTxt],
      ["Entrada original", state.input && state.input.trim() !== host ? state.input.trim().slice(0, 160) : ""],
      ["Fecha del hecho", eventTime ? `${fmtLocal(eventTime, eventTz)} · ${fmtUtc(eventTime)}` : "No indicada"],
      ["Consulta (UTC)", fmtUtc(time)],
      ["Consulta (local)", fmtLocal(time)],
      ["Fuentes", `${okCount}/${sources.length} obtenidas`]
    ] },
    { id: "reg", title: "REGISTRO / WHOIS (RDAP)", rows: [
      ["Registrador", registrar || (noRdap ? "No disponible (TLD sin RDAP)" : "")],
      ["ID IANA registrador", ianaId],
      ["Web registrador", registrarEnt?.url || ""],
      ["Titular", registrantHidden ? "Oculto por privacidad / no publicado" : registrantName],
      ["País del titular", !registrantHidden ? (registrant?.addresses[0] || "") : ""],
      ["Fecha de alta", created ? `${fmtDate(created)} (hace ${formatAge(created, now)})` : ""],
      ["Última modificación", fmtDate(updated)],
      ["Expiración", expires ? `${fmtDate(expires)}${expDays !== null ? (expDays >= 0 ? ` (en ${expDays} días)` : " (vencido)") : ""}` : ""],
      ["Estado", statusText],
      ["DNSSEC", D.rdap ? (dnssecSigned ? "Delegación firmada" : "No firmado") : ""],
      ["WHOIS (puerto 43)", rg.port43 || rr.port43],
      ["Servidor RDAP", state.sources?.rdap?.url ? new URL(state.sources.rdap.url).hostname : ""]
    ] },
    { id: "dns", title: "DNS", rows: [
      ["A", aIps.join(", ")], ["AAAA", aaaaIps.join(", ")], ["CNAME", cnames.join(" → ")],
      ["NS", ns.join(", ")],
      ["SOA", soa ? `${soa.primary} · ${soa.email} · serie ${soa.serial}` : ""],
      ["MX", nullMx ? "MX nulo (no recibe correo)" : mx.map((m) => `${m.host} (${m.pref})`).join(", ")],
      ["SPF", spf], ["DMARC", dmarc],
      ["Tokens verificación", tokens.join(" | ")],
      ["Otros TXT", otherTxt.slice(0, 6).join(" | ")],
      ["DNSSEC (resolutor)", D.dnsA ? (dnsAd ? "Respuesta validada (AD)" : "No validada") : ""]
    ] },
    { id: "host", title: "SERVIDOR Y ALOJAMIENTO", rows: ip ? [
      ["IP principal", `${ip}${ipCls && !ipCls.routable ? ` (${ipCls.label})` : ""}`],
      ["PTR", ptr.join(", ")],
      ["Empresa / ISP", hostIsp],
      ["Organización", conn.org && conn.org !== hostIsp ? conn.org : ""],
      ["ASN", asnText], ["Prefijo", n.prefix || x.asn?.route],
      ["Ubicación aprox.", hostLoc],
      ["Tipo de red", joinDefined([x.company?.type, datacenter ? `centro de datos${x.datacenter?.datacenter ? ` (${x.datacenter.datacenter})` : ""}` : "", x.is_vpn ? "VPN" : "", x.is_proxy ? "proxy" : "", x.is_tor ? "Tor" : ""], " · ")],
      ["CDN / proxy inverso", cdn],
      ["Rango RDAP", ri.startAddress ? `${ri.startAddress} – ${ri.endAddress}${ri.name ? ` · ${ri.name}` : ""}` : ""]
    ] : [["Resultado", nx ? "El host no resuelve (NXDOMAIN)" : "Sin IP resuelta"]] },
    { id: "prov", title: "PROVEEDORES DETECTADOS", rows: [
      ["DNS", nsProvider.join(", ")], ["Correo", mxProvider.join(", ")], ["Web / CDN (CNAME)", cnameProvider.join(", ")],
      ["Plataforma", platform ? `${platform.name} · cuenta «${platform.account}»` : ""],
      ["Aparcamiento", parked ? "Sí" : ""]
    ] },
    { id: "hist", title: "HISTÓRICO Y CERTIFICADOS", rows: [
      ["Certificados (CT)", ctv ? `${ctv.count}${ctv.truncated ? "+" : ""} registro(s)${ctv.first ? ` · primero ${fmtDate(ctv.first)} · último ${fmtDate(ctv.last)}` : ""}` : ""],
      ["Emisores", ctv?.issuers?.join(", ")],
      ["Subdominios (CT)", subdomains.length ? `${subdomains.slice(0, 25).join(", ")}${subdomains.length > 25 ? ` … (+${subdomains.length - 25})` : ""}` : (ctv ? "Ninguno observado" : "")],
      ["Wayback", wb ? (wbFirst ? `primera captura ${wbFirst} · última ${wbLast}` : "Sin capturas archivadas") : ""]
    ] },
    { id: "abuse", title: "CONTACTOS DE ABUSO", rows: abuse.length ? abuse.map((c) => [c.who, joinDefined([c.email, c.phone && `tel. ${c.phone}`, `(${c.from})`], " ")]) : [["Resultado", "No se ha localizado un contacto específico"]] }
  ].map((s) => ({ ...s, rows: s.rows.filter(([, v]) => v !== undefined && v !== null && String(v).trim() !== "") }))
    .filter((s) => s.rows.length);

  return {
    version: VERSION, host, registrable, unicode, isIdn, platform, time, caseRef, eventTime, eventTz, kindTxt,
    registrar, ianaId, registrant: registrantHidden ? "" : registrantName, created, updated, expires, ageDays, expDays, statuses, statusText,
    ip, aIps, aaaaIps, cnames, ns, mx, spf, dmarc, tokens, hostIsp, hostLoc, asnText, cdn, ptr,
    ct: ctv, subdomains, wbFirst, wbLast, abuse, entities, flags, items, sections, sources, okCount,
    rdapUrl: state.sources?.rdapReg?.ok ? state.sources.rdapReg.url : (state.sources?.rdap?.url || ""),
    nsProvider, mxProvider, cnameProvider
  };
}

export function buildText(m) {
  const L = [`RASTRO DOMAIN v${m.version} — INFORME DE APOYO A LA INVESTIGACIÓN`, "=".repeat(62)];
  for (const s of m.sections) {
    L.push("", s.title, "-".repeat(s.title.length));
    for (const [k, v] of s.rows) L.push(`${k}: ${v}`);
  }
  if (m.flags.length) { L.push("", "ALERTAS", "-------"); m.flags.forEach((f) => L.push(`[${f.level.toUpperCase()}] ${f.text}`)); }
  L.push("", "VALORACIÓN OPERATIVA (ORIENTATIVA)", "---------------------------------");
  m.items.forEach((t) => L.push(`- ${plain(t)}`));
  L.push("", "FUENTES CONSULTADAS", "-------------------");
  m.sources.forEach((s) => L.push(`- ${s.name} (${s.desc}): ${s.skipped ? "omitida" : s.ok ? "obtenida" : "fallo"}${s.ms ? ` · ${s.ms} ms` : ""}${s.error ? ` · ${s.error}` : ""}${s.url ? ` · ${s.url}` : ""}`));
  L.push("", "LÍMITES", "-------", LIMITS, "", "Generado con RASTRO DOMAIN · Creado por S3GAD3");
  return L.join("\n");
}

export const LIMITS = "El WHOIS/RDAP puede estar oculto por privacidad y algunos ccTLD (p. ej. .es) no publican RDAP. Una IP resuelta no identifica por sí sola a una persona: puede ser hosting compartido, CDN, VPN o proxy. Los indicadores de phishing son orientativos. Para atribución, requerir al registrador y al proveedor de alojamiento los registros correspondientes aportando dominio, IP, fecha, hora exacta y zona horaria.";
