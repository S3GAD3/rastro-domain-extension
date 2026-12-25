// RASTRO DOMAIN — controlador del popup.
import { isIPv4, isIPv6 } from "./lib/ip.js";
import { extractHost, isValidDomain, registrableDomainOf } from "./lib/domain.js";
import { collect, SOURCE_KEYS } from "./lib/sources.js";
import { buildModel, buildText, LIMITS } from "./lib/model.js";
import { buildPivots } from "./lib/pivots.js";
import { renderCapture, canvasToBlob } from "./lib/capture.js";
import { renderCard, pngWithPhysicalWidth } from "./lib/card.js";
import { canvasToPdf } from "./lib/pdf.js";
import { VERSION, esc, richHtml, sha256Hex, fmtUtc, fmtLocal, localTz, fileStamp, safeName, download, joinDefined } from "./lib/util.js";

const $ = (id) => document.getElementById(id);
const HISTORY_KEY = "history";
const HISTORY_LIMIT = 200;
const IP_KEYS = ["geo", "ipapi", "network", "prefix", "abuse", "iprdap", "ptr"];

const state = { host: "", registrable: "", input: "", time: "", caseRef: "", eventTime: "", eventTz: "", ip: "", data: {}, sources: {}, model: null, text: "", hash: "", histId: "" };
let controller = null;
let captureCache = { key: "", canvas: null, url: "" };

document.addEventListener("DOMContentLoaded", async () => {
  $("versionTag").textContent = `v${VERSION}`;
  $("tzLabel").textContent = `(${localTz()})`;
  $("limitsText").textContent = LIMITS;
  bindEvents();
  const saved = await chrome.storage.local.get(["lastDomain", "lastCaseRef", "pendingQuery"]);
  if (saved.lastCaseRef) $("caseRefInput").value = saved.lastCaseRef;
  if (saved.pendingQuery) {
    await chrome.storage.local.remove("pendingQuery");
    chrome.action?.setBadgeText?.({ text: "" });
    $("domainInput").value = saved.pendingQuery;
    analyze(saved.pendingQuery);
    return;
  }
  if (saved.lastDomain) $("domainInput").value = saved.lastDomain;
  $("domainInput").select();
  renderRecent();
});

function bindEvents() {
  $("searchForm").addEventListener("submit", (e) => { e.preventDefault(); analyze($("domainInput").value); });
  $("pasteBtn").addEventListener("click", async () => {
    try {
      const text = await navigator.clipboard.readText();
      $("domainInput").value = text.trim().slice(0, 500);
      analyze(text);
    } catch { showError("No se pudo leer el portapapeles. Pega el dominio con Ctrl+V."); }
  });
  $("cancelBtn").addEventListener("click", () => { controller?.abort(); $("loading").hidden = true; });
  document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => openTab(b.dataset.tab)));
  $("newBtn").addEventListener("click", reset);
  $("copyBtn").addEventListener("click", copyText);
  $("txtBtn").addEventListener("click", () => exportFile("txt"));
  $("htmlBtn").addEventListener("click", () => exportFile("html"));
  $("jsonBtn").addEventListener("click", () => exportFile("json"));
  $("clearHistoryBtn").addEventListener("click", clearHistory);
  $("csvHistoryBtn").addEventListener("click", exportHistoryCsv);
  $("retryBtn").addEventListener("click", retryFailed);
  $("recentAllBtn").addEventListener("click", showHistoryOnly);
  $("pivotGroups").addEventListener("click", onPivotClick);
  for (const id of ["historyList", "recentList"]) $(id).addEventListener("click", onHistoryClick);
  $("captureBtn").addEventListener("click", openCapture);
  $("closeModalBtn").addEventListener("click", closeCapture);
  $("captureModal").addEventListener("click", (e) => { if (e.target.id === "captureModal") closeCapture(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("captureModal").hidden) closeCapture(); });
  document.querySelectorAll('input[name="capFormat"], input[name="capWidth"], #capAssessment, #capSources, #capAbuse').forEach((el) => el.addEventListener("change", refreshPreview));
  $("copyImgBtn").addEventListener("click", copyImage);
  $("pngBtn").addEventListener("click", () => exportCapture("png"));
  $("pdfBtn").addEventListener("click", () => exportCapture("pdf"));
}

// ---------------------------------------------------------------- análisis
async function analyze(raw) {
  const host = extractHost(raw);
  hideError();
  if (isIPv4(host) || isIPv6(host)) return showError("Eso es una dirección IP, no un dominio. Usa RASTRO IP para analizarla.");
  if (!isValidDomain(host)) return showError("No se ha detectado un nombre de dominio válido.");
  controller?.abort();
  controller = new AbortController();
  const { signal } = controller;

  Object.assign(state, {
    host, registrable: registrableDomainOf(host), input: String(raw || ""), time: new Date().toISOString(),
    caseRef: $("caseRefInput").value.trim(), ip: "", data: {}, sources: {}, model: null, hash: "", histId: crypto.randomUUID()
  });
  const ev = $("eventInput").value;
  state.eventTime = ev ? new Date(ev).toISOString() : "";
  state.eventTz = ev ? localTz() : "";
  invalidateCapture();

  $("domainInput").value = host;
  chrome.storage.local.set({ lastDomain: host, lastCaseRef: state.caseRef });
  $("results").hidden = true;
  $("recent").hidden = true;
  $("loading").hidden = false;
  setProgress(0, SOURCE_KEYS.length, "");

  const res = await collect(host, state.registrable, { signal, onProgress: setProgress });
  if (signal.aborted) return;
  Object.assign(state, { data: res.data, sources: res.sources, ip: res.ip });
  await finalize(true);
}

function setProgress(done, total, name) {
  $("progressBar").style.width = `${Math.round((done / total) * 100)}%`;
  $("loadingText").textContent = done ? `${done} de ${total} consultas completadas${name ? ` · última: ${name}` : ""}` : `Lanzando ${total} consultas simultáneas…`;
}

async function finalize(isNew) {
  state.model = buildModel(state);
  state.text = buildText(state.model);
  state.hash = await sha256Hex(state.text);
  await saveHistory(isNew);
  $("loading").hidden = true;
  render();
}

async function retryFailed() {
  const all = Object.values(state.sources);
  const keys = all.filter((s) => !s.ok && !s.skipped).map((s) => s.key);
  if (!keys.length || !state.host) return flash($("retryBtn"), "SIN FALLOS");
  // Si se reintenta la resolución, se reintentan también las fuentes del servidor.
  if (keys.some((k) => k === "dnsA" || k === "dnsAAAA")) all.filter((s) => IP_KEYS.includes(s.key) && s.skipped).forEach((s) => keys.push(s.key));
  if (keys.includes("rdap") && !keys.includes("rdapReg")) keys.push("rdapReg");
  controller?.abort();
  controller = new AbortController();
  $("retryBtn").disabled = true;
  $("loading").hidden = false;
  setProgress(0, keys.length, "");
  const res = await collect(state.host, state.registrable, { keys, signal: controller.signal, onProgress: setProgress, knownIp: keys.includes("dnsA") ? "" : state.ip });
  $("retryBtn").disabled = false;
  if (controller.signal.aborted) return;
  Object.assign(state.data, res.data);
  Object.assign(state.sources, res.sources);
  if (res.ip) state.ip = res.ip;
  invalidateCapture();
  await finalize(false);
}

// ---------------------------------------------------------------- render
function render() {
  const m = state.model;
  for (const el of [document.querySelector(".casebar"), $("flags"), document.querySelector(".tabs"), document.querySelector(".actions")]) el.hidden = false;
  setText("caseDomain", m.isIdn ? `${m.host} (${m.unicode})` : m.host);
  setText("caseType", m.kindTxt);
  $("caseTime").textContent = fmtUtc(m.time);
  $("sourceCount").textContent = `${m.okCount}/${m.sources.length}`;
  $("flags").innerHTML = m.flags.map((f) => `<div class="flag ${f.level}"><b>${f.level.toUpperCase()}</b><span>${esc(f.text)}</span></div>`).join("");

  setText("mRegistrar", m.registrar || "No disponible");
  $("mRegistrarId").textContent = m.ianaId ? `IANA ${m.ianaId}` : "ID IANA no informado";
  setText("mAge", m.created ? `Alta ${m.created.slice(0, 10)}` : "Alta no publicada");
  $("mAge").classList.toggle("alert", m.ageDays !== null && m.ageDays < 30);
  $("mExpiry").textContent = m.expires ? `Expira ${m.expires.slice(0, 10)}${m.expDays !== null ? (m.expDays >= 0 ? ` (en ${m.expDays} días)` : " (vencido)") : ""}` : "Sin fecha de expiración";
  setText("mIp", m.ip || "Sin IP resuelta");
  $("mIpLocation").textContent = m.hostLoc || (m.ip ? "Ubicación no disponible" : "—");
  setText("mHostOrg", m.cdn ? `${m.hostIsp} (CDN)` : (m.hostIsp || "No disponible"));
  setText("mAsn", m.asnText || "ASN no disponible");

  $("assessment").innerHTML = `<ul>${m.items.map((t) => `<li>${richHtml(t)}</li>`).join("")}</ul>`;
  const sec = Object.fromEntries(m.sections.map((s) => [s.id, s.rows]));
  fillFacts($("idFacts"), sec.id || []);
  fillFacts($("regFacts"), sec.reg || []);
  fillFacts($("dnsFacts"), sec.dns || []);
  fillFacts($("hostFacts"), sec.host || []);
  fillFacts($("provFacts"), sec.prov || []);
  fillFacts($("histFacts"), sec.hist || []);
  $("hostBadge").textContent = m.cdn ? "CDN / PROXY" : m.ip ? "IDENTIFICADA" : "SIN DATOS";
  $("hostBadge").className = `badge ${m.cdn ? "warn" : m.ip ? "good" : "neutral"}`;

  $("abuseContacts").innerHTML = m.abuse.length
    ? m.abuse.map((c) => `<div class="contact"><strong style="display:block;font-size:10px;color:var(--muted)">${esc(c.who)}</strong>${c.email ? `<a href="mailto:${esc(c.email)}">${esc(c.email)}</a>` : ""}${c.phone ? `<small>tel. ${esc(c.phone)}</small>` : ""}<small>${esc(c.from)}</small></div>`).join("")
    : '<div class="contact">No se ha localizado un contacto específico.</div>';
  $("abuseBadge").textContent = m.abuse.length ? `${m.abuse.length} CONTACTO${m.abuse.length > 1 ? "S" : ""}` : "NO DISPONIBLE";
  $("abuseBadge").className = `badge ${m.abuse.length ? "good" : "warn"}`;
  $("rdapRaw").href = m.rdapUrl || "#";
  $("rdapRaw").hidden = !m.rdapUrl;
  $("entities").innerHTML = m.entities.length ? m.entities.map(entityHtml).join("") : '<div class="entity"><strong>Sin entidades legibles</strong><span>El registro puede no publicar RDAP o los datos estar ocultos.</span></div>';

  $("subsPanel").hidden = !m.subdomains.length;
  $("subsBadge").textContent = `${m.subdomains.length}`;
  $("subsList").innerHTML = m.subdomains.slice(0, 300).map((s) => `<span class="chip">${esc(s)}</span>`).join("");

  renderPivots(m);
  renderSources(m);
  renderHistory();
  $("results").hidden = false;
  openTab("summary");
}

function fillFacts(node, rows) {
  const mono = /^(Host|Dominio registrable|Forma visible|A$|AAAA|CNAME|NS|SOA|MX|SPF|DMARC|Tokens|Otros TXT|IP principal|PTR|ASN|Prefijo|Rango|WHOIS|Servidor RDAP|Subdominios)/;
  node.innerHTML = rows.length
    ? rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd${mono.test(k) ? ' class="mono"' : ""}>${esc(String(v))}</dd>`).join("")
    : "<dt>Resultado</dt><dd>No disponible</dd>";
}

function entityHtml(e) {
  const title = e.orgs[0] || e.names[0] || e.handle || "Entidad sin nombre";
  const meta = [e.roles.join(", "), e.handle, e.publicIds.join(", ")].filter(Boolean).join(" · ");
  const mails = e.emails.map((x) => `<a href="mailto:${esc(x)}">${esc(x)}</a>`).join(" · ");
  return `<div class="entity"><strong>${esc(title)}</strong><span>${esc(meta || "Rol no indicado")}</span>${e.addresses[0] ? `<span>${esc(e.addresses[0])}</span>` : ""}${e.phones[0] ? `<span>Tel.: ${esc(e.phones.join(", "))}</span>` : ""}${mails ? `<span>${mails}</span>` : ""}</div>`;
}

function renderPivots(m) {
  state.pivots = buildPivots(m);
  $("pivotGroups").innerHTML = state.pivots.map((g, gi) => `
    <article class="pivot-group">
      <div class="panel-title"><h2>${esc(g.title)}</h2>${g.items.length > 1 ? `<button class="btn ghost small" type="button" data-group="${gi}">ABRIR GRUPO (${g.items.length})</button>` : ""}</div>
      <div class="pivot-grid">${g.items.map((p, pi) => `<button class="pivot" type="button" data-g="${gi}" data-p="${pi}" title="${esc(p.url)}"><strong>${esc(p.name)} ↗${p.manual ? "<em>PEGAR</em>" : ""}</strong><span>${esc(p.desc)}</span></button>`).join("")}</div>
    </article>`).join("");
}

function onPivotClick(e) {
  const btn = e.target.closest("button");
  if (!btn) return;
  if (btn.dataset.group !== undefined) {
    state.pivots[btn.dataset.group].items.forEach((p) => chrome.tabs.create({ url: p.url, active: false }));
    return flash(btn, "ABIERTOS");
  }
  if (btn.dataset.g !== undefined) {
    const p = state.pivots[btn.dataset.g].items[btn.dataset.p];
    if (p.manual) navigator.clipboard.writeText(state.registrable).catch(() => {});
    chrome.tabs.create({ url: p.url, active: !e.ctrlKey && !e.metaKey });
  }
}

function renderSources(m) {
  $("sourceList").innerHTML = m.sources.map((s) => {
    const cls = s.skipped ? "skip" : s.ok ? "ok" : "fail";
    const label = s.skipped ? "OMITIDA" : s.ok ? "OBTENIDA" : "FALLO";
    return `<div class="source"><strong>${esc(s.name)}</strong><span>${esc(s.desc)}${s.via ? ` · vía ${esc(s.via)}` : ""}${s.ms ? ` · ${s.ms} ms` : ""}${s.error && !s.ok ? ` · ${esc(s.error)}` : ""}</span><em class="${cls}">${label}</em></div>`;
  }).join("");
  $("reportHash").textContent = state.hash ? `SHA-256 del informe: ${state.hash}` : "SHA-256: no disponible";
  $("retryBtn").hidden = !m.sources.some((s) => !s.ok && !s.skipped);
}

function openTab(name) {
  document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x.dataset.tab === name));
  document.querySelectorAll(".tab-panel").forEach((x) => x.classList.toggle("active", x.id === `tab-${name}`));
}

// ---------------------------------------------------------------- historial
async function getHistory() { return (await chrome.storage.local.get(HISTORY_KEY))[HISTORY_KEY] || []; }

async function saveHistory(isNew) {
  const history = await getHistory();
  const m = state.model;
  const entry = {
    id: state.histId, domain: m.host, registrable: m.registrable, time: m.time, caseRef: m.caseRef, eventTime: m.eventTime,
    hash: state.hash, ok: m.okCount, total: m.sources.length, registrar: m.registrar, ip: m.ip, host: m.hostIsp,
    tags: m.flags.filter((f) => f.level === "alta").map((f) => (/Registrado hace/.test(f.text) ? "NUEVO" : /SUSPENDIDO/.test(f.text) ? "SUSPENDIDO" : /NXDOMAIN/.test(f.text) ? "NXDOMAIN" : /homógrafo/.test(f.text) ? "HOMÓGRAFO" : /Alojado en/.test(f.text) ? "PLATAFORMA" : /caducado|expiración/i.test(f.text) ? "CADUCADO" : "ALERTA")),
    exports: []
  };
  const idx = history.findIndex((h) => h.id === entry.id);
  if (idx >= 0) history[idx] = { ...history[idx], ...entry, exports: history[idx].exports || [] };
  else if (isNew) history.unshift(entry);
  await chrome.storage.local.set({ [HISTORY_KEY]: history.slice(0, HISTORY_LIMIT) });
}

async function addExportToHistory(kind, hash) {
  const history = await getHistory();
  const h = history.find((x) => x.id === state.histId);
  if (!h) return;
  (h.exports ||= []).push({ kind, sha256: hash, time: new Date().toISOString() });
  await chrome.storage.local.set({ [HISTORY_KEY]: history });
}

function historyRow(h, i) {
  const tags = (h.tags || []).map((t) => `<b>${esc(t)}</b>`).join("");
  const sub = [h.caseRef && `Exp. ${h.caseRef}`, h.registrar || h.type].filter(Boolean).join(" · ");
  return `<button class="history-row" type="button" data-i="${i}"><strong>${esc(h.domain)}</strong><span class="tags">${tags}${esc(sub)}</span><em>${esc(fmtUtc(h.time) || String(h.time))}${h.exports?.length ? ` · ${h.exports.length} export.` : ""}</em></button>`;
}

async function renderHistory() {
  const history = await getHistory();
  state.historyCache = history;
  $("historyList").innerHTML = history.length ? history.map(historyRow).join("") : '<div class="history-empty">Sin consultas registradas en este navegador.</div>';
}

async function renderRecent() {
  const history = await getHistory();
  state.historyCache = history;
  $("recent").hidden = !history.length;
  $("recentList").innerHTML = history.slice(0, 5).map(historyRow).join("");
}

function onHistoryClick(e) {
  const row = e.target.closest(".history-row");
  const h = row && state.historyCache?.[row.dataset.i];
  if (!h) return;
  $("caseRefInput").value = h.caseRef || "";
  $("eventInput").value = h.eventTime ? toLocalInput(h.eventTime) : "";
  $("domainInput").value = h.domain;
  analyze(h.domain);
}

function toLocalInput(iso) {
  const d = new Date(iso), p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

async function showHistoryOnly() {
  await renderHistory();
  $("recent").hidden = true;
  $("results").hidden = false;
  for (const el of [document.querySelector(".casebar"), $("flags"), document.querySelector(".tabs"), document.querySelector(".actions")]) el.hidden = !state.model;
  openTab("history");
}

async function clearHistory() {
  const b = $("clearHistoryBtn");
  if (b.dataset.confirm !== "1") {
    b.dataset.confirm = "1"; b.textContent = "¿CONFIRMAR BORRADO?";
    setTimeout(() => { b.dataset.confirm = ""; b.textContent = "BORRAR"; }, 3000);
    return;
  }
  b.dataset.confirm = ""; b.textContent = "BORRAR";
  await chrome.storage.local.set({ [HISTORY_KEY]: [] });
  renderHistory();
}

async function exportHistoryCsv() {
  const history = await getHistory();
  const q = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const lines = [["consulta_utc", "host", "dominio_registrable", "expediente", "fecha_hecho_utc", "registrador", "ip", "alojamiento", "alertas", "fuentes_ok", "sha256_informe", "exportaciones"].join(";")];
  for (const h of history) {
    lines.push([h.time, h.domain, h.registrable, h.caseRef, h.eventTime, h.registrar, h.ip, h.host, (h.tags || []).join(" "), `${h.ok ?? ""}/${h.total ?? ""}`, h.hash, (h.exports || []).map((x) => `${x.kind}:${x.sha256}`).join(" ")].map(q).join(";"));
  }
  download(new Blob(["﻿" + lines.join("\r\n")], { type: "text/csv;charset=utf-8" }), `RASTRO-DOMAIN_historial_${fileStamp(new Date().toISOString())}.csv`);
}

// ---------------------------------------------------------------- exportación texto
function baseName(ext, suffix = "") {
  const ref = state.caseRef ? `_${safeName(state.caseRef)}` : "";
  return `RASTRO-DOMAIN_${safeName(state.host)}${ref}_${fileStamp(state.time)}${suffix}.${ext}`;
}

async function copyText() {
  try {
    await navigator.clipboard.writeText(`${state.text}\n\nSHA-256 del informe: ${state.hash}`);
    flash($("copyBtn"), "COPIADO");
  } catch { showError("No se pudo copiar el texto."); }
}

async function exportFile(kind) {
  if (!state.model) return;
  let blob;
  if (kind === "txt") blob = new Blob([`${state.text}\n\nSHA-256 del informe (integridad): ${state.hash}\n`], { type: "text/plain;charset=utf-8" });
  if (kind === "json") {
    const payload = {
      herramienta: "RASTRO DOMAIN", version: VERSION, host: state.host, dominio_registrable: state.registrable, entrada_original: state.input,
      expediente: state.caseRef || null, fecha_hecho_utc: state.eventTime || null, fecha_hecho_zona: state.eventTz || null,
      consulta_utc: state.time, zona_navegador: localTz(), ip_principal: state.ip || null, sha256_informe: state.hash,
      fuentes: state.model.sources, respuestas_originales: state.data, informe_texto: state.text
    };
    blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  }
  if (kind === "html") blob = new Blob([buildHtmlReport()], { type: "text/html;charset=utf-8" });
  download(blob, baseName(kind));
  const h = await sha256Hex(new Uint8Array(await blob.arrayBuffer()));
  addExportToHistory(kind.toUpperCase(), h);
  flash($(`${kind}Btn`), "GUARDADO");
}

function buildHtmlReport() {
  const m = state.model;
  const sec = m.sections.map((s) => `<h2>${esc(s.title)}</h2><table>${s.rows.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(String(v))}</td></tr>`).join("")}</table>`).join("");
  const flags = m.flags.length ? `<h2>ALERTAS</h2>${m.flags.map((f) => `<p class="f ${f.level}"><b>${f.level.toUpperCase()}</b> ${esc(f.text)}</p>`).join("")}` : "";
  const src = `<h2>FUENTES CONSULTADAS</h2><table>${m.sources.map((s) => `<tr><th>${esc(s.name)}</th><td>${esc(s.desc)} · ${s.skipped ? "omitida" : s.ok ? "obtenida" : "fallo"}${s.ms ? ` · ${s.ms} ms` : ""}${s.error ? ` · ${esc(s.error)}` : ""}<br><small>${esc(s.url || "")}</small></td></tr>`).join("")}</table>`;
  return `<!doctype html><html lang="es"><head><meta charset="utf-8"><title>RASTRO DOMAIN · ${esc(m.host)}</title><style>
body{font:14px/1.5 "Segoe UI",Arial,sans-serif;max-width:860px;margin:30px auto;color:#172033;padding:0 18px}
header{background:#002141;color:#fff;padding:18px 22px;border-bottom:5px solid #18e0f0}
header h1{margin:0;font-size:26px;letter-spacing:1px}header h1 b{color:#fc7408}header p{margin:4px 0 0;color:#18e0f0;font-size:11px;letter-spacing:1.2px;font-weight:700}
h2{font-size:13px;letter-spacing:1px;color:#002141;border-left:4px solid #0097b2;padding-left:9px;margin:26px 0 8px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;vertical-align:top;padding:6px 9px;border-bottom:1px solid #e3e8ef}
th{width:28%;font-size:11px;text-transform:uppercase;color:#5b6678;background:#f6f8fb}td{overflow-wrap:anywhere}
.f{padding:7px 10px;border-left:4px solid;margin:5px 0}.alta{background:#fdecea;border-color:#b42318}.media{background:#fff3dc;border-color:#8a5300}.info{background:#e8f1fb;border-color:#0b5394}
li{margin:4px 0}.hash{font-family:Consolas,monospace;font-size:12px;background:#f0f4fb;padding:10px;word-break:break-all}small{color:#5b6678}
</style></head><body><header><h1>RASTRO <b>DOMAIN</b></h1><p>INFORME DE APOYO A LA INVESTIGACIÓN · v${esc(m.version)}</p></header>
${sec}${flags}<h2>VALORACIÓN OPERATIVA (ORIENTATIVA)</h2><ul>${m.items.map((t) => `<li>${richHtml(t)}</li>`).join("")}</ul>${src}
<h2>INTEGRIDAD</h2><p class="hash">SHA-256 del informe: ${esc(state.hash)}</p>
<p><small>${esc(LIMITS)} Generado con RASTRO DOMAIN el ${esc(fmtLocal(new Date().toISOString()))}. Creado por S3GAD3.</small></p></body></html>`;
}

// ---------------------------------------------------------------- captura atestado
function captureModel() {
  const m = state.model;
  return {
    ...m,
    brand: {
      product: "DOMAIN", accent: "#fc7408", navy: "#002141", subtitle: "ANÁLISIS DE DOMINIO",
      targetLabel: "DOMINIO INVESTIGADO", target: m.isIdn ? `${m.host}` : m.host,
      targetSub: m.isIdn ? `${m.unicode} · ${m.kindTxt}` : m.kindTxt,
      monoKeys: /^(Dominio registrable|Forma visible|A$|AAAA|CNAME|NS|SOA|MX|IP principal|PTR|Prefijo|Rango|WHOIS)/,
      hideKeys: /^(Host investigado|Expediente)/,
      limits: LIMITS
    }
  };
}

function captureOpts() {
  return {
    format: document.querySelector('input[name="capFormat"]:checked')?.value || "ficha",
    width: document.querySelector('input[name="capWidth"]:checked')?.value || "completo",
    assessment: $("capAssessment").checked, sources: $("capSources").checked, abuse: $("capAbuse").checked
  };
}

function invalidateCapture() {
  if (captureCache.url) URL.revokeObjectURL(captureCache.url);
  captureCache = { key: "", canvas: null, url: "" };
}

async function getCapture() {
  const opts = captureOpts();
  const key = JSON.stringify(opts) + state.hash;
  if (captureCache.key === key && captureCache.canvas) return captureCache.canvas;
  const canvas = opts.format === "ficha" ? await renderCard(cardSpec()) : await renderCapture(captureModel(), state.hash, opts);
  invalidateCapture();
  captureCache = { key, canvas, url: "" };
  return canvas;
}

async function openCapture() {
  if (!state.model) return;
  $("captureModal").hidden = false;
  await refreshPreview();
}
function closeCapture() { $("captureModal").hidden = true; }

async function refreshPreview() {
  try {
    $("longOpts").hidden = captureOpts().format === "ficha";
    const canvas = await getCapture();
    if (!captureCache.url) captureCache.url = URL.createObjectURL(await canvasToBlob(canvas));
    $("capturePreview").src = captureCache.url;
    const w = canvas.dataset.logicalWidth, h = canvas.dataset.logicalHeight;
    setCaptureStatus(canvas.dataset.cmWidth
      ? `Ficha resumen de ${canvas.dataset.cmWidth} × ${(canvas.dataset.cmWidth * h / w).toFixed(1).replace(".", ",")} cm (menos de ¼ de folio A4). El PNG descargado se inserta directamente a ese tamaño.`
      : `Informe completo de ${canvas.width}×${canvas.height} px (proporción 1:${(h / w).toFixed(1)}). Pégalo a ancho de página.`);
  } catch (err) { setCaptureStatus(`No se pudo generar la captura: ${esc(err.message)}`, "err"); }
}

function setCaptureStatus(html, cls = "") {
  $("captureStatus").className = `capture-status ${cls}`;
  $("captureStatus").innerHTML = html;
}

async function copyImage() {
  try {
    const blobPromise = getCapture().then((c) => canvasToBlob(c));
    await navigator.clipboard.write([new ClipboardItem({ "image/png": blobPromise })]);
    const hash = await sha256Hex(new Uint8Array(await (await blobPromise).arrayBuffer()));
    addExportToHistory("PNG (portapapeles)", hash);
    setCaptureStatus(`Imagen copiada. Pégala con Ctrl+V en el informe. SHA-256 de la imagen: <code>${hash}</code>`, "ok");
    flash($("copyImgBtn"), "COPIADA");
  } catch (err) {
    setCaptureStatus(`El navegador no permitió copiar la imagen (${esc(err.message)}). Usa «Descargar PNG».`, "err");
  }
}

async function exportCapture(kind) {
  const btn = $(`${kind}Btn`);
  btn.disabled = true;
  try {
    const canvas = await getCapture();
    const card = !!canvas.dataset.cmWidth;
    const blob = kind === "png"
      ? (card ? await pngWithPhysicalWidth(await canvasToBlob(canvas), canvas.width, Number(canvas.dataset.cmWidth)) : await canvasToBlob(canvas))
      : await canvasToPdf(canvas, {
        pageWidthPt: card ? Number(canvas.dataset.cmWidth) / 2.54 * 72 : undefined,
        author: "RASTRO DOMAIN",
        logicalWidth: Number(canvas.dataset.logicalWidth),
        title: `RASTRO DOMAIN · ${state.host}${state.caseRef ? ` · ${state.caseRef}` : ""}`,
        subject: `Informe de dominio ${state.host} · consulta ${fmtUtc(state.time)} · SHA-256 informe ${state.hash}`,
        keywords: [state.host, state.registrable, state.ip, state.caseRef, "RASTRO DOMAIN"].filter(Boolean).join(", "),
        text: `${state.text}\n\nSHA-256 del informe: ${state.hash}`
      });
    download(blob, baseName(kind, card ? "_ficha" : captureOpts().width === "estrecho" ? "_estrecho" : ""));
    const hash = await sha256Hex(new Uint8Array(await blob.arrayBuffer()));
    addExportToHistory(kind.toUpperCase(), hash);
    setCaptureStatus(`${kind.toUpperCase()} guardado (${Math.round(blob.size / 1024)} KB). SHA-256 del archivo: <code>${hash}</code> — anótalo en la documentación del caso si necesitas acreditar su integridad.`, "ok");
  } catch (err) {
    setCaptureStatus(`No se pudo generar el ${kind.toUpperCase()}: ${esc(err.message)}`, "err");
  } finally { btn.disabled = false; }
}

// Ficha resumen: solo lo esencial para incorporar al atestado.
function cardSpec() {
  const m = state.model;
  const age = m.created ? `${m.created.slice(0, 10)} (${m.ageDays < 1 ? "hoy" : m.ageDays < 31 ? `${m.ageDays} días` : m.ageDays < 365 ? `${Math.floor(m.ageDays / 30.44)} meses` : `${Math.floor(m.ageDays / 365.25)} años`})` : "No publicada";
  const host = m.cdn ? `${m.cdn} (CDN: oculta el origen)` : m.hostIsp;
  const country = m.hostLoc ? m.hostLoc.split(", ").pop() : "";
  const fields = [
    ["Registrador", m.registrar || (m.sources.find((s) => s.key === "rdap")?.error?.includes("RDAP") ? "TLD sin RDAP" : "No disponible")],
    ["Fecha de alta", age, m.ageDays !== null && m.ageDays < 30 ? "alta" : m.ageDays !== null && m.ageDays < 180 ? "media" : ""],
    ["Expiración", m.expires ? `${m.expires.slice(0, 10)}${m.expDays < 0 ? " (vencido)" : ""}` : "", m.expDays !== null && m.expDays < 30 ? "media" : ""],
    ["Titular", m.registrant || "Oculto por privacidad"],
    ["IP del servidor", m.ip ? `${m.ip}${m.aIps.length + m.aaaaIps.length > 1 ? ` (+${m.aIps.length + m.aaaaIps.length - 1})` : ""}` : "Sin IP resuelta"],
    ["Empresa que aloja", host || "No disponible", m.cdn ? "media" : ""],
    ["País del servidor", country],
    ["Servidores DNS", m.nsProvider.join(", ") || m.ns[0] || ""],
    ["Correo (MX)", m.mxProvider.join(", ") || m.mx[0]?.host || "Sin MX"]
  ];
  const TAGS = [[/NXDOMAIN/, "NXDOMAIN", "alta"], [/SUSPENDIDO/, "Suspendido", "alta"], [/borrado/, "En borrado", "alta"], [/Registrado hace solo/, "Recién registrado", "alta"],
    [/expiración superada/, "Caducado", "alta"], [/homógrafo/, "Homógrafo IDN", "alta"], [/Alojado en ([^:]+):/, (mt) => `Plataforma: ${mt[1]}`, "media"],
    [/marca\(s\) conocida\(s\)[^:]*: (.+)\./, (mt) => `Marca: ${mt[1]}`, "media"], [/Términos habituales en phishing/, "Términos de phishing", "media"],
    [/CDN \/ proxy inverso/, "CDN / proxy inverso", "media"], [/Dominio reciente/, "Dominio reciente", "media"], [/Expira en/, "Expira pronto", "media"],
    [/IP no pública/, "IP no pública", "media"], [/sinkhole/, "Sinkhole", "media"], [/no publica RDAP/, "TLD sin RDAP", "media"], [/Nombre internacionalizado/, "IDN", "media"],
    [/aparcado/, "Aparcado", "info"], [/re-registro/, "Posible re-registro", "info"], [/^Subdominio/, "Subdominio", "info"]];
  const tags = [];
  for (const f of m.flags) {
    for (const [re, label, level] of TAGS) {
      const mt = f.text.match(re);
      if (!mt) continue;
      const t = typeof label === "function" ? label(mt) : label;
      if (!tags.some(([x]) => x === t)) tags.push([t, level]);
      break;
    }
  }
  const names = [];
  for (const s of m.sources.filter((x) => x.ok)) {
    const n = s.key.startsWith("dns") || s.key === "ptr" ? `DoH ${s.via || "Google"}` : s.name;
    if (!names.includes(n)) names.push(n);
  }
  return {
    product: "DOMAIN", accent: "#fc7408", navy: "#002141", version: m.version,
    targetLabel: m.host !== m.registrable ? `HOST INVESTIGADO (DOMINIO: ${m.registrable})` : "DOMINIO INVESTIGADO",
    target: m.isIdn ? `${m.host} (${m.unicode})` : m.host, targetSub: m.kindTxt,
    caseRef: m.caseRef, eventTime: m.eventTime, eventTz: m.eventTz, time: m.time,
    fields, tags, sources: names.join(", ") || "Ninguna fuente respondió", okCount: m.okCount, total: m.sources.length, hash: state.hash
  };
}

// ---------------------------------------------------------------- utilidades UI
function reset() {
  controller?.abort();
  $("results").hidden = true; $("loading").hidden = true; $("domainInput").value = ""; hideError();
  $("domainInput").focus();
  renderRecent();
}
function setText(id, text) { const el = $(id); el.textContent = text; el.title = text; }
function showError(message) { $("errorBox").textContent = message; $("errorBox").hidden = false; }
function hideError() { $("errorBox").hidden = true; $("errorBox").textContent = ""; }
function flash(button, text) {
  const before = button.dataset.label || button.textContent;
  button.dataset.label = before;
  button.textContent = text;
  clearTimeout(button._t);
  button._t = setTimeout(() => { button.textContent = before; }, 1300);
}
