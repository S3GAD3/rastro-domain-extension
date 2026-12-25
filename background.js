// Service worker MV3.
// - Menú contextual «RASTRO DOMAIN: analizar» sobre texto seleccionado
//   (dominio, URL, remitente de un correo...).
// - Precarga semanal de los bootstrap RDAP de IANA (dominios e IP), para que
//   la primera consulta vaya directa al registro correcto.
// No envía ningún dominio investigado: el análisis ocurre siempre en el popup.

import { rdapDomainBase, rdapIpBase } from "./lib/sources.js";

const MENU_ID = "rastro-domain-analyze";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: MENU_ID, title: 'RASTRO DOMAIN: analizar "%s"', contexts: ["selection", "link"] });
  warmBootstrap();
});
chrome.runtime.onStartup.addListener(warmBootstrap);

function warmBootstrap() {
  rdapDomainBase("example.com").catch(() => {});
  rdapIpBase("192.0.2.1").catch(() => {});
  rdapIpBase("2001:db8::1").catch(() => {});
}

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId !== MENU_ID) return;
  const selection = String(info.selectionText || info.linkUrl || "").trim().slice(0, 500);
  if (!selection) return;
  await chrome.storage.local.set({ pendingQuery: selection });
  if (chrome.action?.openPopup) {
    try { await chrome.action.openPopup(); return; } catch { /* sin permiso para abrirlo automáticamente */ }
  }
  chrome.action.setBadgeText({ text: "1" });
  chrome.action.setBadgeBackgroundColor({ color: "#fc7408" });
});
