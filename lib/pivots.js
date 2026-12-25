// Pivotes a fuentes externas. Solo se abren cuando el investigador lo decide.
// manual: true → la plataforma no admite el dominio en la URL (hay que pegarlo).

export function buildPivots(m) {
  const d = encodeURIComponent(m.host);
  const r = encodeURIComponent(m.registrable);
  const tld = m.registrable.split(".").pop();
  const ip = m.ip ? encodeURIComponent(m.ip) : "";
  const groups = [
    { title: "REGISTRO / WHOIS", items: [
      ["ICANN Lookup", "RDAP oficial de ICANN", `https://lookup.icann.org/en/lookup?name=${r}`],
      ["who.is", "WHOIS agregado", `https://who.is/whois/${r}`],
      ["DomainTools", "WHOIS e histórico (registro)", `https://whois.domaintools.com/${r}`],
      ...(tld === "es" ? [["Dominios .es (Red.es)", "WHOIS oficial del registro .es", "https://www.dominios.es/es/whois", true]] : []),
      ["Whoxy", "Histórico WHOIS y búsqueda inversa", `https://www.whoxy.com/${r}`]
    ] },
    { title: "HISTÓRICO, CERTIFICADOS Y SUBDOMINIOS", items: [
      ["crt.sh", "Certificados TLS y subdominios", `https://crt.sh/?q=${encodeURIComponent(`%.${m.registrable}`)}`],
      ["Wayback Machine", "Capturas históricas del sitio", `https://web.archive.org/web/*/${d}*`],
      ["archive.today", "Capturas archivadas", `https://archive.ph/${d}`],
      ["SecurityTrails", "Histórico DNS y subdominios", `https://securitytrails.com/domain/${r}/history/a`],
      ["ViewDNS IP History", "IPs que ha tenido el dominio", `https://viewdns.info/iphistory/?domain=${r}`],
      ["DNSDumpster", "Mapa DNS e infraestructura", "https://dnsdumpster.com/", true]
    ] },
    { title: "REPUTACIÓN Y AMENAZAS", items: [
      ["VirusTotal", "Detecciones, relaciones y pasivo DNS", `https://www.virustotal.com/gui/domain/${d}`],
      ["URLScan", "Análisis y capturas de pantalla", `https://urlscan.io/search/#domain:${d}`],
      ["Google Safe Browsing", "Estado de seguridad del sitio", `https://transparencyreport.google.com/safe-browsing/search?url=${d}`],
      ["AlienVault OTX", "Pulsos e indicadores", `https://otx.alienvault.com/indicator/domain/${r}`],
      ["ThreatFox", "IOC de malware (abuse.ch)", `https://threatfox.abuse.ch/browse.php?search=ioc%3A${d}`],
      ["URLhaus", "URLs de distribución de malware", `https://urlhaus.abuse.ch/browse.php?search=${d}`],
      ["Spamhaus", "Listas de bloqueo de dominios", `https://check.spamhaus.org/results/?query=${r}`]
    ] },
    { title: "DNS, CORREO Y CONTENIDO", items: [
      ["MXToolbox", "DNS, correo y listas negras", `https://mxtoolbox.com/SuperTool.aspx?action=mx%3a${r}&run=toolpage`],
      ["DNSViz", "Cadena DNSSEC", `https://dnsviz.net/d/${r}/dnssec/`],
      ["Google site:", "Contenido indexado", `https://www.google.com/search?q=site%3A${d}`],
      ["Bing site:", "Contenido indexado", `https://www.bing.com/search?q=site%3A${d}`],
      ...m.tokens.slice(0, 2).map((t) => [`Token «${t.split(/[=:]/)[0].slice(0, 22)}»`, "Buscar el token en otros dominios", `https://www.google.com/search?q=%22${encodeURIComponent(t.split(/[=:]/).slice(1).join("=").slice(0, 80))}%22`])
    ] },
    ...(ip ? [{ title: `SERVIDOR ${m.ip}`, items: [
      ["ViewDNS Reverse IP", "Otros dominios en el mismo servidor", `https://viewdns.info/reverseip/?host=${ip}&t=1`],
      ["Shodan", "Puertos y servicios expuestos", `https://www.shodan.io/host/${ip}`],
      ["Censys", "Servicios y certificados", `https://platform.censys.io/hosts/${ip}`],
      ["VirusTotal (IP)", "Reputación del servidor", `https://www.virustotal.com/gui/ip-address/${ip}`],
      ["AbuseIPDB", "Denuncias de abuso del servidor", `https://www.abuseipdb.com/check/${ip}`],
      ["BGP HE", "Prefijo y ASN del servidor", `https://bgp.he.net/ip/${ip}`]
    ] }] : [])
  ];
  return groups.map((g) => ({ ...g, items: g.items.map(([name, desc, url, manual]) => ({ name, desc, url, manual: !!manual })) }));
}
