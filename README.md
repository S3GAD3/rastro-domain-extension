# RASTRO DOMAIN

![RASTRO DOMAIN](assets/rastro-logo.png)

Extensión de navegador del **Kit RASTRO** (hermana de RASTRO IP) para investigar un dominio, URL o dirección de correo en una sola consulta: registro, registrador, DNS, alojamiento, certificados, histórico e indicadores de phishing, con una **captura alargada lista para pegar en un atestado**.

## Funciones

**Entrada**: dominio, URL, correo (también «Nombre <a@b.com>»), texto libre o formas desactivadas (`ejemplo[.]com`, `hxxps://`). Clic derecho → «RASTRO DOMAIN: analizar» sobre selecciones y enlaces. Atajo `Alt+Shift+D`. Expediente y **fecha/hora del hecho**.

**Fuentes automáticas (sin claves API, en paralelo)**

| Fuente | Aporta |
|---|---|
| RDAP del registro (bootstrap IANA) | Registrador, fechas, estado, DNSSEC |
| RDAP del registrador | Contacto de abuso del registrador, titular (si es visible), WHOIS |
| DNS-over-HTTPS (Google, respaldo Cloudflare) | A, AAAA, CNAME, NS, SOA, MX, TXT/SPF, DMARC, PTR |
| crt.sh | Certificados emitidos, subdominios, primer certificado |
| Wayback Machine | Primera y última captura archivada |
| IPWhois · ipapi.is · RIPEstat · RDAP IP | Empresa que aloja, ASN, prefijo, ubicación, centro de datos, abuso del alojamiento |

**Análisis**: alertas por niveles (dominio recién registrado, suspendido o caducado, marcas y términos de phishing, homógrafos IDN, plataformas gratuitas, túneles y DNS dinámico, CDN que oculta el origen, aparcado, sinkhole, re-registro...). Valoración operativa con los requerimientos al registrador y al alojamiento/CDN, incluyendo la fecha del hecho. Pivotes agrupados con «abrir grupo».

**Exportación**: **ficha resumen para atestado** (por defecto; 16 × 6,1 cm, menos de ¼ de folio A4: dominio, registrador, alta, expiración, titular, IP y empresa que aloja, país, DNS, correo, indicadores, fuentes y SHA-256; el PNG se inserta directamente a 16 cm) o **informe completo alargado**; (copiar imagen, PNG o PDF de página única alargada con texto buscable; ancho completo o estrecho), TXT, HTML, JSON con las respuestas originales y copia de texto. SHA-256 del informe y de cada archivo exportado, registrado en el historial (exportable a CSV).

## Instalación en Chrome o Edge

1. Descomprime el ZIP.
2. Abre `chrome://extensions` o `edge://extensions` y activa **Modo de desarrollador**.
3. **Cargar descomprimida** → carpeta `RASTRO-DOMAIN-v0.3.1`. Requiere Chrome/Edge 116+.

Si actualizas desde la 0.2.0, elimina la anterior o pulsa «Actualizar»: hay permisos nuevos para las fuentes añadidas.

## Uso para un atestado

1. Introduce dominio/URL/correo, expediente y fecha/hora del hecho. **ANALIZAR**.
2. Revisa alertas y pestañas; si algo falló, **Fuentes → Reintentar fallos**.
3. **CAPTURA PARA ATESTADO** → **COPIAR IMAGEN** (Ctrl+V en el documento) o **DESCARGAR PNG/PDF**.
4. Anota en la diligencia el SHA-256 del archivo si necesitas acreditar su integridad.

## Permisos

| Permiso | Motivo |
|---|---|
| `storage` | Último dominio, expediente, historial y caché de bootstrap RDAP. |
| `clipboardRead` / `clipboardWrite` | «Pegar» y copia de la captura/texto. |
| `contextMenus` | Menú «Analizar» sobre selecciones y enlaces. |
| `host_permissions` | Solo las fuentes de la tabla, IANA, rdap.org y los RDAP de registros y RIR principales. Los RDAP de registradores se consultan con CORS estándar. |

## Advertencias operativas

El WHOIS/RDAP puede estar oculto por privacidad y algunos ccTLD (como **.es**) no publican RDAP: en ese caso usa el pivote al WHOIS de Red.es. Una IP resuelta no identifica a una persona: puede ser hosting compartido, CDN, VPN o proxy. Los indicadores de phishing son orientativos y deben contrastarse. crt.sh puede ser lento o no responder con dominios muy grandes. El historial y los hashes no sustituyen la cadena de custodia formal. Respeta las condiciones de uso de cada fuente.

## Privacidad

Sin servidor propio ni telemetría. El dominio y la IP del servidor se envían directamente a las fuentes indicadas, sin cookies. Las IP no públicas no se envían. Historial en `chrome.storage.local`, borrable desde la pestaña Historial.

## Estructura

```
manifest.json  background.js  popup.html  popup.css  popup.js
lib/domain.js    extracción, dominio registrable, plataformas, IDN, léxico
lib/ip.js        utilidades IP (compartidas con RASTRO IP)
lib/sources.js   consultas paralelas, DoH con respaldo, bootstrap RDAP
lib/model.js     modelo, alertas, valoración y texto canónico
lib/pivots.js    pivotes externos
lib/capture.js   ficha alargada en canvas
lib/pdf.js       PDF mínimo sin dependencias
assets/ icons/ fonts/
```

JavaScript plano, sin build ni dependencias. Tipografías bajo SIL OFL 1.1.

## Licencia

MIT. Consulta [LICENSE](LICENSE).

---

Creado por **S3GAD3**. Ver [CHANGELOG.md](CHANGELOG.md).
