# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/).

## [0.3.2]

- Textos de interfaz e informes con lenguaje neutro de investigación en fuentes abiertas.

## [0.3.1]

### Añadido
- **Ficha resumen para atestado** (formato por defecto de «Captura para atestado»): tarjeta apaisada de 16 × 6,1 cm, menos de un cuarto de folio A4, con dominio, expediente, fecha del hecho, registrador, fecha de alta y antigüedad, expiración, titular, IP del servidor, empresa que aloja (indicando CDN), país del servidor, DNS, correo, indicadores, fuentes y SHA-256.
- El PNG de la ficha lleva resolución física: al insertarlo desde archivo en Word/Writer aparece directamente a 16 cm de ancho. El PDF de la ficha tiene ese mismo tamaño de página.

### Cambiado
- El informe completo alargado pasa a ser una opción secundaria del mismo diálogo.

## [0.3.0]

### Añadido
- **Captura para atestado**: ficha alargada de una sola columna (logo, dominio, expediente, fecha del hecho, alertas, registro, DNS, alojamiento, histórico, valoración, fuentes y SHA-256) exportable como **PNG**, **PDF** (página única alargada, imagen sin pérdida y capa de texto buscable) o **copiada al portapapeles**. Dos anchos. Sin librerías externas.
- SHA-256 de cada archivo exportado, mostrado al exportar y guardado en el historial (exportable a CSV).
- Campo **fecha y hora del hecho**, incluido en el informe y en la recomendación de requerimientos.
- **RDAP del registrador** (registros «thin» como .com/.net): contacto de abuso del registrador (correo y teléfono), titular cuando es visible y WHOIS del registrador.
- Nuevas fuentes: **CNAME, SOA y DMARC**, **crt.sh** (certificados, subdominios y fecha del primer certificado), **Wayback Machine** (primera y última captura), **ipapi.is** (centro de datos/VPN/proxy del servidor), **RIPEstat prefix-overview** (titular del ASN), **PTR** del servidor y **Cloudflare DoH** como respaldo de Google.
- **Indicadores de phishing**: dominio recién registrado, marcas conocidas y términos sensibles en el nombre, IDN/homógrafos con mezcla de alfabetos (con forma unicode visible), plataformas de alojamiento gratuito, túneles y DNS dinámico (GitHub Pages, Netlify, ngrok, DuckDNS...), CDN que oculta el origen (Cloudflare, Akamai...), dominios suspendidos, caducados o en borrado, aparcados, sinkhole, posible re-registro (capturas anteriores al alta) y TLD de alto abuso.
- Tokens de verificación en TXT (Google, Microsoft, Facebook...) como pivote para vincular dominios del mismo responsable.
- Estados EPP traducidos al español.
- Pestaña **Histórico** con subdominios observados en certificados.
- Pivotes agrupados con «abrir grupo»: ICANN Lookup, Whoxy, WHOIS de Red.es (.es), archive.today, ViewDNS (histórico de IP y reverse IP), DNSDumpster, Google Safe Browsing, OTX, ThreatFox, URLhaus, DNSViz, Bing, búsqueda de tokens y pivotes del servidor (Shodan, Censys, BGP HE...).
- Extracción mejorada: cabeceras de correo «Nombre <a@b.com>», formas desactivadas (ejemplo[.]com, hxxps://), dominios unicode y dominio dentro de texto libre. Menú contextual también sobre enlaces.
- Atajo de teclado `Alt+Shift+D`.
- Exportación **JSON** con las respuestas originales de cada fuente.
- Logotipo RASTRO DOMAIN integrado en cabecera, iconos e informes; tipografías embebidas (sin CDN).

### Cambiado
- **Todo en paralelo**: el análisis del servidor arranca en cuanto llega el registro A, sin esperar al RDAP ni al resto del DNS. El RDAP va directo al registro del TLD mediante el bootstrap oficial de IANA (cacheado 7 días, precargado por el service worker); rdap.org queda como respaldo.
- NS y SOA se consultan sobre el dominio registrable (un subdominio rara vez los tiene).
- Lista ampliada de sufijos públicos (gob.es, com.mx, co.uk, com.ar...).
- Las IP no públicas en el registro A no se envían a terceros.
- Barra de progreso, cancelación y reintento solo de las fuentes fallidas.
- Código dividido en módulos ES (`lib/`) con un único modelo de datos para interfaz y exportaciones.

### Corregido
- La impresión a PDF anterior no funcionaba (`onclick` en línea bloqueado por la CSP).
- El contacto de abuso del registrador no se mostraba.
- Detección heurística de hosting por palabra completa (evita falsos positivos como «server»).

## [0.2.0]

- Reconocimiento de subdominios y direcciones de correo, historial local, hash SHA-256, menú contextual, proveedores DNS/correo detectados.

## [0.1.0]

- Versión inicial: WHOIS/RDAP, DNS (A, AAAA, NS, MX, TXT), empresa que aloja el servidor, pivotes y exportación TXT/HTML.
