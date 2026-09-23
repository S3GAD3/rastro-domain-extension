# RASTRO DOMAIN

Extensión de navegador del **Kit RASTRO** (hermana de [RASTRO IP](../../)) para investigar un **nombre de dominio** en una única consulta: quién lo registró, dónde apunta su DNS y qué empresa aloja el servidor detrás. Pensada para trabajo de campo en ciberdelincuencia: phishing, fraude, extorsión, venta de datos, infraestructura de C2, etc.

![Pestaña Resumen de RASTRO DOMAIN](screenshots/01-resumen.png)

## Por qué existe

Cuando un dominio aparece en una investigación (un correo de phishing, una web fraudulenta, un anuncio de venta de datos, el remitente de una extorsión), las primeras preguntas suelen ser siempre las mismas:

1. **¿Quién lo registró y cuándo?** — el registrador, la fecha de alta y de expiración dicen mucho: un dominio con pocos días de vida es un indicador clásico (no una prueba) de infraestructura de usar y tirar.
2. **¿A qué servidor apunta y quién lo aloja?** — la IP resuelta y su ISP/ASN permiten saber si hay que dirigir una solicitud a un hosting concreto, a un proveedor de nube pública o a un CDN, mucho antes de tramitar un oficio.
3. **¿Qué más cuelga de ahí?** — servidores de nombre, correo (MX) y registros TXT (SPF) dan pistas sobre qué otros servicios usa el mismo actor.

Normalmente esto exige abrir cinco o seis pestañas (WHOIS, DNS, IPinfo, RIPE, VirusTotal…) y copiar datos a mano a la nota del expediente. RASTRO DOMAIN hace esas consultas automáticamente, en paralelo, y deja el resultado listo para pegar en el atestado o exportar como prueba.

## Qué hace exactamente

- **Reconoce el objetivo** a partir de un dominio suelto, una URL completa, una dirección de correo electrónico (se queda con el dominio del remitente, útil en phishing) o texto copiado de un log; también funciona por clic derecho → *"RASTRO DOMAIN: analizar"* sobre cualquier selección de una página.
- **Distingue el host investigado del dominio registrable.** Si analizas `login.soporte-banco-ejemplo.com`, el DNS se resuelve sobre ese host exacto (el que de verdad se usó en el ataque), pero el WHOIS/RDAP se consulta sobre `soporte-banco-ejemplo.com` (el objeto que realmente existe en el registro) — y el informe avisa de esa diferencia, porque un subdominio de phishing puede colgar de un dominio legítimo comprometido.
- **WHOIS/RDAP del dominio**: registrador, ID IANA, fechas de creación/actualización/expiración, estado del dominio, entidades del registro (registrante, administrativo, técnico, abuso) cuando el registrador las publica.
- **DNS del host**: registros A, AAAA, NS, MX y TXT, resueltos vía DNS-over-HTTPS (Google), en paralelo.
- **Empresa/ISP que aloja el servidor**: a partir de la IP resuelta, geolocalización aproximada, ISP/organización, ASN, prefijo anunciado y el registro RDAP del rango — la misma cadena de evidencia que usa RASTRO IP, reutilizada aquí para responder "¿quién aloja esto?".
- **Detección heurística de proveedores** habituales de DNS y correo a partir del nombre de los servidores (Cloudflare, Google, Microsoft 365, OVH, IONOS, GoDaddy, etc.) y aviso cuando el hosting coincide con nube pública/VPN/proxy/CDN — para no atribuir el dominio a un alojamiento dedicado sin más contraste.
- **Valoración operativa** con lectura orientativa de los datos: antigüedad del dominio, vencimiento próximo, ausencia de datos de titular (privacidad del registrador vs. ocultación), estado DNSSEC.
- **Campo de expediente/referencia**, **historial local** de consultas y **hash SHA-256** del informe generado en el propio navegador, para poder acreditar después que un informe exportado no se ha modificado.
- **Pivotes** a ICANN Lookup, who.is, DomainTools, crt.sh, VirusTotal, URLScan, Wayback Machine, MXToolbox, SecurityTrails, Spamhaus DBL, Google y, si hay IP resuelta, VirusTotal/AbuseIPDB/Shodan sobre el servidor.
- **Trazabilidad de fuentes** (qué se consultó, cuánto tardó, si falló y por qué) y **exportación** a TXT, HTML o impresión/PDF.

No requiere claves API ni backend propio: todo corre en el navegador y las consultas van directas a cada fuente pública.

## Capturas

| Resumen | Registro / WHOIS | Servidores y DNS |
|---|---|---|
| ![Resumen](screenshots/01-resumen.png) | ![Registro / WHOIS](screenshots/02-registro-whois.png) | ![Servidores y DNS](screenshots/03-servidores-dns.png) |

*Capturas generadas con datos de ejemplo (`soporte-verifica-cuenta.com`) para ilustrar el formato del informe; no corresponden a una investigación real.*

## Fuentes consultadas

| Fuente | Para qué |
|---|---|
| [RDAP](https://rdap.org/) (agregador que redirige al registro autoritativo de cada TLD) | WHOIS estructurado del dominio: registrador, fechas, estado, entidades |
| [Google Public DNS (DoH)](https://developers.google.com/speed/public-dns/docs/doh) | Registros A, AAAA, NS, MX, TXT |
| [IPWhois](https://ipwho.is/) | Geolocalización aproximada del servidor |
| [RIPEstat](https://stat.ripe.net/) | Prefijo, ASN y contacto de abuso del servidor |
| RDAP regional (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC) | Registro del rango IP donde está el servidor |

Los pivotes externos (VirusTotal, Shodan, crt.sh, etc.) **no se consultan automáticamente**: solo se abren cuando el investigador pulsa sobre ellos.

## Instalación en Chrome o Edge

1. Descarga y descomprime el ZIP (o clona el repositorio).
2. Abre `chrome://extensions` en Chrome o `edge://extensions` en Edge.
3. Activa **Modo de desarrollador**.
4. Pulsa **Cargar descomprimida**.
5. Selecciona la carpeta `RASTRO-DOMAIN-v0.2.0` (la que contiene `manifest.json`).
6. Fija **RASTRO DOMAIN** en la barra del navegador.

## Uso

1. Abre la extensión, pega un dominio/URL/correo, o selecciona texto en cualquier página y usa el menú contextual.
2. Introduce opcionalmente el expediente/referencia del caso — se adjunta al informe y al historial.
3. Revisa las pestañas **Resumen**, **Registro / WHOIS**, **Servidores y DNS**, **Pivotes OSINT**, **Fuentes** e **Historial**.
4. Exporta el resultado (TXT, HTML o PDF vía impresión) para incorporarlo a la nota de investigación. El hash SHA-256 permite acreditar después que el archivo exportado no se modificó.

## Permisos y por qué se piden

| Permiso | Motivo |
|---|---|
| `storage` | Guardar el último dominio, el expediente y el historial local. Nada sale del navegador salvo hacia las fuentes OSINT consultadas. |
| `clipboardRead` | Botón "Pegar" para analizar un dominio copiado de otra herramienta. |
| `contextMenus` | Menú "Analizar" al seleccionar texto en cualquier página. |
| `host_permissions` | Limitado a las fuentes OSINT listadas arriba (`rdap.org`, Google DoH, IPWhois, RIPEstat y los 5 RDAP regionales). El registro RDAP autoritativo de algunos TLD puede residir en otro dominio al que `rdap.org` redirige; esa petición concreta depende de que el propio registro permita consultas entre orígenes (no todos lo hacen — ver Limitaciones). |

## Limitaciones conocidas (léelas antes de usarla en un caso real)

- **RDAP no es universal.** Algunos ccTLD (dominios nacionales) no publican RDAP o no permiten consultas entre orígenes desde el navegador. En esos casos el WHOIS queda incompleto y la pestaña "Fuentes" lo señala como fallo, no lo oculta.
- **El WHOIS puede estar oculto por privacidad.** Muchos registradores redactan los datos del titular por defecto o por normativa de protección de datos (GDPR y equivalentes). Que no aparezcan no es indicio de nada por sí solo.
- **El dominio registrable se calcula con una heurística acotada**, no con la Public Suffix List completa. Para la mayoría de TLD (.com, .net, .org, .io, .es…) es correcto; para sufijos poco habituales puede fallar, y el propio informe muestra tanto el host investigado como el dominio registrable calculado para que el analista lo revise.
- **Una IP no identifica a una persona.** El servidor puede estar en hosting compartido, VPN, proxy o detrás de un CDN — la extensión marca heurísticamente los casos más evidentes (Cloudflare, AWS, OVH…), pero esa marca tampoco es prueba concluyente.
- **El historial y el hash del informe son continuidad operativa**, no sustituyen la cadena de custodia formal que exija el procedimiento correspondiente.

Para una atribución sólida, solicita por separado al **registrador** los datos de abonado y al **proveedor de hosting** los registros de conexión, aportando siempre dominio o IP, fecha, hora exacta, zona horaria y, si procede, puerto de origen.

## Privacidad

No existe servidor propio de RASTRO DOMAIN ni telemetría. El dominio consultado se transmite directamente a las fuentes indicadas arriba para obtener el resultado. El último dominio, el expediente y el historial se conservan localmente en el navegador (`chrome.storage.local`) para dar continuidad al trabajo entre sesiones, y pueden borrarse en cualquier momento desde la pestaña Historial o desinstalando la extensión.

## Licencia

MIT. Consulta [LICENSE](LICENSE).

---

Creado por **S3GAD3**. Módulo hermano de RASTRO IP dentro del Kit RASTRO.
