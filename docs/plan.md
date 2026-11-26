# RustMail: plan del proyecto

## Contexto
Proyecto nuevo, libre y gratuito: una suite de correo al estilo de Zimbra o mailcow con el núcleo en Rust. Debe instalarse fácilmente, poder escalar, traer panel web y un webmail moderno, ofrecer GAL y funcionar con Outlook y otros clientes.

`/Users/duke/projects/rustmail` está vacío y no es un repositorio git. "RustMail" es un nombre provisional.

**Posicionamiento.** Stalwart (Rust, AGPL más licencia empresarial de pago) publicó su v1.0 el 26-oct-2026 y es muy sólido en protocolos. No conviene competir ahí el primer año. El hueco está en lo que nadie da gratis y completo:
- GAL real
- la mejor experiencia posible con Outlook
- webmail completo incluido
- instalación de un solo comando, al nivel de mox
- migraciones de esquema estables
- nada de versión de pago: sin open core, sin límites de usuarios y sin claves de licencia

## Decisiones cerradas
| Tema | Decisión |
|---|---|
| Base | Núcleo propio en Rust sobre crates publicados. No se copia código de Stalwart, aunque AGPL lo permita |
| Licencia | AGPL con DCO. Propuesta: `AGPL-3.0-or-later` |
| Público de la v1 | Pymes y organizaciones: un servidor, varios dominios, de decenas a miles de usuarios |
| Alcance de la v1 | Correo completo + GAL. Calendario, ActiveSync y el importador quedan para después |
| Frontend | React + MUI v9 + Vite, como SPA incrustadas en el binario. Node.js solo para desarrollo y build |
| Escalado | Obligatorio: la v1 ya cumple el contrato de escalado de la sección 3 |
| Idiomas | N idiomas en webmail y panel, incluido RTL |
| Interfaz | Tipo Outlook, moderna y completa, con diseño propio |
| Login | Local o SSO, con una sola capa de identidad |

**Aclaración sobre Material.** MUI v9 implementa Material Design 2. El aspecto Material 3 se consigue con un tema propio.

## 1. Arquitectura
Un solo binario Tokio ejecuta todos los roles: `smtp-in`, `submission`, `imap`, `pop3`, `http`, `ldap`, `queue`, `indexer` y `scheduler`. Cada rol es una opción de configuración, así que el multinodo usa el mismo binario.

Subcomandos: `quickstart`, `serve`, `doctor`, `dns`, `backup`, `restore`, `store migrate` y `admin recover`.

**Monorepo**
- `crates/`: workspace de Cargo
  - Base: `rm-core`, `rm-i18n`, `rm-bus`
  - Almacenamiento: `rm-store` (traits y suite de conformidad), `rm-store-sqlite`, `rm-store-postgres`, `rm-blob`, `rm-search`
  - Dominio: `rm-mail` (única API de mutación), `rm-directory`, `rm-identity`
  - Envoltorios de terceros: `rm-smtp-wire`, `rm-imap-wire`, `rm-mime`, `rm-mailauth`, `rm-sieve`. Ningún otro crate importa esas librerías, lo que aísla la dependencia de crates mantenidos por Stalwart
  - Protocolos: `rm-smtp`, `rm-queue`, `rm-filter`, `rm-imap`, `rm-pop3`, `rm-jmap`, `rm-ldap`, `rm-dav`, `rm-autoconfig`
  - Borde y operación: `rm-http`, `rm-admin-api`, `rm-acme`, `rm-ops`, binario `rustmail`
- `apps/webmail`, `apps/admin`
- `packages/{ui,jmap-client,api-types,i18n}`
- `locales/`, `e2e/`, `interop/`, `deploy/`, `docs/`

**Tecnología clave**
- Rust 1.98 o superior, fijado en `rust-toolchain.toml` (el 1.87 instalado no compila este stack)
- `sqlx` con un crate por backend, sin `sqlx::Any`
- `tantivy` para búsqueda, detrás de un trait
- `aws-lc-rs` como pila criptográfica
- `imap-codec` y `imap-types` con versión exacta en un fork propio, sin `imap-next` y con bucle de sesión propio
- `smtp-proto =0.2.5` detrás de envoltorio
- `sieve-rs 0.7.3`; asumimos sus correcciones porque el repositorio está archivado
- `cargo-deny` desde el primer commit

**Protocolo interno.** El webmail habla un subconjunto de JMAP con push por EventSource. El panel usa REST + OpenAPI (`utoipa`). Rust hace de BFF: cookie de sesión `__Host-`, nonces CSP y adjuntos.

## 2. Compatibilidad con clientes
Prioridad de la v1:
- **IMAP:** IMAP4rev1 con IDLE, UIDPLUS, MOVE, SPECIAL-USE, CONDSTORE/QRESYNC, QUOTA, etc. IMAP4rev2 solo se anuncia cuando exista ESEARCH. UIDONLY no se anuncia en la v1, porque el servicio de Microsoft lo usa mal
- **SMTP:** puertos 465 y 587 con TLS 1.2 o superior, AUTH PLAIN y LOGIN
- **POP3:** en el 995, baja prioridad
- **Autoconfiguración:** Autodiscover POX v1 (la v2 no transporta IMAP/SMTP), Mozilla autoconfig, registros SRV y perfil `.mobileconfig` de Apple

| Cliente | Correo | GAL | Calendario y contactos |
|---|---|---|---|
| Outlook clásico | IMAP directo | LDAP | Fase posterior, con complemento CalDav Synchronizer |
| Outlook nuevo (Windows) | IMAP a través de la nube de Microsoft | LDAP cuando Microsoft lo publique | No disponible por IMAP |
| Outlook Mac | IMAP | Directory Services (LDAP) | Sin solución en la v1 |
| Outlook iOS/Android | IMAP a través de la nube de Microsoft | Sin solución en la v1 | Requeriría ActiveSync |
| Apple Mail/iOS | IMAP, sin push fiable | LDAP o CardDAV | Fase posterior |
| Thunderbird | IMAP | LDAP o CardDAV | Fase posterior |
| Android | IMAP | DAVx5 con CardDAV | Fase posterior |

**Requisitos por la nube de Microsoft**
- Servidor accesible desde Internet
- Lista de permitidos para que el antiabuso no bloquee rangos de Microsoft
- Límites por cuenta, además de por IP
- Capa de "quirks" según el comando IMAP ID, actualizable sin esperar a una versión grande
- Aviso claro al administrador: esos clientes copian datos y credenciales a la nube de Microsoft
- Opción por dominio para bloquear ese relé

**Fuera del núcleo.** MAPI y EWS quedan fuera porque el coste es enorme y Outlook nuevo tampoco los usaría con servidores propios. ActiveSync solo llegaría como paquete aparte, desactivado por defecto, y tras una opinión legal por escrito sobre las patentes de Microsoft.

## 3. Almacenamiento y escalado
**Backends.** SQLite y PostgreSQL existen desde el día uno, porque SQLite no se comparte entre nodos. Los blobs van por un trait: sistema de archivos propio con fsync, o S3 mediante `object_store`. La referencia S3 será Garage (a validar, porque la edición comunitaria de MinIO está archivada), y SeaweedFS también pasará la suite de conformidad.

**Seguimiento de cambios (el punto central del diseño).** Cada cuenta tiene una secuencia propia. Cada transacción de `rm-mail` reserva un rango en la fila de la cuenta, de modo que el orden de commit coincide con el de secuencia. Esa secuencia alimenta MODSEQ de IMAP y los `state` de JMAP.

Tablas: `account`, `account_state`, `mailbox`, `email`, `email_keyword`, `mailbox_message`, `mailbox_tombstone`, `change_log` y `blob`.

Reglas:
- Todas las tablas de correo empiezan por `account_id`, y los blobs por `org_id`
- UIDVALIDITY nunca cambia y los UID no se reutilizan
- El bus solo lleva avisos para despertar sesiones; nunca lleva datos

**Contrato de escalado que la v1.0 debe cumplir**
1. El estado durable vive solo en la base de metadatos y en el almacén de blobs
2. No hay rutas locales en la base de datos; los blobs se direccionan por `org_id` y hash
3. Sesiones, CSRF, bloqueos y subidas están en base de datos o blob, nunca en memoria
4. Configuración, certificados y datos ACME están en la base de datos, cifrados. En el archivo solo van los valores de arranque
5. La cola usa leases desde el principio, y las tareas programadas usan `job_lease`
6. Los límites de velocidad están detrás de un trait
7. Los índices tantivy son derivados y reconstruibles, con `search_shard` asignado desde la v1
8. Las migraciones son expand-then-contract, y un nodo rechaza un esquema más nuevo que el suyo
9. Soporte de PROXY protocol

`rustmail store migrate` copia las filas tal cual, para que los clientes no tengan que resincronizar.

| Etapa | Backends | Objetivo de diseño (sin medir) | Cuándo |
|---|---|---|---|
| S0 | SQLite + archivos, un nodo | 2.000 buzones | v1.0, por defecto |
| S1 | PostgreSQL + S3, un nodo activo | 10.000 buzones | v1.0 |
| S2 | 3 a 6 nodos sin estado | 10.000 a 50.000 buzones | v1.2 |
| S3 | PostgreSQL por organización | 100.000 o más, sin promesa | Las claves lo permiten |

Una prueba con dos procesos sobre PostgreSQL y S3 compartidos corre en CI desde M11. Los objetivos se miden antes de la 1.0, o se rebajan.

## 4. Correo entrante y saliente
**Entrada**
1. Límites, DNSBL y SPF
2. Rechazo de destinatarios desconocidos en RCPT, y rechazo de LF sueltos contra el smuggling
3. DKIM, DMARC y ARC
4. Veredicto de spam y ClamAV opcional, rechazando en DATA para evitar backscatter
5. Sieve por destinatario
6. Se escribe el blob con fsync, se confirman los metadatos y solo entonces se responde 250

**Antispam.** Filtro integrado por defecto: reputación, Bayes por usuario, DNSBL/URIBL, greylisting y reglas de adjuntos. rspamd es un adaptador opcional, recomendado por encima de unos 50 buzones. Si cae, se vuelve al filtro integrado con una alerta.

**Salida.** Cola durable con reintentos durante 5 días y DSN localizados. Límites por MX y por remitente, calentamiento de IP, DKIM, MTA-STS, TLS-RPT y DANE propios. `doctor` comprueba el puerto 25 y hay smarthost por dominio.

**Operación**
- ACME automático
- `quickstart` imprime todos los DNS y `dns check` los verifica
- Copias de seguridad
- Prometheus y OpenTelemetry gratis
- Panel y traza de mensajes
- Builds musl x86_64 y aarch64, imagen Docker, deb y rpm, versiones firmadas y SBOM

## 5. GAL
Un modelo único, `directory_entry`, y una sola función `search(view, query, limit)` para todos los protocolos:
- **LDAP:** LDAPS en 636 con `ldap3_proto`, resultados paginados y límites estrictos. Sin StartTLS en 389: el crate no lo soporta y ningún cliente de la matriz lo exige
- **CardDAV:** colección de solo lectura escrita a mano, con `vcard4`
- **JMAP:** una cuenta de directorio compartida `dir-<org>` de solo lectura. La GAL no se duplica en cada usuario
- **Webmail:** autocompletado y selector de destinatarios sobre esa búsqueda

**Vistas.** `Authenticated` da la GAL completa. `PublicRestricted` es opcional por organización: consulta anónima por dirección exacta, un resultado y límites de velocidad. Existe porque Outlook nuevo podría necesitar LDAP anónimo, y hay que evitar la recolección de direcciones.

**Población.** Panel, CSV, REST, sincronización LDAP/AD, provisión al primer login por OIDC y, desde la v1.1, SCIM. Provisionar solo al primer login no basta: un usuario que nunca entró rebotaría correo y faltaría en la GAL. Por eso la carga masiva crea principales `pending`.

## 6. Identidad: login local o SSO
Una sola función `authenticate(method)` para todos los protocolos.

| Capacidad | Versión | Crate |
|---|---|---|
| Contraseña local, TOTP, passkeys | v1.0 | `argon2`, `totp-rs`, `webauthn-rs` |
| OIDC | v1.0 | `openidconnect` |
| LDAP/Active Directory (bind y sincronización) | v1.0 | `ldap3` |
| SCIM, SAML 2.0, OAUTHBEARER/XOAUTH2 | v1.1 | SAML tras revisión externa de seguridad |

SAML espera porque los crates puros de Rust son muy nuevos y las firmas XML son una fuente clásica de fallos de autenticación. Hasta entonces, Keycloak o Authentik pueden hacer de puente SAML a OIDC.

**SSO y clientes de correo.** Outlook, Apple Mail y Thunderbird no pueden usar SSO contra un servidor propio. Los usuarios SSO crean contraseñas de aplicación por dispositivo en la web: se muestran una vez, se limitan por protocolo y se pueden revocar.

**Bajas de usuarios.** La política `sso_freshness_days` (30 por defecto) corta las contraseñas de aplicación si no hay actividad reciente en el IdP. Deshabilitar un usuario revoca sesiones y contraseñas de inmediato.

**Roles.** `server_admin`, `org_admin`, `domain_admin`, `helpdesk`, `auditor` y `user`, mapeados desde grupos del IdP. Si falta el claim de grupos, no se concede acceso. `server_admin` nunca se mapea sin activarlo explícitamente.

**Administrador de emergencia.** `quickstart` crea un admin local con passkey o TOTP obligatorio, que funciona aunque el IdP caiga. Cada uso genera alerta y auditoría. "Forzar SSO" no se activa hasta completar un login de prueba.

## 7. Webmail tipo Outlook e idiomas
Diseño original inspirado en ese patrón, sin logos, iconos ni tipografías de Microsoft. Usa barra de comandos contextual, no cinta con pestañas.

**Incluido en la v1**
- Riel lateral, árbol de carpetas redimensionable, lista y panel de lectura (derecha, abajo u oculto), adaptado a móvil
- Menús contextuales accesibles por teclado
- Vista de conversación, selección múltiple y arrastrar y soltar
- Búsqueda con filtros (remitente, fecha, carpeta, adjuntos, no leídos)
- Editor visual de reglas, que genera Sieve, y fuera de oficina
- Redacción con TipTap, selector GAL, varias firmas, autoguardado, deshacer envío y envío programado
- Adjuntos grandes reanudables y vista previa de imagen y PDF
- Densidad, tema claro/oscuro/sistema, color de acento y atajos con ayuda en `?`
- Seguridad: DOMPurify, iframe sandbox y CSP, imágenes remotas bloqueadas por defecto

**Después.** El riel se alimenta de un registro de módulos, así que Calendario, Contactos personales y Tareas se añadirán sin rediseñar la interfaz. La v1 muestra Correo y Personas.

**Idiomas**
- Lingui con catálogos por idioma cargados bajo demanda. CI bloquea textos sin externalizar
- Preferencia del usuario → organización → `Accept-Language` → `en`, con cadena `es-MX` → `es` → `en`
- `Intl` para fechas, números y plurales, y paquetes de idioma de MUI
- RTL con `@mui/stylis-plugin-rtl`, propiedades CSS lógicas y capturas en árabe en CI
- Servidor: Fluent e ICU para DSN, avisos de vacaciones y resúmenes. Errores RFC 9457 con código estable, localizados en la interfaz
- Búsqueda sin distinguir mayúsculas ni acentos, con soporte CJK
- Traducción abierta en Hosted Weblate, a confirmar en M0
- La 1.0 se compromete con inglés, español y árabe revisado por una persona

## 8. Roadmap
| Hito | Alcance | Criterio de salida |
|---|---|---|
| **M0** Cimientos | Repo, DCO, `cargo-deny`, ambos backends, lint i18n, política de procedencia | CI bloquea textos fijos, licencias no permitidas y crates `stalwart*` |
| **M1** Corte vertical | SMTP entrante → almacén → IMAP | Thunderbird lee correo en un VPS; `kill -9` no pierde nada confirmado, en ambos backends |
| **M2** Sincronización | IDLE, CONDSTORE, QRESYNC, JMAP lectura y `/changes` | imaptest básico pasa; IMAP y JMAP convergen con operaciones aleatorias |
| **M3** Salida | Submission, cola, DKIM, DSN, DANE, MTA-STS, smarthost | Llega a la bandeja de Gmail y Outlook.com; un fallo forzado da un DSN correcto |
| **M4** Confianza de entrada | Filtro, Sieve, rspamd, vacaciones | Precisión acordada en corpus; una caída de rspamd degrada con seguridad |
| **M5** Alfa instalable | ACME, DNS, doctor, POP3, autoconfiguración, lista de Microsoft | De VPS limpio a correo funcionando en menos de 15 minutos; Outlook nuevo sincroniza |
| **M6** Identidad | Local, TOTP, passkeys, contraseñas de app, OIDC, roles, AD, emergencia | Entra, Keycloak y AD funcionan; un usuario SSO envía desde Outlook; con el IdP caído entra el admin de emergencia |
| **M7** GAL | Pendientes, LDAP, CardDAV, directorio JMAP, vista pública | Mismo resultado en Outlook, Thunderbird, iPhone y webmail |
| **M8** Panel (paralelo) | REST, dominios, usuarios, roles, cola, traza, dashboard | Organización nueva sin usar la CLI, en inglés y árabe |
| **M9** Webmail base (paralelo desde M2) | Interfaz, módulos, lista, lector, redacción, i18n, RTL | Correo diario solo con teclado, en LTR y RTL |
| **M10** Webmail completo | Conversaciones, reglas, búsqueda, firmas, selector GAL | Alcance de la sección 7 pasa Playwright y axe |
| **M11** Preparación de escala | `store migrate`, PostgreSQL y S3, prueba de dos procesos, carga | Migración S0→S1 sin resincronizar; objetivos medidos o rebajados |
| **M12** Cierre de la 1.0 | Auditoría de seguridad, actualizaciones, restauración, traducciones | Actualización desde cada beta, simulacro de restauración y fallos de auditoría resueltos |

**Después de la 1.0**
- v1.1: importador, SCIM, SAML, OAUTHBEARER
- v1.2: clúster (S2)
- v1.3: CalDAV, CardDAV completo, calendario, contactos y tareas
- v1.4: multi-tenant
- ActiveSync opcional, solo con opinión legal

**Tamaño estimado (juicio, no medición).** Unas 120.000 líneas de Rust y 60.000 de TypeScript, entre 55 y 75 personas-mes. Con cuatro ingenieros: alfa hacia el mes 9, beta hacia el 15 y 1.0 entre los meses 18 y 21. Con dos, más de 30 meses. Una sola persona debería ir primero a M1–M5 sin prometer fechas.

## 9. Riesgos principales
| Riesgo | Mitigación |
|---|---|
| IMAP y JMAP divergen | Una sola API de mutación y pruebas basadas en modelos desde M2 |
| Dos backends frenan el desarrollo | Trait a nivel de dominio y suite de conformidad común |
| El escalado resulta falso | Prueba de dos procesos y objetivos medidos antes de la 1.0 |
| `imap-codec` sigue en alfa | Versión exacta, fork propio, envoltorio y corpus de trazas |
| Crates de Stalwart cambian | Envoltorios y fork de la última versión permisiva |
| Microsoft cambia su relé sin aviso | Capa de quirks y pruebas continuas contra una cuenta real |
| XSS en el webmail | Render aislado, corpus de ataques y pentest externo |
| Acusación de clonar Stalwart | Política de procedencia: sin usar su código ni sus tests |
| Entregabilidad pobre | `doctor`, calentamiento y smarthost |

## 10. Verificación
- **IMAP:** imaptest en ambos backends y trazas por cada quirk
- **Sincronización:** pruebas basadas en modelos cruzando IMAP y JMAP (la suite más importante)
- **JMAP:** suite de caja negra contra nuestro servidor y un binario local de Stalwart, solo como oráculo externo
- **Durabilidad:** bucles de crash e inyección de fallos de fsync
- **Actualizaciones:** datos de cada versión y migración SQLite→PostgreSQL con clientes reales
- **Autoconfiguración:** Microsoft Remote Connectivity Analyzer, Thunderbird y perfiles Apple reales
- **Clientes:** Outlook clásico, nuevo, Mac y móvil, Apple Mail, Thunderbird, K-9, DAVx5
- **Identidad:** Entra, Okta, Google, Keycloak, Authentik, AD y escenarios de baja y bloqueo
- **Entregabilidad:** mail-tester, herramientas de Gmail y Microsoft, internet.nl
- **Web:** Playwright, axe, corpus XSS y capturas en árabe y pseudolocale

## 11. Sugerencias
1. Verificar pronto el nombre: "RustMail" puede tener colisiones y problemas de marca
2. Solicitar financiación a NLnet, que apoyó a `imap-codec` y mox
3. Publicar una carta de principios: sin open core, sin límites y sin claves
4. Dar gratis lo que Stalwart reserva a Enterprise: traza de mensajes, recuperación de borrados y paneles completos
5. Publicar una política para contribuciones asistidas por IA
6. Crear un canal de avisos de seguridad y un notificador de versiones antes de la alfa
7. Enlace visible al código fuente en ambas apps, por la sección 13 de AGPL

## 12. Sin verificar
- Objetivos de escala y tamaños de hardware: estimaciones, no benchmarks
- Si Outlook nuevo consulta LDAP desde el PC o desde la nube de Microsoft, y si funciona con cuentas IMAP
- Estado actual de Garage
- Seguridad de los crates de SAML (solo se revisaron sus metadatos)
- Alcance real de la cobertura de patentes de ActiveSync: necesita revisión legal
- Licencia de la interfaz de Office: solo hay información de 2006-2007, y conviene revisión legal

## Primer paso al aprobar
Ejecutar M0 y empezar M1:
1. `git init` en `/Users/duke/projects/rustmail`
2. Instalar Rust 1.98 o superior con rustup (requiere permiso) y fijarlo en `rust-toolchain.toml`
3. Crear el monorepo: workspace de Cargo, workspaces de npm, `LICENSE`, DCO y `README`
4. Configurar `cargo-deny`, CI y el lint de i18n
5. Implementar `rm-store` con ambos backends, las tablas de la sección 3 y las primeras pruebas de conformidad
6. Construir el corte vertical SMTP → almacén → IMAP

Docker, pnpm y PostgreSQL no están instalados en local. Las pruebas de PostgreSQL correrán en CI, salvo que prefieras instalarlos.
