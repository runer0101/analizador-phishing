# Analizador dinámico con aislador

Tercera pieza de la línea: además del análisis estático (leer el enlace) y del honeypot
(observar al atacante), un inspector que **sigue el enlace de verdad** para responder a
dónde lleva. Todo él corre confinado, y se niega a correr si no lo está.
Documento vivo: se actualiza con cada tarea cerrada.

## Specs

- **S1** — «crea el analizador dinamico». Un binario nuevo que abre el enlace, sigue la
  cadena de redirecciones y dice a dónde va de verdad.
- **S2** — «todo»: dos capacidades, no una.
  - **S2.1 Inspector**: cadena de saltos, códigos de estado, IP de cada salto, cabeceras
    relevantes y certificado. Sin ejecutar JavaScript.
  - **S2.2 Sandbox**: abre la página con navegador real en un perfil desechable, ejecuta su
    JavaScript y captura el DOM y una imagen.
- **S3** — «que al instalarlo localmente se cree un aislador»: la instalación deja listo el
  confinamiento, y la herramienta **se niega a ejecutarse fuera de él**.
- **S4** — (requisito de seguridad, no pedido, imprescindible) no puede alcanzar direcciones
  privadas, loopback ni link-local: un enlace de phishing no debe poder escanear la red de
  quien lo analiza.
- **S5** — el analizador estático conserva intactas sus promesas: «nunca visita la URL».

## Tasks

- **T1** — `phishing-inspector`: validación de destino (S4), resolución con IP fijada,
  seguimiento manual de redirecciones con curl, salida legible y JSON. Sin S2.2.
  **Hecho:** `src/dinamico.rs`, `src/inspector.rs`, `tests/dinamico.rs` (6 pruebas).
- **T2** — `scripts/aislar.sh` con `bwrap`; el binario comprueba el aislamiento de verdad
  (`/proc/1` no es el init del host) y se niega sin él. **Hecho.**
- **T3** — sandbox con navegador real en perfil desechable (S2.2). **Hecho:**
  `src/dinamico.rs::descargar_html`, `--guardar-html` en el binario y `scripts/sandbox.sh`
  en dos fases (con red / sin red). Verificado: el JavaScript se ejecuta y la jaula sin red
  no tiene salida (curl dentro devuelve 000).
- **T4** — documentación, README y material de exposición de la pieza nueva. **Hecho:**
  README (cabecera, estructura y conteos), README del honeypot, GUION y CHECKLIST de los dos
  repositorios, DEMO (demo opcional con plan B), DIAPOSITIVAS (reserva) y PRESENTACION.

## Log

- **L1** — «bien entonses crea el analizador dinamico»
- **L2** — «todo pero que al instalarlo localmente se cree un aislador»

- **L3** — decisiones técnicas de T1/T2: `curl` como cliente (no hay TLS en la biblioteca
  estándar), la IP validada se fija con `--resolve` contra el rebinding, y el aislamiento se
  comprueba leyendo `/proc/1/comm` dentro de `bwrap --unshare-pid`, no con una variable.
- **L4** — T3 en dos fases: el navegador no resuelve el enlace. Lo descarga el inspector,
  que ya valida destinos, y Chromium renderiza el archivo local con `--unshare-net`. Es la
  única forma de ejecutar el JavaScript del atacante sin darle una red que escanear.
