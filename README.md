# Analizador de phishing

[![CI](https://github.com/runer0101/analizador-phishing/actions/workflows/ci.yml/badge.svg)](https://github.com/runer0101/analizador-phishing/actions/workflows/ci.yml)
[![Demo en vivo](https://img.shields.io/badge/demo%20en%20vivo-1f4fd8?style=flat-square)](https://runer0101.github.io/analizador-phishing/)
[![Licencia](https://img.shields.io/badge/licencia-MIT-1e7a45?style=flat-square)](LICENSE)

**Demo en vivo:** [runer0101.github.io/analizador-phishing](https://runer0101.github.io/analizador-phishing/)

Herramienta de seguridad para analizar enlaces sospechosos: **lee el enlace como texto** y
devuelve un veredicto de riesgo con el motivo de cada señal. **Nunca visita la URL**: no pide
DNS, no abre conexiones, no sale a internet.

El repositorio incluye además `phishing-inspector`, una segunda pieza para cuando hace falta
saber **a dónde lleva** el enlace: lo abre dentro de una jaula, con la red local prohibida.
Este binario no necesita nada de eso, porque nunca abre una conexión.

- Rust, **cero dependencias externas**: solo la biblioteca estándar, sin dependencias
  que instalar ni que mantener al día
- Once señales con puntaje, índice de riesgo 0–100, confianza y veredicto en tres niveles
- Salida para terminal (con color) y salida JSON para máquinas
- La misma herramienta corre en el navegador con WebAssembly

> El análisis ocurre en el navegador del visitante: el enlace no sale de su equipo.
>
> **Descargas:** [release v0.4.0](https://github.com/runer0101/analizador-phishing/releases/tag/v0.4.0)
> con binarios para Linux, macOS y Windows, y sus sumas SHA-256.

El proyecto hermano es [`honeypot-casero`](../honeypot-casero): una **trampa de baja
interacción** que corre en la terminal, solo en `127.0.0.1`, y registra en JSONL todo lo que
hace el atacante cuando entra: credenciales, órdenes, descargas y clics. **No tiene demo en
la web**: una trampa necesita sockets reales y el navegador no los tiene. Se demuestra en
vivo desde un laboratorio local, con `scripts/demo.sh`.

## Instalación

Para **usar** el binario descargado no hay que instalar nada más que el propio archivo.
Para **compilarlo desde el código** hace falta Rust 1.74 o superior, y nada más: sin
Python, sin Docker, sin red.

```bash
git clone https://github.com/runer0101/analizador-phishing.git
cd analizador-phishing
cargo build --release
```

El binario queda en `target/release/phishing-analyzer`. También hay versiones ya compiladas
en la [release v0.4.0](https://github.com/runer0101/analizador-phishing/releases/tag/v0.4.0):

| Sistema | Archivo |
| --- | --- |
| Linux x86-64 | `phishing-analyzer-linux-x86_64` |
| Linux ARM64 | `phishing-analyzer-linux-aarch64` |
| macOS Intel | `phishing-analyzer-macos-x86_64` |
| macOS Apple Silicon | `phishing-analyzer-macos-aarch64` |
| Windows x86-64 | `phishing-analyzer-windows-x86_64.exe` |

En Linux y macOS hay que darle permiso de ejecución: `chmod +x phishing-analyzer-linux-x86_64`.

## Uso

```bash
# los seis casos de la demostración, con su tabla resumen
target/release/phishing-analyzer --demo

# un enlace suelto
target/release/phishing-analyzer "http://paypa1.com/login/verify"

# una lista de enlaces (uno por línea; «#» inicia comentario)
target/release/phishing-analyzer --file enlaces.txt

# lote para empresa: lee la columna «url» y escribe sitios.resultado.csv
target/release/phishing-analyzer --csv sitios.csv

# informe normal y, debajo, comparación con el sitio oficial de la marca
target/release/phishing-analyzer --comparar "http://paypa1.com/login"

# salida JSON para integrarlo con otro sistema
target/release/phishing-analyzer --json "https://www.google.com"

# sin color, para tuberías o para un proyector con poco contraste
target/release/phishing-analyzer --no-color "http://paypa1.com/login"

# explica cada señal en palabras llanas: qué significa y qué hacer
target/release/phishing-analyzer --explain "http://paypa1.com/login/verify"
```

## Las once señales

Cada señal suma puntos. El veredicto sale del total: **5 o más = ALTO**, **3 o 4 = MEDIO**,
**0 a 2 = BAJO**.

### Puntaje y confianza

El **puntaje** es un índice de riesgo de 0 a 100, no una certeza. Combina el total de puntos
con el número de señales y nunca baja del piso de su nivel: **BAJO 0–44**, **MEDIO 45–77**,
**ALTO 78–100**. La **confianza** indica cuánta evidencia independiente sostiene el veredicto:
`alta` cuando hay una señal de peso 3 o un ALTO con tres o más señales; `media` cuando el
nivel no es BAJO y hay dos señales o una de peso 2, o cuando es BAJO y hay dos señales; y
`baja` en el resto. Un veredicto ALTO nunca lleva confianza baja.

| Señal | Código | Puntos | Qué detecta |
| --- | --- | --- | --- |
| No usa HTTPS | `sin_https` | 1 | el enlace no usa HTTPS: el tráfico puede interceptarse |
| IP en lugar de dominio | `ip_dominio` | 2 | una IP en vez de un dominio, incluso en decimal (`2130706433`), hexadecimal (`0x7f000001`) u octal (`017700000001`) |
| El «@» que esconde el destino | `usuario_oculto` | 2 | el dominio real está escondido detrás de otro; también se ve si el «@» viene codificado (`%40`) |
| Demasiados subdominios | `subdominios` | 1 | cuatro o más etiquetas: el dominio de verdad está al final |
| Letras camufladas | `letras_camufladas` | 2 | punycode (`xn--`) o letras no latinas que imitan a las verdaderas |
| Link acortado | `acortador` | 2 | acortadores que esconden el destino real |
| Terminación poco confiable | `terminacion_rara` | 1 | terminaciones baratas (`.xyz`, `.top`, `.tk`…) |
| Muchos guiones | `guiones` | 1 | dominios con tres o más guiones (los de `xn--` no cuentan) |
| Palabra de gancho | `palabra_gancho` | 1 | `login`, `clave`, `verificar`, `urgente`… |
| Usa el nombre de una marca | `marca_falsa` | 3 | usa el nombre de una marca conocida y no es el sitio oficial |
| Imita a una marca | `typosquatting` | 3 | un solo cambio de diferencia: letra de más, de menos, cambiada o letras parecidas |

### Marcas vigiladas

PayPal, Google, Facebook, WhatsApp, Microsoft, Amazon, Apple y los bancos de Bolivia:
**BCP** (`bcp.com.bo`), **BNB** (`bnb.com.bo`), **Banco Unión** (`bancounion.com.bo`),
**Mercantil Santa Cruz** (`mercantilsantacruz.com.bo`) y **Banco Estado**
(`bancoestado.com.bo`).

### Cómo se detecta el typosquatting

Sin usar ninguna biblioteca: se comparan la primera parte del dominio y el nombre de la
marca con la **distancia de Damerau-Levenshtein** (cuántos cambios hay que hacer para pasar
de un texto a otro). Antes de comparar se normalizan los **homoglifos** (`rn` se lee como
`m`, `vv` como `w`, `0` como `o`, `1` como `l`, `3` como `e`, `5` como `s`, `7` como `t`).
Así se detectan tanto `paypa1.com` como `paypail.com`, `paypl.com`, `paypla.com` o
`payvwal.com`.

## Salida real

```
🔴 ALTO — 5 puntos, 3 señales
  http://paypa1.com/login/verify
  dominio: paypa1.com
  [████████████████░░░░]   78/100  confianza alta
    +1  sin_https       No usa HTTPS: el tráfico puede interceptarse
    +1  palabra_gancho  Palabra de gancho: «login»
    +3  typosquatting   Imita a paypal.com con una diferencia mínima

URL                                               NIVEL  PTS  PUNT.  CONF.  SEÑALES
----------------------------------------------------------------------------------------------
http://paypa1.com/login/verify                    ALTO     5     78  alta   sin_https, palabra_gancho, typosquatting
http://paypal.secure-verify-login.com/account     ALTO     5     78  alta   sin_https, palabra_gancho, marca_falsa
http://192.168.56.101/wp-login.php                MEDIO    4     54  media  sin_https, ip_dominio, palabra_gancho
https://www.bancounion.com.bo/verificacion-clave  BAJO     1     12  baja   palabra_gancho
https://www.bancounion.com.bo/                    BAJO     0      0  baja
https://www.google.com                            BAJO     0      0  baja
```

Y la salida en JSON:

```json
{
  "url": "http://paypa1.com/login/verify",
  "dominio": "paypa1.com",
  "nivel": "alto",
  "puntos": 5,
  "puntaje": 78,
  "confianza": "alta",
  "senales": [
    { "codigo": "sin_https", "puntos": 1, "detalle": "No usa HTTPS: el tráfico puede interceptarse" },
    { "codigo": "palabra_gancho", "puntos": 1, "detalle": "Palabra de gancho: «login»" },
    { "codigo": "typosquatting", "puntos": 3, "detalle": "Imita a paypal.com con una diferencia mínima" }
  ]
}
```

## Modo lote para empresa

`--csv sitios.csv` lee la columna `url` y escribe `sitios.resultado.csv` con
`url,nivel,puntaje,senales`. El resumen —filas válidas, errores, conteo por nivel y los
diez dominios más repetidos— va a **stderr**, para no romper el CSV. Las filas vacías o
malformadas se cuentan como error y no abortan el lote. El archivo de salida lleva BOM y
neutraliza con un apóstrofo las celdas que empiezan por `=`, `+`, `-` o `@`, porque Excel
las ejecutaría como fórmula al abrirlo.

## Comparación con el sitio oficial

`--comparar <url>` imprime primero el informe normal y después una sección con la marca
vigilada, el dominio oficial y el diff carácter a carácter. La tabla de marcas y sitios
oficiales es la misma de `datos/marcas.txt`: no hay una segunda fuente de verdad. Una
sustitución se marca como `[1→l]`, una inserción como `[→x]` y un borrado como `[x→]`.
Si el dominio coincide con el sitio oficial, lo dice; si no menciona ninguna marca
vigilada, también.

### Explicar cada señal

Con `--explain`, el programa dice en palabras llanas qué significa cada señal y qué hacer
ante ella. Las once explicaciones están en `EXPLICACIONES` (`src/lib.rs`) y las usa también
la página web.

## Limitaciones

El analizador mira **solo la dirección**, sin abrir el enlace. Eso tiene un precio:

- **Falsos positivos**: un sitio legítimo puede sumar puntos. Un banco real con
  `verificacion` en la ruta o con muchos guiones sale como sospechoso, aunque sea de fiar.
- **Falsos negativos**: un phishing con dominio nuevo, limpio y corto puede salir en verde.
  Ninguna lista de reglas cubre todos los casos.
- **Marca pegada a otra palabra**: `paypal-seguro` se detecta, `paypalseguro` no. Aceptar
  cualquier prefijo marcaba como fraude la infraestructura real de esas marcas
  (`googleapis.com`, `amazonaws.com`, `paypalobjects.com`).
- **No ve la página**: un formulario falso dentro de `facebook.com` real no se detecta aquí.
- **No comprueba nada fuera del enlace**: quién lo envía, a qué hora y desde dónde
  requeriría revisar el correo y el servidor de correo, no solo la URL.

Por eso la conclusión correcta no es «esto es phishing», sino **«esto merece revisión
humana»**.

## El inspector dinámico

El analizador **nunca abre** el enlace. Cuando hace falta saber **a dónde lleva de
verdad**, hay un segundo binario que sí lo abre, y solo dentro de una jaula:

```bash
cargo build --release
scripts/aislar.sh http://acortador.example/abc
```

Sigue hasta cinco redirecciones validando cada salto, muestra estado, IP y servidor de
cada uno, avisa si el certificado es inválido y termina con el veredicto estático del
destino final.

**Guardas**, porque abre conexiones:

- Solo `http` y `https`: nunca `file:`, `ftp:`, `data:` ni `javascript:`.
- **Ninguna dirección privada, loopback ni link-local.** Un enlace no puede usar esta
  herramienta para mirar dentro de la red de quien la ejecuta, ni alcanzar los metadatos
  de una nube (`169.254.169.254`).
- La dirección IP validada es la que se usa (`--resolve`): otra resolución no puede cambiar
  el destino por debajo.
- Se ejecuta con `bwrap`: sin `HOME`, sin tus archivos y con espacio de procesos propio.
  **Sin el aislador, el binario se niega a arrancar.**
- No ejecuta JavaScript ni interpreta el contenido de la página.

### El sandbox, sin red

Cuando hace falta ver **cómo se ve** la página y qué formulario pide:

```bash
scripts/sandbox.sh http://acortador.example/abc /tmp/salida
```

Deja tres archivos: `pagina.html` (lo que sirvió el destino), `dom.html` (después de
ejecutar su JavaScript) y `captura.png`.

Funciona en dos fases, cada una en su propia jaula: primero el inspector sigue el enlace
con red y guarda el cuerpo; después Chromium abre ese archivo local **sin ninguna salida de
red**. Así el JavaScript del atacante sí se ejecuta —se ve el formulario, se ve la
captura— pero no puede llamar a casa ni mirar la red de quien analiza. Es más seguro que
dejar al navegador resolver el enlace por su cuenta.

Requiere `curl`, `bubblewrap` y un Chromium (`CHROMIUM=/ruta/al/chrome` si no está en las
rutas habituales). El analizador estático sigue sin necesitar nada: estas piezas son las
únicas que tocan la red.

## La demo del navegador

El motor de reglas está compilado a **WebAssembly**: la página analiza el enlace en el
equipo del visitante y **no lo envía a ningún servidor**. No hace falta internet en la
página una vez cargada.

- `src/lib.rs` es el motor de reglas, sin nada específico de la terminal.
- `src/wasm.rs` es toda la frontera con JavaScript: cuatro funciones para reservar
  memoria, analizar el enlace y devolver la memoria.
- `site/` es la página (HTML, CSS y JavaScript).

Para verla en local hay que servirla por HTTP: el navegador no carga el módulo
WebAssembly desde una dirección `file://`. Con cualquier servidor estático sirve:

```bash
cd site
python3 -m http.server 8765   # abrir http://127.0.0.1:8765/
```

Si no hay Python: `php -S 127.0.0.1:8765`, `npx http-server -p 8765` o la demo publicada
en <https://runer0101.github.io/analizador-phishing/>. Para recompilar el módulo hace falta
el destino de compilación: `rustup target add wasm32-unknown-unknown` y
`cargo build --lib --release --target wasm32-unknown-unknown`. No hace falta instalar nada
para usar el analizador desde la terminal: el binario de la release funciona solo.

![Captura de la demo en el navegador](docs/captura-demo.png)

## Estructura

```
analizador-phishing/
├── src/
│   ├── lib.rs        # motor de reglas, análisis del enlace y veredicto
│   ├── main.rs       # CLI: tabla, JSON, archivos y modo demostración
│   ├── config.rs     # carga de las listas (una sola vez, con OnceLock)
│   ├── wasm.rs       # frontera WebAssembly para la demo del navegador
│   ├── dinamico.rs   # inspector: guardas de destino y cadena de redirecciones
│   └── inspector.rs  # binario phishing-inspector: se niega a correr sin jaula
├── datos/            # las cuatro listas, en texto plano (embebidas con include_str!)
├── tests/
│   ├── cli.rs        # pruebas de la CLI: códigos de salida y formato
│   ├── dinamico.rs   # guardas: redes privadas, esquemas, Location
│   ├── inspector_red.rs # cadena de saltos y bucles contra un servidor local
│   └── marcas.rs     # la marca como palabra, no como prefijo
├── odd/tasks/        # registro de las tareas grandes del proyecto
├── site/             # la demo en el navegador (HTML, CSS, JS)
│   └── phishing_analyzer.wasm # motor compilado; regenerar al cambiar src/
├── .github/workflows/
│   ├── ci.yml        # formato, lints, pruebas y compilación del wasm
│   ├── pages.yml     # publica la demo en GitHub Pages
│   └── release.yml   # binarios de Linux, macOS y Windows en cada tag
├── docs/
│   ├── PRESENTACION.md   # índice de la exposición de 12 minutos
│   ├── GUION.md          # el guion minuto a minuto
│   ├── DEMO.md           # plan de demo en vivo y plan B
│   ├── Q-A.md            # preguntas del jurado y respuestas
│   ├── DIAPOSITIVAS.md   # diapositivas 1 a 5
│   ├── ENSAYO.md         # ensayo sin internet y plan B
│   ├── CHECKLIST-EXPOSICION.md # los once puntos del día de la exposición
│   └── captura-demo.png  # captura real de la demo en el navegador
└── scripts/
    ├── demo.sh          # la demostración del analizador en un comando
    ├── aislar.sh        # ejecuta el inspector dentro de bwrap
    ├── sandbox.sh       # renderiza la página en Chromium, sin red
    ├── verificar.sh     # comprueba todo antes de presentar
    └── estres-wasm.mjs  # test de fuga de memoria del módulo WebAssembly
```

### Las listas en texto plano

Las cuatro listas que se pueden cambiar sin tocar el código están en `datos/`, en texto
plano, y viajan **embebidas dentro del binario** (`include_str!`): no hace falta ningún
archivo suelto al ejecutar el programa.

| Archivo | Contenido | Formato |
| --- | --- | --- |
| `datos/marcas.txt` | 26 marcas vigiladas, cada una con su sitio oficial | `marca \| sitio oficial` |
| `datos/palabras_gancho.txt` | 56 palabras de gancho | una por línea |
| `datos/acortadores.txt` | 10 acortadores | uno por línea |
| `datos/terminaciones.txt` | 22 terminaciones poco confiables | una por línea |
| `datos/marcas.txt` | 12 marcas con su sitio oficial | `marca \| sitio` |

En todas: las líneas que empiezan con `#` son comentarios. Cada lista se lee **una sola
vez** (un `OnceLock`), así que después de la primera llamada solo hay una lectura de
puntero.

## Verificación

Antes de presentar, un solo comando comprueba todo —compilación, pruebas, demo, sitio,
inspector, sandbox, honeypot y estado de los dos repositorios— y dice si algo falla:

```bash
scripts/verificar.sh              # todo
scripts/verificar.sh --sin-red    # sin las pruebas que necesitan internet
```

```bash
cargo test                                              # 65 pruebas
cargo clippy --all-targets -- -D warnings
cargo fmt -- --check
cargo build --lib --release --target wasm32-unknown-unknown   # el motor de la web

# test de fuga de memoria del módulo WebAssembly: 1000 análisis seguidos
node scripts/estres-wasm.mjs
```

Las pruebas cubren cada señal por separado, los umbrales, el formato del JSON, los casos
de la demostración y los casos límite: entrada vacía, enlaces de 50 000 caracteres,
caracteres raros, sin esquema, en mayúsculas, con puerto, con punto final, con barras de
más, con «@» codificado, IP en decimal, hexadecimal y octal, letras no latinas y dominios
con el nombre de una marca en un subdominio.

## Aviso legal

Material para un laboratorio controlado y **autorizado**. El analizador **no abre ninguna
conexión**: analiza texto que el usuario le entrega. No escanea ni contacta a nadie.

### Si quiere usarlo en su empresa

Aquí no hay red que autorizar: el analizador recibe enlaces y no establece ninguna
conexión. Puede revisar los enlaces que hayan llegado a su equipo sin que esos enlaces
salgan de su máquina, lo que además evita avisar al atacante de que lo detectaron.

Lo que sí conviene decidir es **qué hacer con el resultado**: el veredicto es información
para una persona, no una orden de bloquear. Un enlace en verde no es una garantía, y uno
en rojo no es una prueba: es un motivo para mirar antes de hacer clic.
