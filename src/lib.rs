//! Analizador estático de enlaces de phishing.
//!
//! La idea es sencilla: **el enlace se lee como texto y no se visita**. El programa no
//! abre conexiones, no pide nombres de dominio y no sale a internet. Solo aplica una
//! lista de reglas que reconocen señales típicas de fraude y las convierte en un
//! veredicto: **ALTO**, **MEDIO** o **BAJO**.
//!
//! Cada regla suma puntos. Al final se suman todos:
//!
//! | Puntos | Veredicto |
//! | --- | --- |
//! | 5 o más | **ALTO** |
//! | 3 o 4 | **MEDIO** |
//! | 0 a 2 | **BAJO** |
//!
//! Todo está escrito en español para que se pueda explicar en una presentación.

use std::fmt;

pub mod config;
pub mod dinamico;

use config::{acortadores, marcas, palabras_gancho, terminaciones};

/// La demostración del navegador compila esta biblioteca a WebAssembly; toda la
/// frontera con JavaScript está en `wasm.rs`.
#[cfg(target_arch = "wasm32")]
mod wasm;

/// Nivel de riesgo que devuelve el analizador.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nivel {
    Bajo,
    Medio,
    Alto,
}

impl Nivel {
    /// Convierte el total de puntos en un nivel de riesgo.
    pub fn desde_puntos(puntos: u32) -> Self {
        match puntos {
            0..=2 => Nivel::Bajo,
            3..=4 => Nivel::Medio,
            _ => Nivel::Alto,
        }
    }

    /// Texto que se muestra en la terminal (mayúsculas).
    pub fn etiqueta(self) -> &'static str {
        match self {
            Nivel::Bajo => "BAJO",
            Nivel::Medio => "MEDIO",
            Nivel::Alto => "ALTO",
        }
    }

    /// Texto en minúsculas para el JSON.
    pub fn token(self) -> &'static str {
        match self {
            Nivel::Bajo => "bajo",
            Nivel::Medio => "medio",
            Nivel::Alto => "alto",
        }
    }

    /// Código de color ANSI: verde, amarillo o rojo.
    pub fn color(self) -> &'static str {
        match self {
            Nivel::Bajo => "\x1b[32m",
            Nivel::Medio => "\x1b[33m",
            Nivel::Alto => "\x1b[31m",
        }
    }

    /// Piso del índice de riesgo de cada nivel.
    fn piso_puntaje(self) -> u32 {
        match self {
            Nivel::Bajo => 0,
            Nivel::Medio => 45,
            Nivel::Alto => 78,
        }
    }
}

impl fmt::Display for Nivel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.etiqueta())
    }
}

/// Confianza del veredicto según el peso de la evidencia.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confianza {
    Baja,
    Media,
    Alta,
}

impl Confianza {
    /// Texto en minúsculas para la terminal y el JSON.
    pub fn token(self) -> &'static str {
        match self {
            Confianza::Baja => "baja",
            Confianza::Media => "media",
            Confianza::Alta => "alta",
        }
    }
}

/// Una señal detectada: su código, cuántos puntos aporta y por qué se detectó.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Senal {
    pub codigo: &'static str,
    pub puntos: u32,
    pub detalle: String,
}

/// El resultado de analizar un enlace.
#[derive(Debug, Clone)]
pub struct Informe {
    /// El enlace tal como lo escribió la persona.
    pub url: String,
    /// El dominio normalizado (minúsculas, sin `www.` ni punto final).
    pub dominio: String,
    pub nivel: Nivel,
    pub puntos: u32,
    pub senales: Vec<Senal>,
}

impl Informe {
    /// Una línea corta: nivel, puntos y cuántas señales se encontraron.
    pub fn resumen(&self) -> String {
        let plural = if self.senales.len() == 1 { "" } else { "es" };
        let puntos = if self.puntos == 1 { "punto" } else { "puntos" };
        format!(
            "{} ({} {}, {} señal{})",
            self.nivel.etiqueta(),
            self.puntos,
            puntos,
            self.senales.len(),
            plural
        )
    }

    /// Índice de riesgo de 0 a 100, monótono dentro de cada nivel.
    ///
    /// Combina los puntos con el número de señales y nunca baja del piso de su nivel.
    pub fn puntaje(&self) -> u32 {
        let senales = self.senales.len() as u32;
        let bruto = self
            .puntos
            .saturating_mul(12)
            .saturating_add(senales.saturating_sub(1).saturating_mul(3));
        bruto.max(self.nivel.piso_puntaje()).min(100)
    }

    /// Confianza según el peso de la evidencia, no solo por el número de señales.
    ///
    /// Un veredicto MEDIO con tres señales débiles no sube a ALTA: el conteo solo
    /// refuerza cuando el nivel ya es ALTO. Así el caso de la IP queda en MEDIA.
    pub fn confianza(&self) -> Confianza {
        let total = self.senales.len();
        let hay_peso_3 = self.senales.iter().any(|senal| senal.puntos >= 3);
        let hay_peso_2 = self.senales.iter().any(|senal| senal.puntos == 2);
        let alta =
            self.nivel != Nivel::Bajo && (hay_peso_3 || (self.nivel == Nivel::Alto && total >= 3));
        let media = total >= 2 || (self.nivel != Nivel::Bajo && hay_peso_2);
        if alta {
            Confianza::Alta
        } else if media {
            Confianza::Media
        } else {
            Confianza::Baja
        }
    }

    /// Convierte el informe en JSON. Se hace a mano para no usar ninguna biblioteca.
    pub fn a_json(&self) -> String {
        let senales: Vec<String> = self
            .senales
            .iter()
            .map(|senal| {
                format!(
                    "{{\"codigo\":{},\"puntos\":{},\"detalle\":{}}}",
                    cadena_json(senal.codigo),
                    senal.puntos,
                    cadena_json(&senal.detalle)
                )
            })
            .collect();
        format!(
            "{{\"url\":{},\"dominio\":{},\"nivel\":{},\"puntos\":{},\"puntaje\":{},\"confianza\":{},\"senales\":[{}]}}",
            cadena_json(&self.url),
            cadena_json(&self.dominio),
            cadena_json(self.nivel.token()),
            self.puntos,
            self.puntaje(),
            cadena_json(self.confianza().token()),
            senales.join(",")
        )
    }
}

/// Convierte un texto en un literal de JSON válido (con comillas).
pub fn cadena_json(valor: &str) -> String {
    let mut salida = String::with_capacity(valor.len() + 2);
    salida.push('"');
    for caracter in valor.chars() {
        match caracter {
            '"' => salida.push_str("\\\""),
            '\\' => salida.push_str("\\\\"),
            '\n' => salida.push_str("\\n"),
            '\r' => salida.push_str("\\r"),
            '\t' => salida.push_str("\\t"),
            c if (c as u32) < 0x20 => salida.push_str(&format!("\\u{:04x}", c as u32)),
            c => salida.push(c),
        }
    }
    salida.push('"');
    salida
}

/// El enlace, desarmado en partes.
///
/// No se usa ninguna biblioteca de URLs: el desarmado se hace a mano para que el
/// programa no dependa de nada externo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlAnalizada {
    pub esquema: String,
    /// Texto antes del «@», si lo hay (es la parte que engaña a la persona).
    pub usuario: Option<String>,
    pub dominio: String,
    pub puerto: Option<String>,
    pub ruta: String,
    pub consulta: String,
}

impl UrlAnalizada {
    /// Desarma el enlace en sus partes.
    ///
    /// Se imitan tres manías de los navegadores, porque si no el analizador vería un
    /// dominio distinto al que realmente abriría el navegador:
    ///
    /// 1. Se borran los tabuladores y saltos de línea (el navegador los elimina).
    /// 2. Las barras invertidas `\` cuentan como barras en `http` y `https`.
    /// 3. Las barras de más después de `://` se ignoran (`http:///sitio` es `sitio`).
    pub fn parsear(entrada: &str) -> UrlAnalizada {
        let limpio: String = entrada
            .trim()
            .chars()
            .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
            .collect();

        let (esquema, resto_original) = match limpio.find("://") {
            Some(posicion) => (
                limpio[..posicion].to_ascii_lowercase(),
                limpio[posicion + 3..].to_string(),
            ),
            None => ("http".to_string(), limpio.clone()),
        };

        // Solo en http y https la barra invertida se comporta como una barra normal,
        // y las barras de más se ignoran: http:///sitio es el sitio "sitio".
        let especial = esquema == "http" || esquema == "https";
        let mut resto = if especial {
            resto_original.replace('\\', "/")
        } else {
            resto_original
        };
        if especial {
            resto = resto.trim_start_matches('/').to_string();
        }
        let resto = resto.as_str();

        let fin_de_autoridad = resto.find(['/', '?', '#']).unwrap_or(resto.len());
        let autoridad = &resto[..fin_de_autoridad];
        let cola = &resto[fin_de_autoridad..];

        // El «@» puede venir escrito tal cual o codificado como %40.
        let minusculas = autoridad.to_ascii_lowercase();
        let posicion_arroba = minusculas.rfind('@');
        let posicion_codificado = minusculas.rfind("%40");
        let corte = match (posicion_arroba, posicion_codificado) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        let (usuario, parte_dominio) = match corte {
            Some(posicion) => {
                let despues = if minusculas[posicion..].starts_with("%40") {
                    posicion + 3
                } else {
                    posicion + 1
                };
                (
                    Some(autoridad[..posicion].to_string()),
                    &autoridad[despues..],
                )
            }
            None => (None, autoridad),
        };

        let (dominio_crudo, puerto) = separar_dominio_y_puerto(parte_dominio);
        let dominio = normalizar_dominio(&dominio_crudo);

        let sin_fragmento = cola.split('#').next().unwrap_or("");
        let (ruta, consulta) = match sin_fragmento.split_once('?') {
            Some((r, c)) => (r.to_string(), c.to_string()),
            None => (sin_fragmento.to_string(), String::new()),
        };

        UrlAnalizada {
            esquema,
            usuario,
            dominio,
            puerto,
            ruta,
            consulta,
        }
    }
}

/// Separa el dominio del puerto, teniendo en cuenta las IP entre corchetes.
fn separar_dominio_y_puerto(parte: &str) -> (String, Option<String>) {
    if let Some(resto) = parte.strip_prefix('[') {
        // Dirección IPv6 entre corchetes: [::1]:2222
        return match resto.split_once(']') {
            Some((dominio, despues)) => {
                let puerto = despues.strip_prefix(':').map(|p| p.to_string());
                (format!("[{}]", dominio), puerto)
            }
            None => (parte.to_string(), None),
        };
    }
    match parte.split_once(':') {
        Some((dominio, puerto)) => (dominio.to_string(), Some(puerto.to_string())),
        None => (parte.to_string(), None),
    }
}

/// Deja el dominio como lo vería una persona: minúsculas, sin punto final y sin `www.`.
pub fn normalizar_dominio(dominio: &str) -> String {
    let mut valor = dominio.trim().to_ascii_lowercase();
    while valor.ends_with('.') {
        valor.pop();
    }
    if let Some(resto) = valor.strip_prefix("www.") {
        valor = resto.to_string();
    }
    valor
}

/// Analiza un enlace y devuelve su veredicto.
pub fn analizar(entrada: &str) -> Informe {
    let url = UrlAnalizada::parsear(entrada);
    let dominio = url.dominio.clone();
    let dominio_minusculas = dominio.to_ascii_lowercase();
    // El texto que se busca incluye la parte antes del «@» (el usuario): ahí también
    // se pueden esconder palabras de gancho.
    let texto_buscado = format!(
        "{} {} {} {}",
        url.usuario.as_deref().unwrap_or(""),
        url.dominio,
        url.ruta,
        url.consulta
    );
    let texto_minusculas = texto_buscado.to_ascii_lowercase();
    let es_ip = es_direccion_ip(&dominio);

    let mut senales: Vec<Senal> = Vec::new();

    // 1. Sin HTTPS el tráfico se puede interceptar por el camino.
    if url.esquema != "https" {
        senales.push(Senal {
            codigo: "sin_https",
            puntos: 1,
            detalle: "No usa HTTPS: el tráfico puede interceptarse".to_string(),
        });
    }

    // 2. Una IP cruda en lugar de un dominio con nombre.
    if es_ip {
        senales.push(Senal {
            codigo: "ip_dominio",
            puntos: 2,
            detalle: "Usa una dirección IP en vez de un dominio con nombre".to_string(),
        });
    }

    // 3. El «@» esconde el dominio real detrás de uno falso.
    if url.usuario.is_some() {
        senales.push(Senal {
            codigo: "usuario_oculto",
            puntos: 2,
            detalle: "Contiene «@»: el dominio real queda escondido detrás".to_string(),
        });
    }

    // 4. Muchos subdominios: el dominio de verdad está al final de la cadena.
    if !es_ip && cantidad_etiquetas(&dominio_minusculas) >= 4 {
        senales.push(Senal {
            codigo: "subdominios",
            puntos: 1,
            detalle: "Demasiados subdominios: el dominio real está al final".to_string(),
        });
    }

    // 5. Letras camufladas: tanto la forma codificada (xn--) como el Unicode crudo.
    if dominio_minusculas.contains("xn--") {
        senales.push(Senal {
            codigo: "letras_camufladas",
            puntos: 2,
            detalle: "Punycode: el dominio usa letras codificadas".to_string(),
        });
    } else if !dominio.is_ascii() {
        senales.push(Senal {
            codigo: "letras_camufladas",
            puntos: 2,
            detalle: "Contiene letras no latinas: pueden imitar a las letras verdaderas"
                .to_string(),
        });
    }

    // 6. Acortadores: esconden a dónde lleva el enlace de verdad.
    if es_acortador(&dominio_minusculas) {
        senales.push(Senal {
            codigo: "acortador",
            puntos: 2,
            detalle: "Link acortado: el destino real está oculto".to_string(),
        });
    }

    // 7. Terminaciones baratas.
    if tiene_terminacion_sospechosa(&dominio_minusculas) {
        senales.push(Senal {
            codigo: "terminacion_rara",
            puntos: 1,
            detalle: "Terminación poco confiable".to_string(),
        });
    }

    // 8. Muchos guiones: patrón clásico de suplantación.
    if !es_ip && cantidad_guiones(&dominio_minusculas) >= 3 {
        senales.push(Senal {
            codigo: "guiones",
            puntos: 1,
            detalle: "Muchos guiones en el dominio: patrón habitual de suplantación".to_string(),
        });
    }

    // 9. Palabras de gancho en el usuario, el dominio, la ruta o la consulta.
    if let Some(palabra) = primera_palabra_gancho(&texto_minusculas) {
        senales.push(Senal {
            codigo: "palabra_gancho",
            puntos: 1,
            detalle: format!("Palabra de gancho: «{palabra}»"),
        });
    }

    // 10 y 11. Marcas imitadas y typosquatting.
    // Una marca puede tener varios sitios oficiales («mercadolibre.com» y
    // «mercadolibre.com.bo»): si el dominio es cualquiera de ellos, no se evalúa.
    let es_sitio_oficial = marcas().iter().any(|(_, oficial)| {
        dominio_minusculas == oficial.as_str()
            || dominio_minusculas.ends_with(&format!(".{oficial}"))
    });
    for (nombre, oficial) in marcas() {
        if es_sitio_oficial {
            break; // Es uno de los sitios oficiales: no se evalúa ninguna marca.
        }
        if usa_nombre_de_marca(&dominio_minusculas, nombre.as_str()) {
            senales.push(Senal {
                codigo: "marca_falsa",
                puntos: 3,
                detalle: format!(
                    "Usa el nombre de {nombre} pero no es el sitio oficial ({oficial})"
                ),
            });
            break;
        }
        if imita_una_marca(&dominio_minusculas, nombre.as_str()) {
            senales.push(Senal {
                codigo: "typosquatting",
                puntos: 3,
                detalle: format!("Imita a {oficial} con una diferencia mínima"),
            });
            break;
        }
    }

    let puntos: u32 = senales.iter().map(|senal| senal.puntos).sum();
    let nivel = Nivel::desde_puntos(puntos);

    Informe {
        url: entrada.trim().to_string(),
        dominio,
        nivel,
        puntos,
        senales,
    }
}

/// ¿El host es una dirección IP?
///
/// Cubre las cuatro notaciones que aceptan los navegadores: IPv4 con puntos (`1.2.3.4`),
/// IPv6 (`::1`), decimal (`2130706433`), hexadecimal (`0x7f000001`) y octal (`017700000001`).
pub fn es_direccion_ip(dominio: &str) -> bool {
    let limpio = dominio.trim_start_matches('[').trim_end_matches(']');
    if limpio.contains(':') {
        return true; // IPv6
    }

    // IPv4 con puntos: cuatro números entre 0 y 255.
    let partes: Vec<&str> = limpio.split('.').collect();
    if partes.len() == 4
        && partes
            .iter()
            .all(|parte| !parte.is_empty() && parte.parse::<u8>().is_ok())
    {
        return true;
    }

    // Notaciones de un solo número: decimal, hexadecimal u octal.
    if limpio.is_empty() || !limpio.chars().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    if let Some(resto) = limpio
        .strip_prefix("0x")
        .or_else(|| limpio.strip_prefix("0X"))
    {
        return !resto.is_empty() && resto.chars().all(|c| c.is_ascii_hexdigit());
    }
    if limpio.len() > 1 && limpio.starts_with('0') {
        return limpio[1..].chars().all(|c| ('0'..='7').contains(&c));
    }
    limpio.chars().all(|c| c.is_ascii_digit())
}

/// Cuántas etiquetas tiene el dominio (`a.b.c.d` son cuatro).
pub fn cantidad_etiquetas(dominio: &str) -> usize {
    dominio.split('.').filter(|parte| !parte.is_empty()).count()
}

/// Cuántos guiones tiene el dominio, sin contar los de `xn--` (que son del código).
pub fn cantidad_guiones(dominio: &str) -> usize {
    dominio
        .split('.')
        .filter(|etiqueta| !etiqueta.starts_with("xn--"))
        .map(|etiqueta| etiqueta.matches('-').count())
        .sum()
}

/// ¿El dominio es (o termina siendo) un acortador conocido?
pub fn es_acortador(dominio: &str) -> bool {
    acortadores().iter().any(|acortador| acortador == dominio)
}

/// ¿El dominio termina en una terminación poco confiable?
pub fn tiene_terminacion_sospechosa(dominio: &str) -> bool {
    terminaciones()
        .iter()
        .any(|terminacion| dominio.ends_with(terminacion.as_str()))
}

/// Explicación de cada señal en palabras llanas: qué significa y qué hacer.
///
/// Se usa con `--explain` en la terminal y se puede reutilizar en la página web.
pub const EXPLICACIONES: &[(&str, &str, &str)] = &[
    (
        "sin_https",
        "El enlace no usa HTTPS. Sin el candado, quien esté en la red puede leer lo que escribes.",
        "No escribas contraseñas ni datos de tarjeta en una página sin candado.",
    ),
    (
        "ip_dominio",
        "En vez de un nombre de dominio hay una dirección IP. Los sitios de verdad usan nombres.",
        "Mira de quién es esa IP antes de entrar: es un patrón clásico de phishing.",
    ),
    (
        "usuario_oculto",
        "El «@» separa un usuario del dominio: lo de antes es una mentira y lo de después es el destino real.",
        "Mira siempre lo que va después del último «@»: ese es el dominio de verdad.",
    ),
    (
        "subdominios",
        "El dominio tiene cuatro o más etiquetas, así que el nombre real está al final de la cadena.",
        "Lee el dominio de derecha a izquierda, separando por puntos: lo de la derecha es lo que cuenta.",
    ),
    (
        "letras_camufladas",
        "El dominio usa letras que se parecen a las verdaderas, o su forma codificada (el punycode).",
        "Un sitio de verdad no usa letras raras ni cadenas extrañas en su dirección.",
    ),
    (
        "acortador",
        "El enlace está acortado: el destino real está escondido a propósito.",
        "Pasa el cursor por encima o usa un expansor para ver a dónde lleva antes de abrirlo.",
    ),
    (
        "terminacion_rara",
        "La terminación del dominio es de las baratas, y los estafadores las compran porque cuestan poco.",
        "Un banco de verdad no usa terminaciones raras.",
    ),
    (
        "guiones",
        "El dominio encadena palabras con guiones: es la forma de imitar un nombre y llenarlo de extras.",
        "Desconfía de los dominios con muchas palabras pegadas.",
    ),
    (
        "palabra_gancho",
        "El enlace trae palabras que buscan la confianza: login, clave, verificar, urgente.",
        "Esas palabras están para que actúes por impulso. Léelo con calma antes de hacer clic.",
    ),
    (
        "marca_falsa",
        "El dominio usa el nombre de una marca conocida, pero no es el sitio oficial de esa marca.",
        "Un banco nunca manda a un dominio con otro nombre. Escribe tú la dirección oficial.",
    ),
    (
        "typosquatting",
        "El dominio imita a una marca con una diferencia mínima: una letra de más, de menos o cambiada.",
        "Si dudas, no abras el enlace: escribe tú la dirección del sitio en el navegador.",
    ),
];

/// Devuelve la explicación de una señal: qué significa y qué hacer.
pub fn explicacion(codigo: &str) -> Option<(&'static str, &'static str)> {
    EXPLICACIONES
        .iter()
        .find(|explicacion| explicacion.0 == codigo)
        .map(|explicacion| (explicacion.1, explicacion.2))
}

/// Divide el texto en segmentos alfanuméricos.
///
/// Una secuencia de letras y dígitos es un segmento; cualquier otro carácter («-», «_»,
/// «.», «/», «:», «?», «=», «&»…) es separador. Así «verificacion-clave» da dos
/// segmentos: «verificacion» y «clave».
fn segmentos_alfanumericos(texto: &str) -> Vec<&str> {
    texto
        .split(|caracter: char| !caracter.is_alphanumeric())
        .filter(|segmento| !segmento.is_empty())
        .collect()
}

/// Primera palabra de gancho encontrada (el texto llega en minúsculas).
///
/// La palabra tiene que ser **igual** a uno de los segmentos del texto: «seguridadonline»
/// no es la palabra «seguridad» y «miclave» no es la palabra «clave».
///
/// La excepción son las palabras que llevan un guion («sign-in»): al segmentar el texto
/// se partirían en dos y nunca coincidirían, así que esas se siguen buscando como
/// subcadena.
pub fn primera_palabra_gancho(texto: &str) -> Option<&'static str> {
    let segmentos = segmentos_alfanumericos(texto);
    palabras_gancho()
        .iter()
        .find(|palabra| coincide_como_palabra(texto, &segmentos, palabra))
        .map(|palabra| palabra.as_str())
}

/// ¿La palabra de gancho aparece en el texto?
///
/// Como palabra completa (igual a un segmento) o, si lleva guion, como subcadena.
fn coincide_como_palabra(texto: &str, segmentos: &[&str], palabra: &str) -> bool {
    if palabra.contains('-') {
        texto.contains(palabra)
    } else {
        segmentos.contains(&palabra)
    }
}

/// La «clave» de una etiqueta: sin guiones y en minúsculas.
///
/// Sirve para comparar nombres: `banco-union` y `bancounion` son la misma clave.
fn clave_de_marca(etiqueta: &str) -> String {
    etiqueta.replace('-', "").to_ascii_lowercase()
}

/// ¿El dominio usa el nombre de una marca en alguna de sus etiquetas?
///
/// La marca tiene que aparecer como **palabra completa** dentro de una etiqueta
/// («paypal-seguro», «bcp-verificar») o **pegada a dígitos** («paypal2»). Pegada a letras
/// no cuenta: así `applesauce.com`, `googleapis.com`, `amazonaws.com`,
/// `microsoftonline.com` y `paypalobjects.com` —que son de esas mismas empresas— dejan de
/// salir como suplantación.
///
/// Antes bastaba con que la marca fuera el principio de la etiqueta, y eso marcaba como
/// fraude media infraestructura de las marcas vigiladas; y antes de eso bastaba una
/// subcadena, que marcaba `airbnb.com` como si fuera `bnb`.
pub fn usa_nombre_de_marca(dominio: &str, nombre: &str) -> bool {
    let marca = clave_de_marca(nombre);
    if marca.is_empty() {
        return false;
    }
    dominio.split('.').any(|etiqueta| {
        let clave = etiqueta.to_ascii_lowercase();
        // Palabras completas dentro de la etiqueta: «paypal-seguro» → «paypal».
        let es_palabra = clave
            .split(|caracter: char| !caracter.is_alphanumeric())
            .filter(|segmento| !segmento.is_empty())
            .any(|segmento| clave_de_marca(segmento) == marca);
        if es_palabra {
            return true;
        }
        // Marca seguida solo de dígitos: «paypal2» engaña, «paypalobjects» no.
        match clave.strip_prefix(marca.as_str()) {
            Some(resto) => !resto.is_empty() && resto.chars().all(|c| c.is_ascii_digit()),
            None => false,
        }
    })
}

/// Normaliza los homoglifos más comunes: letras que se parecen a otras.
///
/// `rn` se lee como `m`, `vv` como `w`, y los dígitos `0 1 3 4 5 7` imitan a
/// `o l e a s t`.
pub fn normalizar_homoglifos(texto: &str) -> String {
    let mut salida = String::with_capacity(texto.len());
    let caracteres: Vec<char> = texto.chars().collect();
    let mut indice = 0;
    while indice < caracteres.len() {
        let actual = caracteres[indice];
        let siguiente = caracteres.get(indice + 1).copied();
        match (actual, siguiente) {
            ('r', Some('n')) => {
                salida.push('m');
                indice += 2;
                continue;
            }
            ('v', Some('v')) => {
                salida.push('w');
                indice += 2;
                continue;
            }
            _ => {}
        }
        salida.push(match actual {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            otro => otro,
        });
        indice += 1;
    }
    salida
}

/// Distancia entre dos textos: cuántos cambios hay que hacer para pasar de uno a otro.
///
/// Es la distancia de Damerau-Levenshtein: cuenta como un solo cambio el intercambio
/// de dos letras vecinas (`paypla` → `paypal`), que con la distancia simple serían dos.
pub fn distancia_levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }

    let mut anterior_anterior: Vec<usize> = vec![0; b.len() + 1];
    let mut anterior: Vec<usize> = (0..=b.len()).collect();
    let mut actual: Vec<usize> = vec![0; b.len() + 1];

    for (i, &caracter_a) in a.iter().enumerate() {
        actual[0] = i + 1;
        for (j, &caracter_b) in b.iter().enumerate() {
            let costo = usize::from(caracter_a != caracter_b);
            let mut valor = (actual[j] + 1)
                .min(anterior[j + 1] + 1)
                .min(anterior[j] + costo);
            // Intercambio de dos letras vecinas: cuenta como un solo cambio.
            if i > 0 && j > 0 && caracter_a == b[j - 1] && a[i - 1] == caracter_b {
                valor = valor.min(anterior_anterior[j - 1] + 1);
            }
            actual[j + 1] = valor;
        }
        anterior_anterior = anterior;
        anterior = actual.clone();
    }

    anterior[b.len()]
}

/// ¿El dominio imita a una marca con una diferencia mínima?
///
/// Se comparan la primera etiqueta del dominio con el nombre de la marca, después de
/// normalizar los homoglifos. Si la diferencia es de un solo cambio (o none), es un
/// typosquatting.
pub fn imita_una_marca(dominio: &str, nombre: &str) -> bool {
    let Some(primera) = dominio.split('.').next() else {
        return false;
    };
    if primera.is_empty() {
        return false;
    }
    let normalizado = normalizar_homoglifos(&clave_de_marca(primera));
    let marca = normalizar_homoglifos(&clave_de_marca(nombre));
    if normalizado.is_empty() || marca.is_empty() {
        return false;
    }
    // Una marca de menos de cuatro letras («bcp», «bnb») tiene demasiados parecidos:
    // cualquier dominio de tres letras casi igual daría un positivo. Esas marcas las
    // sigue cubriendo la regla de marca, que compara palabras completas.
    if marca.len() < 4 {
        return false;
    }
    // Una diferencia mínima: o es la misma marca con una letra cambiada, de más o de menos.
    distancia_levenshtein(&normalizado, &marca) <= 1
}

/// Comparación de un dominio con la marca vigilada que imita.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparacion {
    pub marca: String,
    pub oficial: String,
    pub dominio: String,
    /// Diff carácter a carácter: `[1→l]` es una sustitución, `[→x]` una inserción
    /// y `[x→]` un borrado.
    pub diff: String,
    pub coincide: bool,
}

/// Busca una marca vigilada en el dominio y devuelve el diff contra su sitio oficial.
pub fn comparar_con_oficial(entrada: &str) -> Option<Comparacion> {
    let url = UrlAnalizada::parsear(entrada);
    let dominio = url.dominio;
    if dominio.is_empty() {
        return None;
    }

    let mut mejor: Option<(usize, String, String)> = None;
    for (nombre, oficial) in marcas() {
        if dominio == *oficial || dominio.ends_with(&format!(".{oficial}")) {
            return Some(Comparacion {
                marca: nombre.clone(),
                oficial: oficial.clone(),
                dominio,
                diff: "sin diferencias".to_string(),
                coincide: true,
            });
        }
        if !usa_nombre_de_marca(&dominio, nombre) && !imita_una_marca(&dominio, nombre) {
            continue;
        }
        let primera = dominio.split('.').next().unwrap_or("");
        let distancia = distancia_levenshtein(
            &normalizar_homoglifos(&primera.replace('-', "").to_ascii_lowercase()),
            &normalizar_homoglifos(&nombre.replace('-', "").to_ascii_lowercase()),
        );
        let candidato = (distancia, nombre.clone(), oficial.clone());
        if mejor.as_ref().map_or(true, |actual| candidato.0 < actual.0) {
            mejor = Some(candidato);
        }
    }

    let (_, marca, oficial) = mejor?;
    let diff = diff_dominios(&dominio, &oficial);
    Some(Comparacion {
        marca,
        oficial,
        dominio,
        diff,
        coincide: false,
    })
}

/// Diff de dos textos con la misma idea que la distancia de edición: una sustitución
/// cuesta uno y se prefiere a borrar y volver a insertar.
fn diff_dominios(dominio: &str, oficial: &str) -> String {
    let a: Vec<char> = dominio.chars().collect();
    let b: Vec<char> = oficial.chars().collect();
    let mut tabla = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, fila) in tabla.iter_mut().enumerate() {
        fila[0] = i;
    }
    for (j, celda) in tabla[0].iter_mut().enumerate() {
        *celda = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let coste = usize::from(a[i - 1] != b[j - 1]);
            tabla[i][j] = (tabla[i - 1][j - 1] + coste)
                .min(tabla[i - 1][j] + 1)
                .min(tabla[i][j - 1] + 1);
        }
    }

    let mut i = a.len();
    let mut j = b.len();
    let mut piezas: Vec<String> = Vec::new();
    while i > 0 || j > 0 {
        if i > 0 && j > 0 && a[i - 1] == b[j - 1] {
            piezas.push(a[i - 1].to_string());
            i -= 1;
            j -= 1;
        } else if i > 0 && j > 0 && tabla[i][j] == tabla[i - 1][j - 1] + 1 {
            piezas.push(format!("[{}→{}]", a[i - 1], b[j - 1]));
            i -= 1;
            j -= 1;
        } else if i > 0 && tabla[i][j] == tabla[i - 1][j] + 1 {
            piezas.push(format!("[{}→]", a[i - 1]));
            i -= 1;
        } else {
            piezas.push(format!("[→{}]", b[j - 1]));
            j -= 1;
        }
    }
    piezas.reverse();
    piezas.concat()
}

/// Un enlace de la demostración con su veredicto esperado y la nota que se explica.
pub struct CasoDemo {
    pub url: &'static str,
    pub esperado: Nivel,
    pub nota: &'static str,
}

/// Los seis enlaces de la demostración.
pub const CASOS_DEMO: &[CasoDemo] = &[
    CasoDemo {
        url: "http://paypa1.com/login/verify",
        esperado: Nivel::Alto,
        nota: "El «1» imita la «l» de PayPal: typosquatting.",
    },
    CasoDemo {
        url: "http://paypal.secure-verify-login.com/account",
        esperado: Nivel::Alto,
        nota: "Usa el nombre de PayPal pero el dominio real termina en .com.",
    },
    CasoDemo {
        url: "http://192.168.56.101/wp-login.php",
        esperado: Nivel::Medio,
        nota: "Login de WordPress servido desde una IP cruda.",
    },
    CasoDemo {
        url: "https://www.bancounion.com.bo/verificacion-clave",
        esperado: Nivel::Bajo,
        nota: "Sitio real: el analizador lo marca por las palabras de la ruta (falso positivo).",
    },
    CasoDemo {
        url: "https://www.bancounion.com.bo/",
        esperado: Nivel::Bajo,
        nota: "Sitio real del banco: ninguna señal sospechosa.",
    },
    CasoDemo {
        url: "https://www.google.com",
        esperado: Nivel::Bajo,
        nota: "Sitio legítimo: ninguna señal sospechosa.",
    },
];

#[cfg(test)]
mod pruebas {
    use super::*;

    fn codigos(informe: &Informe) -> Vec<&str> {
        informe.senales.iter().map(|senal| senal.codigo).collect()
    }

    fn puntos_de(informe: &Informe, codigo: &str) -> u32 {
        informe
            .senales
            .iter()
            .find(|senal| senal.codigo == codigo)
            .unwrap_or_else(|| panic!("falta la señal {codigo}"))
            .puntos
    }

    fn detalle_de(informe: &Informe, codigo: &str) -> String {
        informe
            .senales
            .iter()
            .find(|senal| senal.codigo == codigo)
            .unwrap_or_else(|| panic!("falta la señal {codigo}"))
            .detalle
            .clone()
    }

    // ---------------------------------------------------------------- reglas

    #[test]
    fn detecta_que_no_usa_https() {
        let informe = analizar("http://ejemplo.com");
        assert_eq!(informe.senales[0].codigo, "sin_https");
        assert_eq!(informe.senales[0].puntos, 1);
    }

    #[test]
    fn con_https_no_aparece_la_senal_de_https() {
        let informe = analizar("https://ejemplo.com");
        assert!(!codigos(&informe).contains(&"sin_https"));
    }

    #[test]
    fn detecta_ip_con_puntos() {
        let informe = analizar("https://192.168.1.10/login");
        assert!(codigos(&informe).contains(&"ip_dominio"));
        assert_eq!(puntos_de(&informe, "ip_dominio"), 2);
    }

    #[test]
    fn detecta_ip_en_decimal() {
        let informe = analizar("https://2130706433/login");
        assert!(codigos(&informe).contains(&"ip_dominio"));
    }

    #[test]
    fn detecta_ip_en_hexadecimal() {
        let informe = analizar("https://0x7f000001/login");
        assert!(codigos(&informe).contains(&"ip_dominio"));
    }

    #[test]
    fn detecta_ip_en_octal() {
        let informe = analizar("https://017700000001/login");
        assert!(codigos(&informe).contains(&"ip_dominio"));
    }

    #[test]
    fn detecta_ip_en_ipv6() {
        let informe = analizar("https://[::1]/login");
        assert!(codigos(&informe).contains(&"ip_dominio"));
    }

    #[test]
    fn una_ip_no_cuenta_como_subdominios() {
        let informe = analizar("https://192.168.1.10/");
        assert!(!codigos(&informe).contains(&"subdominios"));
    }

    #[test]
    fn detecta_el_arroba_que_esconde_el_destino() {
        let informe = analizar("http://banco.com@banco-falso.com/");
        assert!(codigos(&informe).contains(&"usuario_oculto"));
        assert_eq!(puntos_de(&informe, "usuario_oculto"), 2);
    }

    #[test]
    fn detecta_el_arroba_codificado() {
        let informe = analizar("http://banco.com%40banco-falso.com/");
        assert!(codigos(&informe).contains(&"usuario_oculto"));
        assert_eq!(informe.dominio, "banco-falso.com");
    }

    #[test]
    fn el_arroba_no_esconde_el_dominio_real() {
        let url = UrlAnalizada::parsear("http://banco.com@banco-falso.com/x");
        assert_eq!(url.usuario.as_deref(), Some("banco.com"));
        assert_eq!(url.dominio, "banco-falso.com");
    }

    #[test]
    fn detecta_demasiados_subdominios() {
        let informe = analizar("https://login.banco.com.seguro.servidor.com/");
        assert!(codigos(&informe).contains(&"subdominios"));
    }

    #[test]
    fn detecta_punycode() {
        let informe = analizar("https://xn--80ak6aa92e.com/");
        assert!(codigos(&informe).contains(&"letras_camufladas"));
    }

    #[test]
    fn detecta_letras_no_latinas() {
        let informe = analizar("https://p\u{0430}ypal.com/");
        assert!(codigos(&informe).contains(&"letras_camufladas"));
    }

    #[test]
    fn detecta_acortador() {
        let informe = analizar("http://bit.ly/3xAbCdE");
        assert!(codigos(&informe).contains(&"acortador"));
        assert_eq!(puntos_de(&informe, "acortador"), 2);
    }

    #[test]
    fn detecta_terminacion_rara() {
        let informe = analizar("https://banco-verificacion.xyz/");
        assert!(codigos(&informe).contains(&"terminacion_rara"));
    }

    #[test]
    fn detecta_muchos_guiones() {
        let informe = analizar("https://banco-seguro-verificacion-cuenta.com/");
        assert!(codigos(&informe).contains(&"guiones"));
    }

    #[test]
    fn los_guiones_del_punycode_no_cuentan() {
        let informe = analizar("https://xn--pypal-4ve.com/");
        assert!(!codigos(&informe).contains(&"guiones"));
    }

    #[test]
    fn detecta_palabra_de_gancho() {
        let informe = analizar("https://sitio-real.com/login");
        assert!(codigos(&informe).contains(&"palabra_gancho"));
    }

    #[test]
    fn la_palabra_de_gancho_tiene_que_ser_una_palabra_completa() {
        // «login» es un segmento exacto de la ruta: sí cuenta.
        let informe = analizar("http://paypa1.com/login/verify");
        assert!(codigos(&informe).contains(&"palabra_gancho"));
        assert_eq!(
            detalle_de(&informe, "palabra_gancho"),
            "Palabra de gancho: «login»"
        );
    }

    #[test]
    fn la_palabra_de_gancho_se_ve_en_un_dominio_con_guiones() {
        let informe = analizar("http://paypal.secure-verify-login.com/account");
        assert!(codigos(&informe).contains(&"palabra_gancho"));
        assert_eq!(
            detalle_de(&informe, "palabra_gancho"),
            "Palabra de gancho: «login»"
        );
    }

    #[test]
    fn la_palabra_de_gancho_reconoce_un_segmento_exacto_de_la_ruta() {
        // «clave» es un segmento exacto: la ruta sí es sospechosa.
        let informe = analizar("https://www.bancounion.com.bo/verificacion-clave");
        assert!(codigos(&informe).contains(&"palabra_gancho"));
        assert_eq!(
            detalle_de(&informe, "palabra_gancho"),
            "Palabra de gancho: «clave»"
        );
    }

    #[test]
    fn una_palabra_dentro_de_otra_no_cuenta() {
        // «seguridadonline» no es la palabra «seguridad».
        let informe = analizar("https://seguridadonline.com/");
        assert!(
            !codigos(&informe).contains(&"palabra_gancho"),
            "no debería marcar «seguridad» dentro de «seguridadonline»: {:?}",
            informe.senales
        );
    }

    #[test]
    fn una_clave_dentro_del_dominio_no_cuenta() {
        // «miclave» no es la palabra «clave».
        let informe = analizar("https://miclave.com/");
        assert!(
            !codigos(&informe).contains(&"palabra_gancho"),
            "no debería marcar «clave» dentro de «miclave»: {:?}",
            informe.senales
        );
    }

    #[test]
    fn una_palabra_con_guion_se_busca_como_subcadena() {
        // Excepción: «sign-in» se partiría en dos segmentos y nunca coincidiría.
        let informe = analizar("https://ejemplo.com/sign-in");
        assert!(codigos(&informe).contains(&"palabra_gancho"));
        assert_eq!(
            detalle_de(&informe, "palabra_gancho"),
            "Palabra de gancho: «sign-in»"
        );
    }

    #[test]
    fn la_parte_antes_del_arroba_tambien_se_inspecciona() {
        let informe = analizar("http://actualizar-cuenta@ejemplo.com/");
        assert!(codigos(&informe).contains(&"palabra_gancho"));
        assert_eq!(
            detalle_de(&informe, "palabra_gancho"),
            "Palabra de gancho: «actualizar»"
        );
        // La señal del «@» sigue intacta.
        assert!(codigos(&informe).contains(&"usuario_oculto"));
        assert_eq!(puntos_de(&informe, "usuario_oculto"), 2);
    }

    #[test]
    fn el_sitio_real_del_banco_no_da_ninguna_senal() {
        let informe = analizar("https://www.bancounion.com.bo/");
        assert_eq!(informe.nivel, Nivel::Bajo);
        assert!(
            informe.senales.is_empty(),
            "un sitio real no debería dar señales: {:?}",
            informe.senales
        );
    }

    #[test]
    fn detecta_marca_falsa() {
        let informe = analizar("http://paypal.secure-verify-login.com/account");
        assert!(codigos(&informe).contains(&"marca_falsa"));
        assert_eq!(puntos_de(&informe, "marca_falsa"), 3);
    }

    #[test]
    fn la_marca_dentro_de_una_etiqueta_larga_tambien_cuenta() {
        let informe = analizar("https://secure-paypal-verificacion.com/");
        assert!(codigos(&informe).contains(&"marca_falsa"));
    }

    #[test]
    fn detecta_typosquatting_con_digito() {
        let informe = analizar("http://paypa1.com/login/verify");
        assert!(codigos(&informe).contains(&"typosquatting"));
        assert_eq!(puntos_de(&informe, "typosquatting"), 3);
    }

    #[test]
    fn detecta_typosquatting_con_letra_de_mas() {
        let informe = analizar("http://paypail.com/");
        assert!(codigos(&informe).contains(&"typosquatting"));
    }

    #[test]
    fn detecta_typosquatting_con_letra_de_menos() {
        let informe = analizar("http://paypl.com/");
        assert!(codigos(&informe).contains(&"typosquatting"));
    }

    #[test]
    fn detecta_typosquatting_con_letras_intercambiadas() {
        let informe = analizar("http://paypla.com/");
        assert!(codigos(&informe).contains(&"typosquatting"));
    }

    #[test]
    fn detecta_typosquatting_con_homoglofos() {
        let informe = analizar("http://vvhatsapp.com/");
        assert!(codigos(&informe).contains(&"typosquatting"));
    }

    #[test]
    fn la_marca_oficial_no_da_problemas() {
        let informe = analizar("https://www.paypal.com/");
        assert!(!codigos(&informe).contains(&"marca_falsa"));
        assert!(!codigos(&informe).contains(&"typosquatting"));
    }

    #[test]
    fn la_marca_dentro_de_un_sitio_oficial_no_da_problemas() {
        let informe = analizar("https://www.bancounion.com.bo/");
        assert!(!codigos(&informe).contains(&"marca_falsa"));
        assert!(!codigos(&informe).contains(&"typosquatting"));
    }

    #[test]
    fn los_bancos_bolivianos_estan_vigilados() {
        for (nombre, _) in [("bcp.com.bo", "bcp"), ("bnb.com.bo", "bnb")] {
            let informe = analizar(&format!("https://{nombre}/"));
            assert!(
                !codigos(&informe).contains(&"marca_falsa"),
                "{nombre} no debería dar señal de marca falsa"
            );
        }
        let informe = analizar("https://bcp-secure-verificacion.com.bo/");
        assert!(codigos(&informe).contains(&"marca_falsa"));
    }

    // ------------------------------------------------------------- umbrales

    #[test]
    fn los_umbrales_son_5_mas_alto_y_3_a_4_medio() {
        assert_eq!(Nivel::desde_puntos(0), Nivel::Bajo);
        assert_eq!(Nivel::desde_puntos(2), Nivel::Bajo);
        assert_eq!(Nivel::desde_puntos(3), Nivel::Medio);
        assert_eq!(Nivel::desde_puntos(4), Nivel::Medio);
        assert_eq!(Nivel::desde_puntos(5), Nivel::Alto);
        assert_eq!(Nivel::desde_puntos(9), Nivel::Alto);
    }

    #[test]
    fn el_puntaje_es_la_suma_de_las_senales() {
        let informe = analizar("http://paypa1.com/login/verify");
        let suma: u32 = informe.senales.iter().map(|senal| senal.puntos).sum();
        assert_eq!(informe.puntos, suma);
        assert_eq!(informe.nivel, Nivel::Alto);
    }

    fn banda_de(nivel: Nivel) -> (u32, u32) {
        match nivel {
            Nivel::Bajo => (0, 44),
            Nivel::Medio => (45, 77),
            Nivel::Alto => (78, 100),
        }
    }

    fn informe_con_pesos(pesos: &[u32]) -> Informe {
        let puntos: u32 = pesos.iter().sum();
        Informe {
            url: "http://ejemplo.test/".to_string(),
            dominio: "ejemplo.test".to_string(),
            nivel: Nivel::desde_puntos(puntos),
            puntos,
            senales: pesos
                .iter()
                .map(|peso| Senal {
                    codigo: "prueba",
                    puntos: *peso,
                    detalle: String::new(),
                })
                .collect(),
        }
    }

    /// Todas las formas de sumar `puntos` con señales de 1, 2 o 3 puntos.
    fn particiones(puntos: u32) -> Vec<Vec<u32>> {
        fn buscar(restante: u32, maximo: u32, actual: &mut Vec<u32>, salida: &mut Vec<Vec<u32>>) {
            if restante == 0 {
                salida.push(actual.clone());
                return;
            }
            for peso in (1..=3)
                .rev()
                .filter(|peso| *peso <= restante && *peso <= maximo)
            {
                actual.push(peso);
                buscar(restante - peso, peso, actual, salida);
                actual.pop();
            }
        }
        let mut salida = Vec::new();
        buscar(puntos, 3, &mut Vec::new(), &mut salida);
        salida
    }

    #[test]
    fn el_puntaje_respeta_la_banda_de_su_nivel_y_alto_nunca_es_baja() {
        for puntos in 0..=12 {
            for pesos in particiones(puntos) {
                let informe = informe_con_pesos(&pesos);
                let (minimo, maximo) = banda_de(informe.nivel);
                let puntaje = informe.puntaje();
                assert!(
                    (minimo..=maximo).contains(&puntaje),
                    "puntaje {puntaje} fuera de {minimo}..={maximo} para {:?} con {:?}",
                    informe.nivel,
                    pesos
                );
                if informe.nivel == Nivel::Alto {
                    assert_ne!(
                        informe.confianza(),
                        Confianza::Baja,
                        "un veredicto ALTO no puede tener confianza baja: {pesos:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn la_demo_tiene_la_confianza_prometida() {
        let esperadas = [
            Confianza::Alta,
            Confianza::Alta,
            Confianza::Media,
            Confianza::Baja,
            Confianza::Baja,
            Confianza::Baja,
        ];
        assert_eq!(CASOS_DEMO.len(), esperadas.len());
        for (caso, esperada) in CASOS_DEMO.iter().zip(esperadas) {
            assert_eq!(
                analizar(caso.url).confianza(),
                esperada,
                "confianza inesperada para {}",
                caso.url
            );
        }
    }

    // ------------------------------------------------------------- robustez

    #[test]
    fn una_entrada_vacia_no_entra_en_panico() {
        let informe = analizar("");
        assert_eq!(informe.nivel, Nivel::Bajo);
        assert_eq!(informe.dominio, "");
    }

    #[test]
    fn un_enlace_sin_dominio_no_entra_en_panico() {
        for entrada in ["http://", "https://", "http://:80", "http://@", "http://@@"] {
            let informe = analizar(entrada);
            assert!(informe.dominio.is_empty(), "entrada: {entrada}");
            assert!(informe.puntos <= 30, "entrada: {entrada}");
        }
    }

    #[test]
    fn una_entrada_muy_larga_no_entra_en_panico() {
        let entrada = format!("http://{}.com/login", "a".repeat(50_000));
        let informe = analizar(&entrada);
        assert!(!informe.dominio.is_empty());
    }

    #[test]
    fn caracteres_raros_no_entran_en_panico() {
        for entrada in [
            "http://exa mple.com/",
            "http://[",
            "http://[::1",
            "http://%",
            "http://%zz",
            "http://xn--",
            "ht!tp://x",
            "://",
            "http://a..b",
            "http://..",
            "http://.",
        ] {
            let informe = analizar(entrada);
            assert!(informe.puntos <= 30, "entrada: {entrada}");
        }
    }

    #[test]
    fn un_solo_esquema_se_trata_como_http() {
        let url = UrlAnalizada::parsear("ejemplo.com/hola");
        assert_eq!(url.esquema, "http");
        assert_eq!(url.dominio, "ejemplo.com");
        assert_eq!(url.ruta, "/hola");
    }

    #[test]
    fn las_mayusculas_no_engañan_al_analizador() {
        let url = UrlAnalizada::parsear("HTTPS://WWW.Ejemplo.COM/LOGIN");
        assert_eq!(url.esquema, "https");
        assert_eq!(url.dominio, "ejemplo.com");
        assert_eq!(url.ruta, "/LOGIN");
    }

    #[test]
    fn el_puerto_no_forma_parte_del_dominio() {
        let url = UrlAnalizada::parsear("http://paypa1.com:8080/login");
        assert_eq!(url.dominio, "paypa1.com");
        assert_eq!(url.puerto.as_deref(), Some("8080"));
    }

    #[test]
    fn el_punto_final_del_dominio_se_quita() {
        let url = UrlAnalizada::parsear("http://paypa1.com./login");
        assert_eq!(url.dominio, "paypa1.com");
    }

    #[test]
    fn las_barras_de_mas_no_esconden_el_dominio() {
        let url = UrlAnalizada::parsear("http:///paypa1.com/login");
        assert_eq!(url.dominio, "paypa1.com");
        let informe = analizar("http:///paypa1.com/login");
        assert_eq!(informe.nivel, Nivel::Alto);
    }

    #[test]
    fn los_tabuladores_se_borran_como_en_el_navegador() {
        let url = UrlAnalizada::parsear("http://exa\tmple.com/");
        assert_eq!(url.dominio, "example.com");
    }

    #[test]
    fn la_barra_invertida_ends_la_autoridad_como_en_el_navegador() {
        let url = UrlAnalizada::parsear("http://evil.com\\@paypa1.com/");
        assert_eq!(url.dominio, "evil.com");
    }

    #[test]
    fn las_terminaciones_dobles_no_se_confunden() {
        let url = UrlAnalizada::parsear("https://www.bancounion.com.bo/");
        assert_eq!(url.dominio, "bancounion.com.bo");
        assert_eq!(cantidad_etiquetas(&url.dominio), 3);
    }

    // ------------------------------------------------------------ auxiliares

    #[test]
    fn la_distancia_de_levenshtein_cuenta_las_letras() {
        assert_eq!(distancia_levenshtein("paypal", "paypal"), 0);
        assert_eq!(distancia_levenshtein("paypal", "paypa1"), 1);
        assert_eq!(distancia_levenshtein("paypal", "paypai"), 1);
        assert_eq!(distancia_levenshtein("paypal", "paypl"), 1);
        assert_eq!(distancia_levenshtein("paypal", "paypla"), 1);
        assert_eq!(distancia_levenshtein("paypal", "otro"), 6);
    }

    #[test]
    fn los_homoglifos_se_normalizan() {
        assert_eq!(normalizar_homoglifos("rnicrosoft"), "microsoft");
        assert_eq!(normalizar_homoglifos("vvhatsapp"), "whatsapp");
        assert_eq!(normalizar_homoglifos("micros0ft"), "microsoft");
    }

    #[test]
    fn el_json_escapa_las_comillas_y_los_saltos_de_linea() {
        assert_eq!(cadena_json("a\"b\\c\nd\te\r"), r#""a\"b\\c\nd\te\r""#);
    }

    #[test]
    fn el_json_escapa_los_caracteres_de_control() {
        // Un carácter de control no puede ir suelto dentro de un JSON.
        assert_eq!(cadena_json("\u{1}"), r#""\u0001""#);
        assert_eq!(cadena_json("\u{1f}"), r#""\u001f""#);
    }

    #[test]
    fn el_json_conserva_el_unicode_y_los_emoji() {
        // Las letras no latinas y los emoji se dejan tal cual: el JSON los admite en UTF-8.
        assert_eq!(
            cadena_json("paypa\u{0430}l.com/\u{1f600}"),
            "\"paypa\u{0430}l.com/\u{1f600}\""
        );
    }

    #[test]
    fn el_json_del_informe_aguanta_un_enlace_con_emoji_y_comillas() {
        let informe = analizar("https://ejemplo.com/\u{1f600}?a=\"b\"&c=\\");
        let json = informe.a_json();
        assert!(
            json.contains("\\\"b\\\""),
            "las comillas deben ir escapadas"
        );
        assert!(json.contains("\u{1f600}"), "el emoji debe quedar tal cual");
        // Cada llave del informe va entre comillas y el objeto cierra bien.
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert_eq!(json.matches("\"codigo\"").count(), informe.senales.len());
    }

    #[test]
    fn el_json_escapa_las_barras_invertidas() {
        // Una barra invertida en el dominio es el truco de «evil.com\@paypa1.com».
        let informe = analizar("http://evil.com\\@paypa1.com/");
        let json = informe.a_json();
        assert!(json.contains("\\\\"), "la barra invertida debe ir escapada");
    }

    #[test]
    fn cada_senal_tiene_su_explicacion() {
        // Si mañana se agrega una señal sin explicación, esta prueba se entera.
        for caso in CASOS_DEMO {
            for senal in &analizar(caso.url).senales {
                assert!(
                    explicacion(senal.codigo).is_some(),
                    "falta la explicación de {}",
                    senal.codigo
                );
            }
        }
        assert_eq!(EXPLICACIONES.len(), 11, "deben ser las once señales");
    }

    /// Una URL por señal: cada regla tiene que poder dispararse alguna vez.
    const CASOS_COBERTURA: [(&str, &str); 11] = [
        ("http://ejemplo.com/x", "sin_https"),
        ("http://192.168.56.101/x", "ip_dominio"),
        ("http://usuario@ejemplo.com/", "usuario_oculto"),
        ("https://a.b.c.ejemplo.com/", "subdominios"),
        ("https://xn--e1awd7f.com/", "letras_camufladas"),
        ("https://bit.ly/abc", "acortador"),
        ("https://sitio.xyz/", "terminacion_rara"),
        ("https://mi-sitio-seguro-verificar.com/", "guiones"),
        ("https://ejemplo.com/login/verify", "palabra_gancho"),
        (
            "http://paypal.secure-verify-login.com/account",
            "marca_falsa",
        ),
        ("http://paypa1.com/login/verify", "typosquatting"),
    ];

    #[test]
    fn cada_regla_se_puede_disparar_y_tiene_explicacion() {
        let mut emitidos: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();

        for (url, esperado) in CASOS_COBERTURA {
            let senales = analizar(url).senales;
            assert!(
                senales.iter().any(|senal| senal.codigo == esperado),
                "la señal {esperado} no se disparó con {url}"
            );
            for senal in &senales {
                assert!(
                    explicacion(senal.codigo).is_some(),
                    "falta la explicación de {}",
                    senal.codigo
                );
                emitidos.insert(senal.codigo);
            }
        }

        // Las señales que el analizador puede emitir son exactamente las declaradas.
        let declarados: std::collections::BTreeSet<&str> = EXPLICACIONES
            .iter()
            .map(|explicacion| explicacion.0)
            .collect();
        assert_eq!(
            emitidos, declarados,
            "las explicaciones no coinciden con las señales del analizador"
        );

        // Ninguna explicación puede estar vacía.
        for (codigo, titulo, detalle) in EXPLICACIONES {
            assert!(
                !titulo.trim().is_empty(),
                "explicación sin título: {codigo}"
            );
            assert!(
                !detalle.trim().is_empty(),
                "explicación sin detalle: {codigo}"
            );
        }
    }

    #[test]
    fn la_marca_tiene_que_ser_una_palabra_del_dominio() {
        // El falso positivo que se corrigió: «bnb» estaba dentro de «airbnb».
        for url in [
            "https://airbnb.com/",
            "https://www.airbnb.com/",
            "https://airbnb.com.bo/",
            "https://pineapple.com/",
            "https://www.bancounion.com.bo/",
            "https://bnb.com.bo/",
        ] {
            let senales = analizar(url).senales;
            assert!(
                !senales.iter().any(|senal| senal.codigo == "marca_falsa"),
                "{url} no debe marcarse como marca falsa"
            );
        }
    }

    #[test]
    fn las_marcas_se_siguen_detectando() {
        for url in [
            "https://paypal-seguro.com/",
            "https://paypal2.com/",
            "https://bcp-verificar.com/",
            "https://bnb-seguro.com/",
            "https://bancoestado-verifica.com/",
        ] {
            let senales = analizar(url).senales;
            assert!(
                senales.iter().any(|senal| senal.codigo == "marca_falsa"),
                "{url} debe marcarse como marca falsa"
            );
        }
    }

    #[test]
    fn una_marca_pegada_a_otra_palabra_no_se_marca() {
        // Límite conocido y asumido: la marca tiene que ser una palabra de la etiqueta o
        // ir seguida solo de dígitos. «paypalseguro» se parece a un ataque, pero aceptar
        // cualquier prefijo marcaba como fraude la infraestructura real de esas marcas
        // («googleapis», «amazonaws», «applesauce», «paypalobjects»).
        for url in [
            "https://paypalseguro.com/",
            "https://googleapis.com/",
            "https://amazonaws.com/",
            "https://applesauce.com/",
        ] {
            let senales = analizar(url).senales;
            assert!(
                !senales.iter().any(|senal| senal.codigo == "marca_falsa"),
                "{url} no debe marcarse como marca falsa"
            );
        }
    }

    #[test]
    fn una_marca_pegada_al_final_no_se_marca() {
        // Límite conocido y asumido: la marca tiene que aparecer al principio de la
        // etiqueta o como palabra separada. «mypaypal» se parece mucho a un ataque a
        // PayPal, pero aceptarlo volvería a marcar «pineapple» como si fuera «apple».
        let senales = analizar("https://mypaypal.com/").senales;
        assert!(
            !senales.iter().any(|senal| senal.codigo == "marca_falsa"),
            "una marca pegada al final no se marca: es un límite conocido"
        );
    }

    #[test]
    fn las_marcas_cortas_no_generan_typosquatting() {
        // Con tres letras hay demasiados parecidos: «bmb» no es un ataque a «bnb».
        let senales = analizar("http://bmb.com/").senales;
        assert!(
            !senales.iter().any(|senal| senal.codigo == "typosquatting"),
            "una marca de tres letras no debe producir typosquatting"
        );
        // Con una marca larga, sí.
        let senales = analizar("http://paypa1.com/").senales;
        assert!(
            senales.iter().any(|senal| senal.codigo == "typosquatting"),
            "paypa1 debe detectarse como typosquatting"
        );
    }

    #[test]
    fn el_json_escapa_las_comillas() {
        assert_eq!(cadena_json("a\"b\\c\nd"), r#""a\"b\\c\nd""#);
    }

    #[test]
    fn el_json_del_informe_tiene_la_forma_esperada() {
        let json = analizar("http://paypa1.com/login/verify").a_json();
        assert!(json.starts_with('{'));
        assert!(json.ends_with('}'));
        assert!(json.contains("\"nivel\":\"alto\""));
        assert!(json.contains("\"codigo\":\"typosquatting\""));
    }

    #[test]
    fn la_comparacion_marca_la_sustitucion_1_por_l() {
        let comparacion = comparar_con_oficial("http://paypa1.com/login").unwrap();
        assert_eq!(comparacion.dominio, "paypa1.com");
        assert_eq!(comparacion.oficial, "paypal.com");
        assert_eq!(comparacion.marca, "paypal");
        assert!(!comparacion.coincide);
        assert_eq!(comparacion.diff, "paypa[1→l].com");
    }

    #[test]
    fn la_comparacion_reconoce_el_sitio_oficial_y_la_ausencia_de_marca() {
        let oficial = comparar_con_oficial("https://www.paypal.com/").unwrap();
        assert!(oficial.coincide);
        assert_eq!(oficial.oficial, "paypal.com");
        assert_eq!(comparar_con_oficial("https://example.com/"), None);
    }

    #[test]
    fn los_casos_de_la_demo_cumplen_lo_prometido() {
        for caso in CASOS_DEMO {
            let informe = analizar(caso.url);
            assert_eq!(
                informe.nivel, caso.esperado,
                "veredicto inesperado para {}: {:?}",
                caso.url, informe.senales
            );
        }
    }
}
