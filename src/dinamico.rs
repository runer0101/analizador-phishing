//! Inspector dinámico: abre el enlace de verdad y dice a dónde va.
//!
//! A diferencia del analizador estático, este módulo **sí** establece conexiones. Por eso
//! todo pasa por tres guardas:
//!
//! 1. Solo `http` y `https`: nada de `file:`, `ftp:`, `data:` ni `javascript:`.
//! 2. Ningún destino de red privada, loopback ni link-local. Un enlace de phishing no
//!    puede usar esta herramienta para mirar dentro de la red de quien la ejecuta.
//! 3. La dirección IP que se valida es la que se usa: se pasa a `curl` con `--resolve`,
//!    así una segunda resolución no puede cambiar el destino (rebinding).
//!
//! No ejecuta JavaScript ni interpreta el contenido: solo lee cabeceras y el código de
//! estado de cada salto.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::process::Command;

/// Cuántas redirecciones se siguen como máximo.
pub const MAX_SALTOS: usize = 5;
/// Segundos por salto.
pub const TIEMPO_MAXIMO: u32 = 10;
/// Segundos para la cadena entera: cinco saltos de diez serían cincuenta.
pub const TIEMPO_TOTAL: u64 = 20;
/// Bytes de cuerpo que se aceptan antes de cortar la conexión.
pub const TAMANO_MAXIMO: u64 = 1_048_576;
/// Agente con el que se presenta: identificable y honesto.
const AGENTE: &str = "phishing-inspector/0.1 (laboratorio autorizado)";

/// Un destino ya validado y con su dirección IP fijada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destino {
    pub esquema: String,
    pub host: String,
    pub puerto: u16,
    pub ip: IpAddr,
}

/// Un salto de la cadena de redirecciones.
#[derive(Debug, Clone)]
pub struct Salto {
    pub url: String,
    pub estado: u16,
    pub ip: IpAddr,
    pub servidor: Option<String>,
    pub tipo: Option<String>,
    pub certificado_invalido: bool,
    pub location: Option<String>,
}

/// El resultado completo de seguir el enlace.
#[derive(Debug, Clone)]
pub struct Inspeccion {
    pub saltos: Vec<Salto>,
    pub final_url: String,
    /// Qué cortó la cadena, si algo la cortó: un bucle o el tope de saltos.
    pub nota: Option<String>,
}

/// Qué destinos se permiten. Por defecto, ninguno privado.
#[derive(Debug, Clone, Copy, Default)]
pub struct Politica {
    pub permitir_red_privada: bool,
}

/// ¿Esta dirección pertenece a un rango que no se debe alcanzar?
///
/// Se enumeran los bloques reservados a mano porque `Ipv4Addr::is_private` no cubre
/// loopback, link-local, CGNAT ni los rangos de documentación.
pub fn es_ip_prohibida(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => es_v4_prohibida(v4),
        IpAddr::V6(v6) => es_v6_prohibida(v6),
    }
}

fn es_v4_prohibida(ip: Ipv4Addr) -> bool {
    let octetos = ip.octets();
    let bloque = |a: u8, b: u8| octetos[0] == a && octetos[1] & 0b1111_0000 == b;
    ip.is_loopback()                       // 127.0.0.0/8
        || ip.is_private()                  // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local()               // 169.254.0.0/16
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()              // 0.0.0.0
        || bloque(100, 64)                  // 100.64.0.0/10, CGNAT
        || bloque(192, 0)                   // 192.0.0.0/24
        || bloque(198, 18)                  // 198.18.0.0/15, pruebas
        || octetos[0] >= 224 // multicast y reservado
}

fn es_v6_prohibida(ip: Ipv6Addr) -> bool {
    let segmentos = ip.segments();
    // IPv4 mapeada: se decide por la dirección v4 que lleva dentro.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return es_v4_prohibida(v4);
    }
    ip.is_loopback()                        // ::1
        || ip.is_unspecified()              // ::
        || segmentos[0] & 0xfe00 == 0xfc00 // fc00::/7, direcciones locales
        || segmentos[0] & 0xffc0 == 0xfe80 // fe80::/10, link-local
        || segmentos[0] & 0xff00 == 0xff00 // ff00::/8, multicast
}

/// Separa una URL en esquema, host, puerto y ruta. No resuelve nada.
fn descomponer(entrada: &str) -> Result<(String, String, u16, String), String> {
    let texto = entrada.trim();
    if texto.is_empty() {
        return Err("la dirección está vacía".to_string());
    }
    let (esquema, resto) = match texto.split_once("://") {
        Some((esquema, resto)) => (esquema.to_ascii_lowercase(), resto),
        None => (String::from("http"), texto),
    };
    if esquema != "http" && esquema != "https" {
        return Err(format!(
            "solo se abren enlaces http o https; «{esquema}» no"
        ));
    }
    let puerto_por_defecto = if esquema == "https" { 443 } else { 80 };

    // Se corta en la primera barra, interrogante o almohadilla: eso ya es ruta.
    let fin_autoridad = resto.find(['/', '?', '#']).unwrap_or(resto.len());
    let (autoridad, resto_ruta) = resto.split_at(fin_autoridad);
    let ruta = if resto_ruta.is_empty() {
        String::from("/")
    } else {
        resto_ruta.to_string()
    };

    // Las credenciales en la URL se descartan: no se envían a nadie.
    let autoridad = autoridad
        .rsplit_once('@')
        .map_or(autoridad, |(_, tras)| tras);
    if autoridad.is_empty() {
        return Err("la dirección no tiene dominio".to_string());
    }

    let (host, puerto) = if let Some(resto) = autoridad.strip_prefix('[') {
        // IPv6 entre corchetes: [::1]:8080
        match resto.split_once(']') {
            Some((host, cola)) => {
                let puerto = match cola.strip_prefix(':') {
                    Some(numero) if !numero.is_empty() => numero
                        .parse::<u16>()
                        .map_err(|_| format!("puerto inválido: {numero}"))?,
                    _ => puerto_por_defecto,
                };
                (host.to_string(), puerto)
            }
            None => return Err("dirección IPv6 sin cerrar el corchete".to_string()),
        }
    } else {
        match autoridad.rsplit_once(':') {
            Some((host, numero)) => {
                let puerto = numero
                    .parse::<u16>()
                    .map_err(|_| format!("puerto inválido: {numero}"))?;
                (host.to_string(), puerto)
            }
            None => (autoridad.to_string(), puerto_por_defecto),
        }
    };

    if host.is_empty() {
        return Err("la dirección no tiene dominio".to_string());
    }
    Ok((esquema, host, puerto, ruta))
}

/// Valida el destino y fija la dirección IP que se va a usar.
pub fn validar_destino(entrada: &str, politica: Politica) -> Result<Destino, String> {
    let (esquema, host, puerto, _ruta) = descomponer(entrada)?;

    let direcciones: Vec<_> = (host.as_str(), puerto)
        .to_socket_addrs()
        .map_err(|e| format!("no se pudo resolver «{host}»: {e}"))?
        .collect();
    if direcciones.is_empty() {
        return Err(format!("«{host}» no resolvió a ninguna dirección"));
    }

    // Se rechaza si CUALQUIERA de las direcciones es privada: un atacante puede mezclar
    // una pública y una interna para colarse por la que se elija al azar.
    if !politica.permitir_red_privada {
        for direccion in &direcciones {
            if es_ip_prohibida(direccion.ip()) {
                return Err(format!(
                    "«{host}» resuelve a {}, que es una dirección de red privada o local: \
                     no se abre",
                    direccion.ip()
                ));
            }
        }
    }

    Ok(Destino {
        esquema,
        host,
        puerto,
        ip: direcciones[0].ip(),
    })
}

/// Resuelve una cabecera `Location` contra la URL del salto anterior.
pub fn resolver_location(base: &str, location: &str) -> Result<String, String> {
    let location = location.trim();
    if location.is_empty() {
        return Err("cabecera Location vacía".to_string());
    }
    if location.starts_with("//") {
        let esquema = descomponer(base)?.0;
        return Ok(format!("{esquema}:{location}"));
    }
    if location.contains("://") {
        return Ok(location.to_string());
    }
    let (esquema, host, puerto, _) = descomponer(base)?;
    let autoridad = if (esquema == "https" && puerto == 443) || (esquema == "http" && puerto == 80)
    {
        host
    } else {
        format!("{host}:{puerto}")
    };
    if location.starts_with('/') {
        Ok(format!("{esquema}://{autoridad}{location}"))
    } else {
        Ok(format!("{esquema}://{autoridad}/{location}"))
    }
}

/// Cabecera por nombre, sin distinguir mayúsculas.
fn cabecera(cabeceras: &str, nombre: &str) -> Option<String> {
    for linea in cabeceras.lines() {
        if let Some((clave, valor)) = linea.split_once(':') {
            if clave.trim().eq_ignore_ascii_case(nombre) {
                return Some(valor.trim().to_string());
            }
        }
    }
    None
}

/// Ejecuta curl para un salto y devuelve su salida sin seguir redirecciones.
///
/// `inseguro` desactiva la validación del certificado: solo se usa para volver a pedir el
/// salto cuando el certificado es realmente inválido, y así saber igual a dónde lleva.
/// Argumentos comunes de curl: lo que no depende de si se captura el cuerpo.
fn comando_curl(destino: &Destino) -> Command {
    let mut comando = Command::new("curl");
    comando.args([
        "--silent",
        "--show-error",
        "--noproxy",
        "*",
        "--max-redirs",
        "0",
        "--max-time",
        &TIEMPO_MAXIMO.to_string(),
        "--connect-timeout",
        "5",
        "--max-filesize",
        &TAMANO_MAXIMO.to_string(),
        "--proto",
        "=http,https",
        "--user-agent",
        AGENTE,
        "--header",
        "Accept: text/html,application/xhtml+xml",
        // Se fija la IP ya validada: otra resolución no puede cambiar el destino.
        "--resolve",
        &resolve(&destino.host, destino.puerto, destino.ip),
        "--dump-header",
        "-",
    ]);
    comando
}

fn ejecutar_curl(
    destino: &Destino,
    url: &str,
    inseguro: bool,
) -> Result<std::process::Output, String> {
    let mut comando = comando_curl(destino);
    comando.args([
        "--output",
        "/dev/null",
        "--write-out",
        "\n::estado=%{http_code}",
    ]);
    if inseguro {
        comando.arg("--insecure");
    }
    // `--` termina las opciones justo antes de la URL: una dirección que empiece por «-»
    // no puede colarse como argumento de curl. Tiene que ir al final o curl no ve las
    // opciones que van detrás.
    comando.arg("--");
    comando.arg(url);
    comando
        .output()
        .map_err(|e| format!("no se pudo ejecutar curl: {e}. ¿Está instalado?"))
}

/// Pide un salto a `curl` y devuelve lo que interesa, sin seguir redirecciones.
fn pedir(destino: &Destino, url: &str) -> Result<Salto, String> {
    let mut salida = ejecutar_curl(destino, url, false)?;

    // curl devuelve 60 cuando no puede validar el certificado. En ese caso se registra el
    // hecho y se repite la petición sin validar: un phishing con el certificado roto sigue
    // siendo válido para saber a dónde lleva.
    let mut certificado_invalido = false;
    if !salida.status.success() && salida.status.code() == Some(60) {
        certificado_invalido = true;
        salida = ejecutar_curl(destino, url, true)?;
    }
    if !salida.status.success() {
        let error = String::from_utf8_lossy(&salida.stderr);
        return Err(format!("curl falló: {}", error.trim()));
    }

    let texto = String::from_utf8_lossy(&salida.stdout);
    let (cabeceras, cola) = texto
        .rsplit_once("::estado=")
        .ok_or_else(|| "curl no devolvió el estado".to_string())?;
    let estado: u16 = cola
        .split_whitespace()
        .next()
        .and_then(|valor| valor.parse().ok())
        .ok_or_else(|| "estado HTTP ilegible".to_string())?;

    Ok(Salto {
        url: url.to_string(),
        estado,
        ip: destino.ip,
        servidor: cabecera(cabeceras, "server"),
        tipo: cabecera(cabeceras, "content-type"),
        certificado_invalido: destino.esquema == "https" && certificado_invalido,
        location: cabecera(cabeceras, "location"),
    })
}

/// Argumento `--resolve` de curl, con corchetes si la IP es IPv6.
fn resolve(host: &str, puerto: u16, ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{host}:{puerto}:{v4}"),
        IpAddr::V6(v6) => format!("{host}:{puerto}:[{v6}]"),
    }
}

/// Sigue el enlace salto a salto, validando cada destino antes de abrirlo.
pub fn inspeccionar(entrada: &str, politica: Politica) -> Result<Inspeccion, String> {
    let inicio = std::time::Instant::now();
    let mut url = entrada.trim().to_string();
    let mut saltos: Vec<Salto> = Vec::new();
    let mut visitadas: Vec<String> = Vec::new();
    let mut nota: Option<String> = None;

    loop {
        if inicio.elapsed() > std::time::Duration::from_secs(TIEMPO_TOTAL) {
            return Err(format!(
                "la cadena tardó más de {TIEMPO_TOTAL} segundos en total: se corta"
            ));
        }

        // Un bucle de redirecciones es un ataque en sí: agota el tiempo de quien mira.
        // El fragmento no cuenta (no llega al servidor).
        let huella = url.split('#').next().unwrap_or(&url).to_ascii_lowercase();
        if visitadas.contains(&huella) {
            nota = Some(format!(
                "el enlace se redirige a sí mismo: bucle detectado en {url}"
            ));
            break;
        }
        visitadas.push(huella);

        if saltos.len() > MAX_SALTOS {
            nota = Some(format!(
                "el enlace encadena más de {MAX_SALTOS} redirecciones: se deja de seguir"
            ));
            break;
        }

        let destino = validar_destino(&url, politica)?;
        let salto = pedir(&destino, &url)?;
        let siguiente = salto.location.clone();
        let es_redireccion = (300..400).contains(&salto.estado);
        saltos.push(salto);

        match (es_redireccion, siguiente) {
            (true, Some(location)) => {
                url = resolver_location(&url, &location)?;
            }
            (true, None) => {
                nota = Some("el servidor respondió una redirección sin destino".to_string());
                break;
            }
            _ => break,
        }
    }

    let final_url = saltos
        .last()
        .map(|salto| salto.url.clone())
        .unwrap_or_else(|| url.clone());
    Ok(Inspeccion {
        saltos,
        final_url,
        nota,
    })
}

/// Sigue el enlace y descarga el cuerpo del último salto, acotado por [`TAMANO_MAXIMO`].
///
/// El cuerpo se entrega al navegador como archivo local y nunca se pide desde el navegador:
/// así el JavaScript de la página se ejecuta, pero no puede llamar a casa ni mirar la red.
pub fn descargar_html(url: &str, politica: Politica) -> Result<(Inspeccion, Vec<u8>), String> {
    let inspeccion = inspeccionar(url, politica)?;
    let destino = validar_destino(&inspeccion.final_url, politica)?;

    let ruta = std::env::temp_dir().join(format!(
        "phishing-inspector-{}-{}.html",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let ruta_texto = ruta
        .to_str()
        .ok_or_else(|| "ruta temporal inválida".to_string())?
        .to_string();

    let mut comando = comando_curl(&destino);
    comando.args(["--output", &ruta_texto, "--"]);
    comando.arg(&inspeccion.final_url);
    let salida = comando
        .output()
        .map_err(|e| format!("no se pudo descargar: {e}"))?;

    // 60 es «certificado no verificable»: se repite sin validar para poder renderizar.
    if salida.status.code() == Some(60) {
        let mut reintento = comando_curl(&destino);
        reintento.args(["--insecure", "--output", &ruta_texto, "--"]);
        reintento.arg(&inspeccion.final_url);
        let _ = reintento.output();
    } else if !salida.status.success() {
        let error = String::from_utf8_lossy(&salida.stderr);
        let _ = std::fs::remove_file(&ruta);
        return Err(format!("no se pudo descargar el cuerpo: {}", error.trim()));
    }

    let cuerpo = std::fs::read(&ruta).unwrap_or_default();
    let _ = std::fs::remove_file(&ruta);
    if cuerpo.is_empty() {
        return Err("el destino no devolvió contenido".to_string());
    }
    Ok((inspeccion, cuerpo))
}
