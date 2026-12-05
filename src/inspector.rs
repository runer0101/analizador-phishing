//! `phishing-inspector`: abre el enlace de verdad y dice a dónde lleva.
//!
//! Este binario **se niega a ejecutarse fuera del aislador**. El analizador estático puede
//! correr en cualquier sitio porque no toca la red; este no: abre conexiones hacia
//! servidores de un atacante, así que su sitio es un espacio confinado, sin acceso a los
//! archivos del usuario y con la red local fuera de su alcance.
//!
//! Para ejecutarlo:
//!
//! ```text
//! scripts/aislar.sh http://ejemplo.test/enlace
//! ```

use phishing_analyzer::analizar;
use phishing_analyzer::dinamico::{descargar_html, inspeccionar, Politica, MAX_SALTOS};
use std::path::PathBuf;
use std::process::ExitCode;

const AYUDA: &str = "\
phishing-inspector — sigue un enlace y dice a dónde lleva

Uso:
  phishing-inspector URL [--json]
  scripts/aislar.sh URL [--json]      (la forma correcta)

Opciones:
  --json        Salida JSON en vez de tabla
  --guardar-html RUTA  Guarda el cuerpo final en RUTA (para el sandbox)
  -h, --help    Esta ayuda

Solo abre enlaces http y https, nunca direcciones de red privada, y no ejecuta el
JavaScript de la página. Se niega a correr sin el aislador.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{AYUDA}");
        return ExitCode::SUCCESS;
    }

    let mut url: Option<String> = None;
    let mut json = false;
    let mut guardar_html: Option<PathBuf> = None;
    let mut indice = 0;
    while indice < args.len() {
        match args[indice].as_str() {
            "--json" => json = true,
            "--guardar-html" => match args.get(indice + 1) {
                Some(ruta) => {
                    guardar_html = Some(PathBuf::from(ruta));
                    indice += 1;
                }
                None => {
                    eprintln!("phishing-inspector: --guardar-html necesita una ruta");
                    return ExitCode::from(2);
                }
            },
            otro if otro.starts_with('-') => {}
            otro => url = Some(otro.to_string()),
        }
        indice += 1;
    }
    let url = match url {
        Some(url) => url,
        None => {
            eprintln!("phishing-inspector: falta la URL");
            return ExitCode::from(2);
        }
    };

    if !esta_aislado() {
        eprintln!(
            "phishing-inspector: no se ejecuta fuera del aislador.\n\
             Este binario abre conexiones hacia servidores desconocidos: su sitio es un\n\
             espacio confinado.\n\
             \n\
             Use:\n\
             \x20 scripts/aislar.sh {url}"
        );
        return ExitCode::from(2);
    }

    let politica = Politica::default();

    // Modo descarga: guarda el cuerpo final para que el navegador lo renderice sin red.
    if let Some(ruta) = guardar_html {
        return match descargar_html(&url, politica) {
            Ok((inspeccion, cuerpo)) => {
                if let Err(error) = std::fs::write(&ruta, &cuerpo) {
                    eprintln!(
                        "phishing-inspector: no se pudo escribir {}: {error}",
                        ruta.display()
                    );
                    return ExitCode::from(2);
                }
                if !json {
                    println!(
                        "Guardado {} ({} bytes) desde {}",
                        ruta.display(),
                        cuerpo.len(),
                        inspeccion.final_url
                    );
                }
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("phishing-inspector: {error}");
                ExitCode::from(2)
            }
        };
    }

    match inspeccionar(&url, politica) {
        Ok(inspeccion) => {
            if json {
                imprimir_json(&inspeccion, &url);
            } else {
                imprimir_tabla(&inspeccion, &url);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("phishing-inspector: {error}");
            ExitCode::from(2)
        }
    }
}

/// Comprueba el aislamiento de verdad, no solo una variable de entorno.
///
/// `scripts/aislar.sh` exporta la marca y arranca el proceso dentro de `bwrap` con
/// `--unshare-pid`, así que el PID 1 del espacio es el propio proceso. Si el proceso ve
/// un `systemd` o un `init` como PID 1, está en el sistema real y no debe continuar.
fn esta_aislado() -> bool {
    if std::env::var("PHISHING_INSPECTOR_AISLADO").as_deref() != Ok("1") {
        return false;
    }
    match std::fs::read_to_string("/proc/1/comm") {
        Ok(nombre) => {
            let nombre = nombre.trim();
            !(nombre == "systemd" || nombre == "init" || nombre.is_empty())
        }
        // Sin /proc no se puede demostrar el aislamiento: se falla en cerrado.
        Err(_) => false,
    }
}

fn imprimir_tabla(inspeccion: &phishing_analyzer::dinamico::Inspeccion, original: &str) {
    println!("🔎 {original}");
    for (indice, salto) in inspeccion.saltos.iter().enumerate() {
        let marca = if salto.certificado_invalido {
            "  (certificado inválido)"
        } else {
            ""
        };
        println!("  {}. {}  {}{}", indice + 1, salto.estado, salto.ip, marca);
        println!("     {}", salto.url);
        if let Some(servidor) = &salto.servidor {
            println!("     servidor: {servidor}");
        }
        if let Some(tipo) = &salto.tipo {
            println!("     tipo: {tipo}");
        }
    }

    if let Some(nota) = &inspeccion.nota {
        println!("\n⚠ {nota}");
    }

    let final_url = &inspeccion.final_url;
    if inspeccion.saltos.len() > 1 {
        println!("\nDestino final: {final_url}");
    }

    // Cambiar de dominio al redirigir es la señal más útil de un acortador o de un salto
    // a otro sitio: conviene verlo sin tener que comparar a ojo.
    let inicial = analizar(original);
    let final_analisis = analizar(final_url);
    if !inicial.dominio.is_empty()
        && !final_analisis.dominio.is_empty()
        && inicial.dominio != final_analisis.dominio
    {
        println!(
            "⚠ El destino final está en otro dominio: {} → {}",
            inicial.dominio, final_analisis.dominio
        );
    }

    // El veredicto estático del destino final: las dos piezas juntas.
    let informe = analizar(final_url);
    println!(
        "\nAnálisis estático del destino: {} — {}, {}, {}/100",
        informe.nivel.etiqueta(),
        contado(informe.puntos, "punto", "puntos"),
        contado(informe.senales.len() as u32, "señal", "señales"),
        informe.puntaje()
    );
    for senal in &informe.senales {
        println!("  +{}  {}  {}", senal.puntos, senal.codigo, senal.detalle);
    }
    if inspeccion.saltos.len() > MAX_SALTOS {
        println!("\n(se alcanzó el tope de redirecciones)");
    }
}

fn imprimir_json(inspeccion: &phishing_analyzer::dinamico::Inspeccion, original: &str) {
    let informe = analizar(&inspeccion.final_url);
    let saltos: Vec<String> = inspeccion
        .saltos
        .iter()
        .map(|salto| {
            format!(
                "{{\"url\":{},\"estado\":{},\"ip\":\"{}\",\"servidor\":{},\"tipo\":{},\"certificado_invalido\":{}}}",
                json(&salto.url),
                salto.estado,
                salto.ip,
                opcional(&salto.servidor),
                opcional(&salto.tipo),
                salto.certificado_invalido
            )
        })
        .collect();
    println!(
        "{{\"url\":{},\"saltos\":[{}],\"final\":{},\"nota\":{},\"estatico\":{{\"nivel\":\"{}\",\"puntos\":{},\"puntaje\":{}}}}}",
        json(original),
        saltos.join(","),
        json(&inspeccion.final_url),
        opcional(&inspeccion.nota),
        informe.nivel.token(),
        informe.puntos,
        informe.puntaje()
    );
}

fn json(valor: &str) -> String {
    let mut salida = String::from("\"");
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

/// «1 punto» y «2 puntos», sin el «1 puntos» que canta en una presentación.
fn contado(cantidad: u32, singular: &str, plural: &str) -> String {
    if cantidad == 1 {
        format!("{cantidad} {singular}")
    } else {
        format!("{cantidad} {plural}")
    }
}

fn opcional(valor: &Option<String>) -> String {
    match valor {
        Some(texto) => json(texto),
        None => "null".to_string(),
    }
}
