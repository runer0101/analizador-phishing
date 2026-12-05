//! Modo lote: lee una columna `url` de un CSV y escribe el veredicto de cada fila.
//!
//! El parser y el escritor son de la biblioteca estándar: comillas dobles, comas y
//! saltos de línea dentro de campos, BOM y CRLF. Una fila rota no aborta el lote.

use crate::{analizar, Nivel};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// Resultado de procesar un lote, para imprimir el resumen final.
pub struct Resumen {
    pub filas: usize,
    pub validas: usize,
    pub errores: usize,
    pub por_nivel: [usize; 3],
    pub top_dominios: Vec<(String, usize)>,
    pub salida: PathBuf,
}

impl Resumen {
    /// Imprime el resumen por stderr para no romper el CSV de salida.
    pub fn imprimir(&self) {
        eprintln!(
            "lote: {}, {}, {}",
            contar(self.filas, "fila", "filas"),
            contar(self.validas, "válida", "válidas"),
            contar(self.errores, "error", "errores")
        );
        eprintln!(
            "nivel: bajo {} · medio {} · alto {}",
            self.por_nivel[0], self.por_nivel[1], self.por_nivel[2]
        );
        if self.top_dominios.is_empty() {
            eprintln!("top dominios: sin filas válidas");
        } else {
            let top: Vec<String> = self
                .top_dominios
                .iter()
                .map(|(dominio, veces)| format!("{dominio} ({veces})"))
                .collect();
            eprintln!("top dominios: {}", top.join(", "));
        }
        eprintln!("salida: {}", self.salida.display());
    }
}

fn contar(cantidad: usize, singular: &str, plural: &str) -> String {
    let palabra = if cantidad == 1 { singular } else { plural };
    format!("{cantidad} {palabra}")
}

/// Procesa `entrada` y escribe `<nombre>.resultado.csv`, junto al archivo original.
pub fn ejecutar(entrada: &Path) -> Result<Resumen, String> {
    let contenido = fs::read_to_string(entrada)
        .map_err(|e| format!("no se pudo leer {}: {e}", entrada.display()))?;
    let registros = parsear_csv(&contenido);
    let mut iterador = registros.into_iter();
    let cabecera = match iterador.next() {
        Some(Ok(campos)) => campos,
        Some(Err(error)) => return Err(format!("cabecera inválida: {error}")),
        None => return Err("el CSV está vacío".to_string()),
    };
    let indice = cabecera
        .iter()
        .position(|campo| campo.trim().eq_ignore_ascii_case("url"))
        .ok_or_else(|| "el CSV no tiene una columna llamada «url»".to_string())?;

    let mut salida = String::from("\u{feff}url,nivel,puntaje,senales\n");
    let mut resumen = Resumen {
        filas: 0,
        validas: 0,
        errores: 0,
        por_nivel: [0, 0, 0],
        top_dominios: Vec::new(),
        salida: ruta_salida(entrada)?,
    };
    let mut dominios: BTreeMap<String, usize> = BTreeMap::new();

    for registro in iterador {
        resumen.filas += 1;
        let campos = match registro {
            Ok(campos) => campos,
            Err(_) => {
                resumen.errores += 1;
                continue;
            }
        };
        let url = campos.get(indice).map(|campo| campo.trim()).unwrap_or("");
        if url.is_empty() {
            resumen.errores += 1;
            continue;
        }
        let informe = analizar(url);
        let senales: Vec<&str> = informe.senales.iter().map(|senal| senal.codigo).collect();
        let _ = writeln!(
            salida,
            "{},{},{},{}",
            celda(url),
            celda(informe.nivel.token()),
            informe.puntaje(),
            celda(&senales.join(";"))
        );
        resumen.validas += 1;
        match informe.nivel {
            Nivel::Bajo => resumen.por_nivel[0] += 1,
            Nivel::Medio => resumen.por_nivel[1] += 1,
            Nivel::Alto => resumen.por_nivel[2] += 1,
        }
        *dominios.entry(informe.dominio).or_insert(0) += 1;
    }

    resumen.top_dominios = dominios.into_iter().collect();
    resumen
        .top_dominios
        .sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    resumen.top_dominios.truncate(10);

    fs::write(&resumen.salida, salida)
        .map_err(|e| format!("no se pudo escribir {}: {e}", resumen.salida.display()))?;
    Ok(resumen)
}

fn ruta_salida(entrada: &Path) -> Result<PathBuf, String> {
    let nombre = entrada
        .file_stem()
        .and_then(|nombre| nombre.to_str())
        .ok_or_else(|| format!("ruta de entrada sin nombre: {}", entrada.display()))?;
    let archivo = format!("{nombre}.resultado.csv");
    Ok(entrada.with_file_name(archivo))
}

/// Escribe una celda CSV y neutraliza las fórmulas que Excel ejecutaría al abrirla.
fn celda(valor: &str) -> String {
    let mut texto = valor.to_string();
    if matches!(texto.chars().next(), Some('=' | '+' | '-' | '@')) {
        texto.insert(0, '\'');
    }
    if texto.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", texto.replace('"', "\"\""))
    } else {
        texto
    }
}

fn parsear_csv(texto: &str) -> Vec<Result<Vec<String>, String>> {
    let mut registros = Vec::new();
    let mut campos = Vec::new();
    let mut campo = String::new();
    let mut entre_comillas = false;
    let mut comilla_cerrada = false;
    let caracteres: Vec<char> = texto.chars().collect();
    let mut i = 0;

    while i < caracteres.len() {
        let actual = caracteres[i];
        if entre_comillas {
            if actual == '"' {
                if i + 1 < caracteres.len() && caracteres[i + 1] == '"' {
                    campo.push('"');
                    i += 2;
                    continue;
                }
                entre_comillas = false;
                comilla_cerrada = true;
            } else {
                campo.push(actual);
            }
            i += 1;
            continue;
        }

        match actual {
            '"' if campo.is_empty() => {
                entre_comillas = true;
                comilla_cerrada = false;
            }
            ',' => {
                campos.push(std::mem::take(&mut campo));
                comilla_cerrada = false;
            }
            '\r' => {
                if i + 1 < caracteres.len() && caracteres[i + 1] == '\n' {
                    i += 1;
                }
                cerrar_registro(&mut registros, &mut campos, &mut campo);
                comilla_cerrada = false;
            }
            '\n' => {
                cerrar_registro(&mut registros, &mut campos, &mut campo);
                comilla_cerrada = false;
            }
            _ => campo.push(actual),
        }
        i += 1;
    }

    if entre_comillas {
        registros.push(Err("comilla sin cerrar".to_string()));
    } else if !campo.is_empty() || !campos.is_empty() || comilla_cerrada {
        cerrar_registro(&mut registros, &mut campos, &mut campo);
    }

    if let Some(Ok(primera)) = registros.first_mut() {
        if let Some(campo) = primera.first_mut() {
            *campo = campo.trim_start_matches('\u{feff}').to_string();
        }
    }
    registros
}

fn cerrar_registro(
    registros: &mut Vec<Result<Vec<String>, String>>,
    campos: &mut Vec<String>,
    campo: &mut String,
) {
    campos.push(std::mem::take(campo));
    if campos.len() == 1 && campos[0].is_empty() {
        registros.push(Err("fila vacía".to_string()));
    } else {
        registros.push(Ok(std::mem::take(campos)));
    }
    campos.clear();
}
