//! Pruebas del modo lote: se ejecuta el binario y se revisa el CSV resultante.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

fn carpeta(nombre: &str) -> PathBuf {
    let ruta = std::env::temp_dir().join(format!("lote-{}-{nombre}", std::process::id()));
    let _ = fs::remove_dir_all(&ruta);
    fs::create_dir_all(&ruta).expect("no se pudo crear la carpeta temporal");
    ruta
}

fn ejecutar(argumentos: &[&str]) -> (i32, String, String) {
    let salida = Command::new(env!("CARGO_BIN_EXE_phishing-analyzer"))
        .args(argumentos)
        .output()
        .expect("no se pudo ejecutar el binario");
    (
        salida.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&salida.stdout).to_string(),
        String::from_utf8_lossy(&salida.stderr).to_string(),
    )
}

#[test]
fn el_lote_escribe_columnas_y_resumen() {
    let dir = carpeta("columnas");
    let entrada = dir.join("sitios.csv");
    fs::write(
        &entrada,
        "\u{feff}nombre,url\r\nA,http://paypa1.com/login\r\nB,\"https://www.google.com\"\r\n\r\nC,\r\n",
    )
    .expect("no se pudo escribir el CSV");

    let (codigo, salida, error) = ejecutar(&["--csv", entrada.to_str().unwrap()]);
    assert_eq!(codigo, 0);
    assert!(
        salida.is_empty(),
        "el CSV no debe contaminar stdout: {salida}"
    );
    assert!(error.contains("4 filas, 2 válidas, 2 errores"), "{error}");
    assert!(error.contains("bajo 1"), "{error}");
    assert!(error.contains("alto 1"), "{error}");
    assert!(error.contains("top dominios:"), "{error}");

    let resultado = fs::read_to_string(dir.join("sitios.resultado.csv"))
        .expect("no se escribió el CSV de salida");
    assert!(resultado.starts_with("\u{feff}url,nivel,puntaje,senales"));
    assert!(
        resultado
            .contains("http://paypa1.com/login,alto,78,sin_https;palabra_gancho;typosquatting"),
        "{resultado}"
    );
    assert!(
        resultado.contains("https://www.google.com,bajo,0,"),
        "{resultado}"
    );
    assert_eq!(resultado.lines().count(), 3);
}

#[test]
fn el_lote_neutraliza_las_formulas_de_excel() {
    let dir = carpeta("formulas");
    let entrada = dir.join("formulas.csv");
    fs::write(&entrada, "url\n=SUM(A1)\n-http://ejemplo.com\n@foo\n+bar\n")
        .expect("no se pudo escribir el CSV");

    let (codigo, _, _) = ejecutar(&["--csv", entrada.to_str().unwrap()]);
    assert_eq!(codigo, 0);
    let resultado = fs::read_to_string(dir.join("formulas.resultado.csv")).unwrap();
    for celda in ["'=SUM(A1)", "'-http://ejemplo.com", "'@foo", "'+bar"] {
        assert!(resultado.contains(celda), "falta {celda}: {resultado}");
    }
}

#[test]
fn el_lote_aguanta_comillas_comas_y_filas_rotas() {
    let dir = carpeta("rotas");
    let entrada = dir.join("rotas.csv");
    fs::write(
        &entrada,
        "url\n\"http://ejemplo.com/a,b\"\n\"comilla sin cerrar\n\n",
    )
    .expect("no se pudo escribir el CSV");

    let (codigo, _, error) = ejecutar(&["--csv", entrada.to_str().unwrap()]);
    assert_eq!(codigo, 0, "una fila rota no debe abortar el lote");
    assert!(error.contains("2 filas, 1 válida, 1 error"), "{error}");
    let resultado = fs::read_to_string(dir.join("rotas.resultado.csv")).unwrap();
    assert!(
        resultado.contains("\"http://ejemplo.com/a,b\""),
        "{resultado}"
    );
    assert_eq!(resultado.lines().count(), 2);
}

#[test]
fn el_lote_rechaza_un_csv_sin_columna_url() {
    let dir = carpeta("sin-url");
    let entrada = dir.join("sin-url.csv");
    fs::write(&entrada, "nombre\nvalor\n").unwrap();
    let (codigo, _, error) = ejecutar(&["--csv", entrada.to_str().unwrap()]);
    assert_eq!(codigo, 2);
    assert!(error.contains("url"), "{error}");
}

#[test]
fn el_lote_procesa_quinientas_filas_en_menos_de_dos_segundos() {
    let dir = carpeta("quinientas");
    let entrada = dir.join("quinientas.csv");
    let mut contenido = String::from("url\n");
    for i in 0..500 {
        contenido.push_str(&format!("https://sitio{i}.example/login\n"));
    }
    fs::write(&entrada, contenido).unwrap();

    let inicio = Instant::now();
    let (codigo, _, error) = ejecutar(&["--csv", entrada.to_str().unwrap()]);
    let duracion = inicio.elapsed();
    assert_eq!(codigo, 0, "{error}");
    assert!(
        duracion < Duration::from_secs(2),
        "500 filas tardaron {duracion:?}"
    );
    let resultado = fs::read_to_string(dir.join("quinientas.resultado.csv")).unwrap();
    assert_eq!(resultado.lines().count(), 501);
}
