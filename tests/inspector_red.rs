//! Pruebas de la cadena de redirecciones contra un servidor local.
//!
//! Se usa la política permisiva, que existe solo para pruebas: permite loopback. El binario
//! nunca la usa; siempre arranca con la política estricta, que prohíbe direcciones privadas.

use phishing_analyzer::dinamico::{inspeccionar, Politica};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

fn politica_de_pruebas() -> Politica {
    Politica {
        permitir_red_privada: true,
    }
}

/// Servidor mínimo que responde con redirecciones y un 200 final.
fn servidor() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("no se pudo abrir el servidor");
    let puerto = listener.local_addr().expect("sin dirección").port();
    thread::spawn(move || {
        for conexion in listener.incoming() {
            let Ok(mut flujo) = conexion else { break };
            let mut buffer = [0u8; 2048];
            let leidos = flujo.read(&mut buffer).unwrap_or(0);
            let peticion = String::from_utf8_lossy(&buffer[..leidos]).to_string();
            let ruta = peticion
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .to_string();
            let respuesta = match ruta.as_str() {
                // Un salto normal.
                "/a" => "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                // Bucle: /bucle1 vuelve a /bucle2 y viceversa.
                "/bucle1" => "HTTP/1.1 302 Found\r\nLocation: /bucle2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "/bucle2" => "HTTP/1.1 302 Found\r\nLocation: /bucle1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                // Redirección sin destino.
                "/sin-destino" => "HTTP/1.1 302 Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "/final" => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            };
            let _ = flujo.write_all(respuesta.as_bytes());
            let _ = flujo.flush();
        }
    });
    puerto
}

#[test]
fn sigue_un_salto_y_llega_al_destino() {
    let puerto = servidor();
    let url = format!("http://127.0.0.1:{puerto}/a");
    let inspeccion =
        inspeccionar(&url, politica_de_pruebas()).unwrap_or_else(|e| panic!("error real: {e}"));

    assert_eq!(inspeccion.saltos.len(), 2, "un 302 y un 200");
    assert_eq!(inspeccion.saltos[0].estado, 302);
    assert_eq!(inspeccion.saltos[1].estado, 200);
    assert_eq!(
        inspeccion.final_url,
        format!("http://127.0.0.1:{puerto}/final")
    );
    assert!(inspeccion.nota.is_none(), "no hay nada que avisar");
}

#[test]
fn detecta_el_bucle_de_redirecciones() {
    let puerto = servidor();
    let url = format!("http://127.0.0.1:{puerto}/bucle1");
    let inspeccion =
        inspeccionar(&url, politica_de_pruebas()).unwrap_or_else(|e| panic!("error real: {e}"));

    let nota = inspeccion.nota.as_deref().unwrap_or("");
    assert!(
        nota.contains("bucle"),
        "tiene que avisar del bucle, y dice: {nota:?}"
    );
    assert!(
        inspeccion.saltos.len() <= 3,
        "un bucle no puede consumir todos los saltos: {}",
        inspeccion.saltos.len()
    );
}

#[test]
fn avisa_si_la_redireccion_no_trae_destino() {
    let puerto = servidor();
    let url = format!("http://127.0.0.1:{puerto}/sin-destino");
    let inspeccion =
        inspeccionar(&url, politica_de_pruebas()).unwrap_or_else(|e| panic!("error real: {e}"));

    let nota = inspeccion.nota.as_deref().unwrap_or("");
    assert!(
        nota.contains("sin destino"),
        "tiene que avisar de la redirección vacía, y dice: {nota:?}"
    );
}

#[test]
fn el_servidor_local_solo_se_alcanza_con_la_politica_permisiva() {
    let puerto = servidor();
    let url = format!("http://127.0.0.1:{puerto}/final");
    let estricta = inspeccionar(&url, Politica::default());
    assert!(
        estricta.is_err(),
        "la política por defecto no puede alcanzar loopback"
    );
}
