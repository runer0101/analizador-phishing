//! Pruebas de las guardas del inspector dinámico.
//!
//! Lo importante no es que siga redirecciones, sino que **no** abra lo que no debe: un
//! enlace de phishing no puede usar esta herramienta para mirar dentro de la red de quien
//! la ejecuta.

use phishing_analyzer::dinamico::{es_ip_prohibida, resolver_location, validar_destino, Politica};
use std::net::IpAddr;

#[test]
fn las_redes_privadas_y_locales_estan_prohibidas() {
    let prohibidas = [
        "127.0.0.1",        // loopback
        "127.1.2.3",        // todo 127/8
        "10.1.2.3",         // privada
        "172.16.0.1",       // privada
        "192.168.1.1",      // privada
        "169.254.169.254",  // link-local: metadatos de la nube
        "100.64.0.1",       // CGNAT
        "0.0.0.0",          // sin dirección
        "224.0.0.1",        // multicast
        "::1",              // loopback v6
        "fc00::1",          // local v6
        "fe80::1",          // link-local v6
        "::ffff:127.0.0.1", // v4 envuelta en v6
    ];
    for texto in prohibidas {
        let ip: IpAddr = texto.parse().expect("dirección de prueba válida");
        assert!(es_ip_prohibida(ip), "{texto} debería estar prohibida");
    }
}

#[test]
fn las_direcciones_publicas_se_permiten() {
    let publicas = ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700::1111"];
    for texto in publicas {
        let ip: IpAddr = texto.parse().expect("dirección de prueba válida");
        assert!(!es_ip_prohibida(ip), "{texto} debería permitirse");
    }
}

#[test]
fn los_esquemas_que_no_son_web_se_rechazan() {
    let prohibidas = [
        "file:///etc/passwd",
        "ftp://ejemplo.test/x",
        "javascript:alert(1)",
        "data:text/html,<b>x</b>",
        "gopher://ejemplo.test/",
        "//ejemplo.test/x",
    ];
    for url in prohibidas {
        assert!(
            validar_destino(url, Politica::default()).is_err(),
            "{url} no debería abrirse nunca"
        );
    }
}

#[test]
fn loopback_y_red_privada_se_rechazan_antes_de_conectar() {
    let prohibidas = [
        "http://127.0.0.1/",
        "http://127.0.0.1:8080/admin",
        "http://localhost/",
        "http://10.0.0.1/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
    ];
    for url in prohibidas {
        let resultado = validar_destino(url, Politica::default());
        assert!(
            resultado.is_err(),
            "{url} apunta a la red local y no puede abrirse"
        );
    }
}

#[test]
fn resolver_location_maneja_rutas_y_hosts() {
    let casos = [
        ("http://a.test/x", "/b", "http://a.test/b"),
        ("http://a.test/x/", "b", "http://a.test/b"),
        ("https://a.test/x", "//b.test/y", "https://b.test/y"),
        ("http://a.test/x", "https://c.test/z", "https://c.test/z"),
        ("http://a.test:8080/x", "/y", "http://a.test:8080/y"),
    ];
    for (base, location, esperado) in casos {
        assert_eq!(
            resolver_location(base, location).expect("debería resolverse"),
            esperado,
            "base {base} + {location}"
        );
    }
}

#[test]
fn una_url_con_credenciales_las_descarta() {
    let destino = validar_destino("http://usuario:clave@127.0.0.1/", Politica::default());
    assert!(
        destino.is_err(),
        "las credenciales no deben impedir detectar el destino local"
    );
}
