//! Pruebas del reconocimiento de la marca en el dominio.
//!
//! La herramienta tenía un falso positivo grave: cualquier etiqueta que empezara por el
//! nombre de una marca contaba como suplantación, así que la propia infraestructura de
//! esas empresas salía marcada como fraude.

use phishing_analyzer::{analizar, usa_nombre_de_marca};

/// El sitio oficial de cada país no es suplantación de sí mismo.
///
/// `mercadolibre.com.bo` es el sitio boliviano de la marca, igual que `mercadolibre.com`
/// es el global: los dos tienen que quedar fuera del análisis.
#[test]
fn el_sitio_oficial_de_cada_pais_no_es_suplantacion() {
    for url in [
        "https://www.mercadolibre.com.bo/",
        "https://www.mercadolibre.com/",
        "https://www.tigo.com.bo/",
        "https://www.bcp.com.bo/",
    ] {
        let senales = analizar(url).senales;
        assert!(
            !senales.iter().any(|senal| senal.codigo == "marca_falsa"),
            "{url} es el sitio oficial y no puede contar como marca falsa"
        );
    }
}

/// Dominios reales de las empresas vigiladas: no son suplantación.
#[test]
fn la_infraestructura_legitima_no_es_una_marca_falsa() {
    let legitimos = [
        ("googleapis.com", "google"),
        ("www.googleapis.com", "google"),
        ("googlesyndication.com", "google"),
        ("applesauce.com", "apple"),
        ("amazonaws.com", "amazon"),
        ("microsoftonline.com", "microsoft"),
        ("paypalobjects.com", "paypal"),
        ("whatsappbusiness.com", "whatsapp"),
    ];
    for (dominio, marca) in legitimos {
        assert!(
            !usa_nombre_de_marca(dominio, marca),
            "{dominio} es de {marca} y no puede contar como marca falsa"
        );
    }
}

/// Los patrones de suplantación de verdad se siguen reconociendo.
#[test]
fn los_patrones_de_suplantacion_se_siguen_reconociendo() {
    let fraudulentos = [
        ("paypal-seguro.com", "paypal"),
        ("tigo-premios.tk", "tigo"),
        ("bcp-verificar.com", "bcp"),
        ("paypal2.com", "paypal"),
        ("secure.paypal.login.tk", "paypal"),
    ];
    for (dominio, marca) in fraudulentos {
        assert!(
            usa_nombre_de_marca(dominio, marca),
            "{dominio} usa el nombre de {marca} para engañar"
        );
    }
}
