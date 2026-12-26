package sites

import "errors"

// ErrNoRust is returned when Rust sites are not available.
var ErrNoRust = errors.New("site-urile Rust nu sunt activate pe acest server (cer Rust și câte un utilizator Linux pe site)")

// RustVersion is the compiler Rust sites are built with, "" when they are
// not available. Unlike Python there is one version, the newest: a new Rust
// compiles old projects too, and a built program does not need it any more.
func (m *Manager) RustVersion() string {
	if m.Python == nil || m.SiteUsers == nil || m.Python.Rust == nil {
		return ""
	}
	return m.Python.Rust()
}

// RustSamples are the starter projects offered.
var RustSamples = []struct{ Key, Name string }{
	{"axum", "Axum"}, {"actix", "Actix Web"}, {"rocket", "Rocket"}, {"", "Fără exemplu (încarc codul meu)"},
}

func init() {
	for k, v := range rustSamples {
		appSamples[k] = v
	}
}

const rustProfile = `
[profile.release]
strip = true
`

var rustSamples = map[string]map[string]string{
	"axum": {
		"Cargo.toml": `[package]
name = "server"
version = "0.1.0"
edition = "2021"

[dependencies]
axum = "0.8"
tokio = { version = "1", features = ["macros", "net", "rt-multi-thread"] }
` + rustProfile,
		"src/main.rs": `// Exemplu creat de hpanel. Înlocuiește cu aplicația ta.
use axum::{routing::get, Router};

async fn index() -> String {
    let site = std::env::var("SITE").unwrap_or_default();
    format!("Salut de la Axum (Rust) pe {site}\n")
}

#[tokio::main]
async fn main() {
    let app = Router::new().route("/", get(index));
    // Panelul alege portul; OpenLiteSpeed trimite vizitatorii aici.
    let port = std::env::var("PORT").unwrap_or_else(|_| "3000".into());
    let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}")).await.unwrap();
    println!("ascult pe {}", listener.local_addr().unwrap());
    axum::serve(listener, app).await.unwrap();
}
`,
	},
	"actix": {
		"Cargo.toml": `[package]
name = "server"
version = "0.1.0"
edition = "2021"

[dependencies]
actix-web = "4"
` + rustProfile,
		"src/main.rs": `// Exemplu creat de hpanel. Înlocuiește cu aplicația ta.
use actix_web::{get, App, HttpServer, Responder};

#[get("/")]
async fn index() -> impl Responder {
    let site = std::env::var("SITE").unwrap_or_default();
    format!("Salut de la Actix Web (Rust) pe {site}\n")
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Panelul alege portul; OpenLiteSpeed trimite vizitatorii aici.
    let port: u16 = std::env::var("PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(3000);
    println!("ascult pe 127.0.0.1:{port}");
    HttpServer::new(|| App::new().service(index)).workers(2).bind(("127.0.0.1", port))?.run().await
}
`,
	},
	"rocket": {
		"Cargo.toml": `[package]
name = "server"
version = "0.1.0"
edition = "2021"

[dependencies]
rocket = "0.5"
` + rustProfile,
		"src/main.rs": `// Exemplu creat de hpanel. Înlocuiește cu aplicația ta.
// Portul vine din ROCKET_PORT, pus de panel.
#[macro_use]
extern crate rocket;

#[get("/")]
fn index() -> String {
    let site = std::env::var("SITE").unwrap_or_default();
    format!("Salut de la Rocket (Rust) pe {site}\n")
}

#[launch]
fn rocket() -> _ {
    rocket::build().mount("/", routes![index])
}
`,
	},
}
