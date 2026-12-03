//! The console with the illustrative data of `docs/design/screens/`.
//!
//! ```sh
//! cargo run -p sinete-console --example demo
//! # open http://127.0.0.1:7403/login
//! # e-mail ana.lima@silvacontabil.com.br, password sinete-demo, code 123456
//! ```
//!
//! `SINETE_DEMO_PORT` changes the port. Demo only, never production:
//!
//! - the data is fake ([`sinete_console::demo`]) and the second factor is a
//!   fixed code;
//! - the console only accepts state-changing requests whose `Origin` is its
//!   `https://` public origin. To try it over plain `http://` on loopback
//!   without a TLS proxy, this example rewrites the exact origin
//!   `http://127.0.0.1:{port}` (and `localhost`) to that public origin
//!   before the CSRF checks run. Every other origin is still refused, and
//!   the CSRF token is still required. Browsers treat loopback as a secure
//!   context, so the `__Host-` cookie works.

#![allow(clippy::print_stdout, reason = "the demo prints how to sign in")]

use std::net::{Ipv4Addr, SocketAddr};

use axum::extract::Request;
use axum::http::{HeaderValue, header};
use axum::middleware::{Next, from_fn};
use axum::response::Response;
use sinete_console::auth::PasswordHasher;
use sinete_console::{AppState, Config, demo, router};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = std::env::var("SINETE_DEMO_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(sinete_console::DEFAULT_PORT);
    let public_origin = format!("https://localhost:{port}");
    let config = Config {
        listen: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        public_origin: public_origin.clone(),
        ..Config::default()
    };
    sinete_console::assets::verify_integrity()?;
    let services = demo::services(PasswordHasher::recommended())?;
    let state = AppState::new(&config, services)?;

    let loopback = [
        format!("http://127.0.0.1:{port}"),
        format!("http://localhost:{port}"),
    ];
    let public = HeaderValue::from_str(&public_origin)?;
    let app = router(state).layer(from_fn(move |mut req: Request, next: Next| {
        let loopback = loopback.clone();
        let public = public.clone();
        async move {
            let rewrite = req
                .headers()
                .get(header::ORIGIN)
                .and_then(|o| o.to_str().ok())
                .is_some_and(|o| loopback.iter().any(|l| l == o));
            if rewrite {
                req.headers_mut().insert(header::ORIGIN, public);
            }
            let res: Response = next.run(req).await;
            res
        }
    }));

    let listener = TcpListener::bind(config.listen).await?;
    println!(
        "Sinete console demo on http://{}/login",
        listener.local_addr()?
    );
    println!("  e-mail   {}", demo::EMAIL);
    println!("  password {}", demo::PASSWORD);
    println!("  code     {}", demo::CODE);
    axum::serve(listener, app).await?;
    Ok(())
}
