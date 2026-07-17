//! Call the local Python HTTP API from Rust.
//!
//!   python -m jsd_solver serve --port 8191
//!
//! Cargo.toml deps: reqwest = { version = "0.12", features = ["json", "blocking"] }, serde = { version = "1", features = ["derive"] }, serde_json = "1"

use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize)]
struct SolveResponse {
    success: bool,
    cf_clearance: Option<String>,
    user_agent: Option<String>,
    error: Option<String>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "https://www.coinspot.com.au/register".into());

    let client = reqwest::blocking::Client::new();
    let resp: SolveResponse = client
        .post("http://127.0.0.1:8191/solve")
        .json(&json!({ "url": url }))
        .send()?
        .json()?;

    if !resp.success {
        eprintln!("error: {:?}", resp.error);
        std::process::exit(1);
    }
    println!("cf_clearance: {}", resp.cf_clearance.unwrap_or_default());
    println!("user_agent: {}", resp.user_agent.unwrap_or_default());
    Ok(())
}
