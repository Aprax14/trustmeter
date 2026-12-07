//! trustmeter: external security rating of a business partner from its domains.

mod active_scan;
mod checks;
mod cli;
mod context;
mod discovery;
mod dns;
mod ip_intel;
mod model;
mod net;
mod pipeline;
mod related;
mod report;
mod scoring;
mod vulns;

use tracing_subscriber::EnvFilter;

use cli::Cli;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Read `.env` before parsing the command line, so keys in it (NVD_API_KEY,
    // CTLOGS_API_KEY) are picked up. Variables already set in the environment
    // take precedence over the file.
    let dotenv = load_dotenv();
    let cli = Cli::parse_checked();
    init_logging(cli.verbose);
    match dotenv {
        Ok(path) => tracing::debug!("loaded {}", path.display()),
        Err(e) if e.not_found() => tracing::debug!("no .env file found"),
        Err(e) => tracing::warn!(".env file not loaded: {e}"),
    }
    // One process-wide TLS crypto provider for rustls (our TLS probes) and reqwest.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    if cli.print_rules {
        print!("{}", scoring::rules::DEFAULT_RULES_TOML);
        return Ok(());
    }
    pipeline::run(cli.scan).await
}

/// `.env` in the current directory (or a parent), else the one in the
/// repository the binary was built from.
fn load_dotenv() -> dotenvy::Result<std::path::PathBuf> {
    dotenvy::dotenv().or_else(|e| {
        if !e.not_found() {
            return Err(e);
        }
        let repo_env = std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/.env"));
        dotenvy::from_path(&repo_env).map(|()| repo_env)
    })
}

fn init_logging(verbose: u8) {
    let default = match verbose {
        0 => "trustmeter=info",
        1 => "trustmeter=debug",
        _ => "trustmeter=trace,info",
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
}
