use std::path::PathBuf;

use clap::error::ErrorKind;
use clap::{ArgGroup, Args, CommandFactory, Parser};

/// External security rating of a (potential) business partner, built from
/// public data sources and standard tools. Writes a ranked Markdown report
/// and the raw data as JSON.
#[derive(Debug, Parser)]
#[command(
    name = "trustmeter",
    version,
    about,
    override_usage = "trustmeter <--passive|--active> [OPTIONS] <DOMAIN[,DOMAIN...]>\n       trustmeter --print-rules"
)]
pub struct Cli {
    #[command(flatten)]
    pub scan: ScanArgs,

    /// Print the built-in scoring rules (TOML), to copy and tune with --rules.
    #[arg(long, exclusive = true)]
    pub print_rules: bool,

    /// Increase log verbosity (-v debug, -vv trace).
    #[arg(short, long, action = clap::ArgAction::Count)]
    pub verbose: u8,
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("mode").args(["active", "passive"])))]
pub struct ScanArgs {
    /// The partner's apex domains, comma-separated, e.g.
    /// example.com,example.net. All of them go into one report.
    #[arg(
        value_name = "DOMAINS",
        value_delimiter = ',',
        required_unless_present = "print_rules"
    )]
    pub domains: Vec<String>,

    /// Passive mode: public data sources only, plus ordinary DNS and HTTPS
    /// requests a normal visitor would make. No port scanning.
    #[arg(long)]
    pub passive: bool,

    /// Active mode: also run nmap (ports, versions, OS, TLS ciphers), a zone
    /// transfer test and probes for exposed files. Only with written
    /// authorisation from the partner.
    #[arg(long)]
    pub active: bool,

    /// Output directory (default: ./reports/<first-domain>[+N]-<timestamp>).
    #[arg(short, long)]
    pub out: Option<PathBuf>,

    /// Group the output under ./reports/<TAG>/, e.g. the company name.
    #[arg(long, value_name = "TAG", value_parser = parse_tag, conflicts_with = "out")]
    pub tag: Option<String>,

    /// Custom scoring rules TOML (start from `trustmeter --print-rules`).
    #[arg(long, value_name = "FILE")]
    pub rules: Option<PathBuf>,

    /// NVD API key: 50 requests / 30 s instead of 5
    /// (https://nvd.nist.gov/developers/request-an-api-key).
    #[arg(long, env = "NVD_API_KEY", hide_env_values = true)]
    pub nvd_api_key: Option<String>,

    /// ctlogs.dev API key (optional; anonymous use is limited to 200 requests/day).
    #[arg(long, env = "CTLOGS_API_KEY", hide_env_values = true)]
    pub ctlogs_api_key: Option<String>,

    /// Maximum number of hostnames to assess per domain.
    #[arg(long, default_value_t = 250)]
    pub max_hosts: usize,

    /// Parallel network operations.
    #[arg(long, default_value_t = 16)]
    pub concurrency: usize,

    /// nmap port specification (active mode), e.g. 1-65535. Default: nmap's
    /// top 1000 TCP ports plus the ports of the risky-service catalog.
    #[arg(long, value_name = "SPEC")]
    pub ports: Option<String>,

    /// Exploit-DB checkout (as installed by the exploitdb package / searchsploit).
    #[arg(long, default_value = "/usr/share/exploitdb")]
    pub exploitdb_path: PathBuf,

    /// Do not read or write the local cache (~/.cache/trustmeter).
    #[arg(long)]
    pub no_cache: bool,
}

/// A tag becomes a folder name: letters, digits, `-`, `_` and `.` only.
fn parse_tag(s: &str) -> Result<String, String> {
    let valid = !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('.')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if valid {
        Ok(s.to_string())
    } else {
        Err("use 1–64 letters, digits, '-', '_' or '.', not starting with '.'".into())
    }
}

impl Cli {
    /// Parse the command line; exit with a usage error when a scan is
    /// requested without choosing --active or --passive.
    pub fn parse_checked() -> Self {
        let cli = Cli::parse();
        if !cli.print_rules && !cli.scan.active && !cli.scan.passive {
            Cli::command()
                .error(
                    ErrorKind::MissingRequiredArgument,
                    "choose a mode: --passive or --active",
                )
                .exit();
        }
        cli
    }
}

#[cfg(test)]
mod tests {
    use super::parse_tag;

    #[test]
    fn tags_are_safe_folder_names() {
        assert!(parse_tag("acme-spa_2026").is_ok());
        for bad in ["", "..", ".hidden", "a/b", "a b", "../x"] {
            assert!(parse_tag(bad).is_err(), "{bad:?}");
        }
    }
}
