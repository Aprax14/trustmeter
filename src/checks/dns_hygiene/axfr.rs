//! Zone transfer test with `dig AXFR` (active mode only).

use tokio::process::Command;

/// Nameservers that returned the full zone.
pub async fn test(domain: &str, nameservers: &[String]) -> Vec<String> {
    let mut open = Vec::new();
    for ns in nameservers {
        let output = Command::new("dig")
            .args(["AXFR", domain, &format!("@{ns}"), "+time=5", "+tries=1"])
            .output()
            .await;
        let Ok(output) = output else {
            tracing::warn!("dig not available: zone transfer test skipped");
            break;
        };
        if transfer_succeeded(&String::from_utf8_lossy(&output.stdout)) {
            open.push(ns.clone());
        }
    }
    open
}

/// A successful AXFR starts and ends with the SOA and contains records in
/// between; a refused one prints "Transfer failed".
fn transfer_succeeded(output: &str) -> bool {
    if output.contains("Transfer failed") || output.contains("communications error") {
        return false;
    }
    let records: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with(';'))
        .collect();
    let soa = records
        .iter()
        .filter(|l| l.split_whitespace().nth(3) == Some("SOA"))
        .count();
    soa >= 2 && records.len() > 2
}

#[cfg(test)]
mod tests {
    use super::transfer_succeeded;

    #[test]
    fn detects_refusal() {
        assert!(!transfer_succeeded("; Transfer failed."));
        let ok = "example.com. 3600 IN SOA a b 1 2 3 4 5\nwww.example.com. 300 IN A 1.2.3.4\nexample.com. 3600 IN SOA a b 1 2 3 4 5\n";
        assert!(transfer_succeeded(ok));
    }
}
