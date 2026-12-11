# (T)RustMeter

`trustmeter` rates the external security of a business partner from its domains: how much you can
*trust* them, measured in Rust. It collects what anyone on the Internet can see about the
partner's attack surface and turns it into ranked findings and an A–F grade, with a NIS2
Art. 21 view for supply-chain due diligence.

All the partner's domains go into one report: `report.md` for people and `scan.json` with every
observation. Scoring is deterministic, and every weight is in `rules/default.toml`.

## What it checks

- **Discovery**: subdomains from Certificate Transparency logs (ctlogs.dev, crt.sh) and MX hosts.
- **Network**: network owner, hosting country, other domains sharing the same IP (RIPEstat, Shodan
  InternetDB).
- **Services**: open ports and software versions (Shodan InternetDB; nmap in active mode).
- **Vulnerabilities**: CVEs of the detected versions (NVD), weighted by active exploitation
  (CISA KEV), exploitation probability (FIRST EPSS), public exploits (Exploit-DB) and how long
  each CVE has been public.
  When a banner shows a Debian or Ubuntu package (`OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`,
  `Apache/2.4.52 (Ubuntu)`), or Shodan reports one of those systems for the IP, each CVE is
  checked against the distribution's security data (OSV.dev): fixes backported to the
  installed package are taken into account, and CVEs whose fix cannot be confirmed from outside,
  or that the distribution does not list for its package, are reported separately as
  *probably fixed or not applicable*.
- **Exposure**: services that should not face the Internet: remote access, file sharing,
  databases, container APIs, message brokers, LDAP, SNMP, admin consoles. Hosts flagged as
  end-of-life or compromised. Exposed `.git`, `.env` and server-status pages (active).
- **TLS**: expired, untrusted, self-signed or mismatched certificates, weak keys and signatures.
  Legacy protocols and weak ciphers (active).
- **Email**: SPF, DMARC, DKIM, MTA-STS, TLS-RPT.
- **DNS & domain**: DNSSEC, CAA, nameserver redundancy, registration expiry and transfer lock
  (RDAP), zone transfer (active).
- **Web**: HTTPS enforcement, security headers, cookie flags, version disclosure, admin consoles,
  directory listings, security.txt.
- **Subdomain takeover**: dangling CNAMEs and unclaimed cloud resources (can-i-take-over-xyz).
- **Reputation**: IPs and domains on blocklists (Spamhaus ZEN and DBL, SpamCop).
- **Context**: hosting outside the EU/EEA, shared IPs, related domains linked from the home pages
  (informational).

Sources that fail or are skipped are listed in the report's coverage table.

## Quickstart

Requirements: Rust 1.89+. For active mode, also `nmap` and `dig`. The `exploitdb` package is
optional and adds public exploit data.

```bash
cargo install --path .
cp .env.example .env    # add a free NVD API key: CVE lookups go ~10x faster

# Passive: public data plus ordinary visitor requests, no port scanning
trustmeter example.com,example.net --passive --tag acme

# Active: adds nmap, zone-transfer and exposed-file probes
sudo -E trustmeter example.com --active --tag acme
```

> [!WARNING]
> Use `--active` only with the partner's **written authorisation**. Scanning systems without
> permission may be unlawful and may breach contracts.

Reports are written to `reports/<tag>/`. Run `trustmeter --help` for every option. Check the
terms of each data source for your use: some free tiers (Spamhaus, ctlogs.dev) are
non-commercial.

Licensed under MIT or Apache-2.0, at your option. See [NOTICE](NOTICE).
