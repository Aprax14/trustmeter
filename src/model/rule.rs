//! Catalog of every rule the tool can raise. Titles, categories and
//! remediation live here (code); the numeric scores live in the rules TOML
//! so they can be tuned without recompiling.

use serde::{Serialize, Serializer};

use super::category::Category;

macro_rules! define_rules {
    ($( $variant:ident => ($key:literal, $cat:ident, $title:literal, $fix:literal) ),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum RuleId { $($variant),+ }

        impl RuleId {
            pub const ALL: &'static [RuleId] = &[$(RuleId::$variant),+];

            /// Stable identifier, used as the key in the rules TOML.
            pub fn key(self) -> &'static str {
                match self { $(RuleId::$variant => $key),+ }
            }

            pub fn category(self) -> Category {
                match self { $(RuleId::$variant => Category::$cat),+ }
            }

            pub fn title(self) -> &'static str {
                match self { $(RuleId::$variant => $title),+ }
            }

            pub fn remediation(self) -> &'static str {
                match self { $(RuleId::$variant => $fix),+ }
            }
        }
    };
}

define_rules! {
    // ── Vulnerabilities ────────────────────────────────────────────────
    VulnerableSoftware => ("vulnerable_software", Vulnerabilities,
        "Software with known vulnerabilities",
        "Upgrade to a release that fixes the listed CVEs, starting with those in CISA KEV or with public exploits. Where the OS vendor backports fixes (Debian, Ubuntu, RHEL), confirm the package patch level before closing the finding."),
    EndOfLifeSoftware => ("end_of_life_software", Vulnerabilities,
        "End-of-life software exposed to the Internet",
        "Migrate to a vendor-supported release: end-of-life software receives no security fixes."),
    CompromisedHost => ("compromised_host", Vulnerabilities,
        "Host flagged as compromised by Internet scanners",
        "Start incident response: isolate the host, investigate, rebuild from a known-good image."),

    // ── Network exposure ───────────────────────────────────────────────
    ExposedSmb => ("exposed_smb", NetworkExposure,
        "SMB / NetBIOS exposed to the Internet",
        "Block TCP 139/445 at the perimeter; reach file shares only through a VPN."),
    ExposedRdp => ("exposed_rdp", NetworkExposure,
        "RDP exposed to the Internet",
        "Put RDP behind a VPN or an RD Gateway with MFA; never expose TCP 3389 directly."),
    ExposedVnc => ("exposed_vnc", NetworkExposure,
        "VNC exposed to the Internet",
        "Remove VNC from the Internet; use a VPN with MFA for remote administration."),
    ExposedTelnet => ("exposed_telnet", NetworkExposure,
        "Telnet exposed to the Internet",
        "Disable Telnet (cleartext credentials); use SSH restricted by source IP."),
    ExposedFtp => ("exposed_ftp", NetworkExposure,
        "Plain FTP exposed to the Internet",
        "Replace FTP with SFTP or FTPS and restrict access by source IP."),
    ExposedDatabase => ("exposed_database", NetworkExposure,
        "Database service exposed to the Internet",
        "Bind databases to private interfaces and firewall them; reach them via VPN or bastion host only."),
    ExposedContainerApi => ("exposed_container_api", NetworkExposure,
        "Container / orchestration API exposed to the Internet",
        "Firewall the Docker/Kubernetes/etcd API ports; require mutual TLS and restrict to management networks."),
    ExposedWinRm => ("exposed_winrm", NetworkExposure,
        "WinRM exposed to the Internet",
        "Restrict WinRM to management networks or a VPN."),
    ExposedLdap => ("exposed_ldap", NetworkExposure,
        "LDAP / directory service exposed to the Internet",
        "Restrict directory services to internal networks; never expose a domain controller."),
    ExposedMessageBroker => ("exposed_message_broker", NetworkExposure,
        "Message broker / coordination service exposed to the Internet",
        "Firewall RabbitMQ, Kafka, MQTT, ActiveMQ, NATS and ZooKeeper; allow only application servers, with authentication and TLS."),
    ExposedFileShare => ("exposed_file_share", NetworkExposure,
        "NFS / rsync exposed to the Internet",
        "Block NFS (2049) and rsync (873) at the perimeter; share files only over a VPN or SFTP."),
    ExposedSnmp => ("exposed_snmp", NetworkExposure,
        "SNMP exposed to the Internet",
        "Block SNMP (UDP 161) from the Internet; use SNMPv3 with authentication on management networks only."),
    ExposedSsh => ("exposed_ssh", NetworkExposure,
        "SSH exposed to the Internet",
        "Restrict SSH by source IP or VPN, enforce key-based authentication, disable password login."),
    ExposedAdminInterface => ("exposed_admin_interface", NetworkExposure,
        "Administrative web interface exposed to the Internet",
        "Put management consoles (Portainer, phpMyAdmin, Grafana, routers…) behind a VPN or SSO with MFA, or restrict by IP."),
    ExposedGitRepository => ("exposed_git_repository", NetworkExposure,
        "Git repository metadata publicly downloadable",
        "Block access to /.git/ on the web server and rotate any secrets the repository contained."),
    ExposedEnvFile => ("exposed_env_file", NetworkExposure,
        "Environment / secrets file publicly downloadable",
        "Remove the file from the web root, block dotfiles, and rotate every credential it contained."),
    ExposedServerStatus => ("exposed_server_status", NetworkExposure,
        "Web server status page publicly accessible",
        "Restrict /server-status and similar diagnostic pages to localhost or management IPs."),
    DirectoryListing => ("directory_listing", NetworkExposure,
        "Directory listing enabled",
        "Disable automatic directory indexes on the web server."),

    // ── TLS ────────────────────────────────────────────────────────────
    TlsCertExpired => ("tls_cert_expired", Tls,
        "Expired TLS certificate",
        "Renew the certificate and automate renewal (ACME) with expiry monitoring."),
    TlsCertExpiringSoon => ("tls_cert_expiring_soon", Tls,
        "TLS certificate expiring within 14 days",
        "Renew the certificate now and automate renewal with monitoring."),
    TlsCertSelfSigned => ("tls_cert_self_signed", Tls,
        "Self-signed TLS certificate",
        "Use a certificate from a publicly trusted CA for Internet-facing services."),
    TlsCertUntrusted => ("tls_cert_untrusted", Tls,
        "TLS certificate not trusted (unknown issuer or incomplete chain)",
        "Serve the full intermediate chain and use a publicly trusted CA."),
    TlsCertNameMismatch => ("tls_cert_name_mismatch", Tls,
        "TLS certificate does not match the hostname",
        "Issue a certificate whose SAN covers the hostname, or stop publishing the hostname."),
    TlsWeakKey => ("tls_weak_key", Tls,
        "Weak certificate key",
        "Reissue the certificate with RSA ≥ 2048 bits or ECDSA P-256 or stronger."),
    TlsWeakSignature => ("tls_weak_signature", Tls,
        "Certificate signed with a deprecated hash (SHA-1/MD5)",
        "Reissue the certificate with a SHA-256 or stronger signature."),
    TlsLegacyProtocol => ("tls_legacy_protocol", Tls,
        "Deprecated TLS 1.0 / 1.1 enabled",
        "Disable TLS 1.0 and 1.1; offer TLS 1.2 and 1.3 only."),
    TlsSslProtocol => ("tls_ssl_protocol", Tls,
        "Obsolete SSLv2 / SSLv3 enabled",
        "Disable SSLv2 and SSLv3 immediately (POODLE, DROWN)."),
    TlsWeakCiphers => ("tls_weak_ciphers", Tls,
        "Weak TLS cipher suites offered",
        "Remove cipher suites graded below A by nmap (RC4, 3DES, export, NULL, CBC with SHA-1 where possible)."),

    // ── Email ──────────────────────────────────────────────────────────
    SpfMissing => ("spf_missing", EmailSecurity,
        "No SPF record",
        "Publish an SPF record listing the authorised senders and ending in -all (or ~all while testing)."),
    SpfPermissive => ("spf_permissive", EmailSecurity,
        "SPF allows any sender (+all)",
        "Replace +all with -all: +all authorises the whole Internet to send as the domain."),
    SpfNeutral => ("spf_neutral", EmailSecurity,
        "SPF does not reject unauthorised senders (?all or no 'all')",
        "End the SPF record with -all (or ~all)."),
    SpfMultipleRecords => ("spf_multiple_records", EmailSecurity,
        "Multiple SPF records (SPF permerror)",
        "Merge the SPF records into one: with several, receivers treat SPF as failed."),
    SpfTooManyLookups => ("spf_too_many_lookups", EmailSecurity,
        "SPF exceeds the 10 DNS-lookup limit (RFC 7208)",
        "Flatten or remove includes so evaluation stays within 10 DNS lookups."),
    DmarcMissing => ("dmarc_missing", EmailSecurity,
        "No DMARC record",
        "Publish _dmarc with p=none and rua reporting, then move to p=quarantine and p=reject."),
    DmarcPolicyNone => ("dmarc_policy_none", EmailSecurity,
        "DMARC in monitor-only mode (p=none)",
        "Move the DMARC policy to quarantine and then reject once the reports are clean."),
    DmarcPartialCoverage => ("dmarc_partial_coverage", EmailSecurity,
        "DMARC applies to only part of the mail (pct < 100)",
        "Raise pct to 100."),
    DmarcNoReporting => ("dmarc_no_reporting", EmailSecurity,
        "DMARC without aggregate reporting (no rua)",
        "Add a rua= address so spoofing attempts and misconfigurations are visible."),
    DkimNotFound => ("dkim_not_found", EmailSecurity,
        "No DKIM key found on common selectors",
        "Sign outgoing mail with DKIM. Selectors cannot be enumerated: confirm with the partner which selector they use."),
    DkimWeakKey => ("dkim_weak_key", EmailSecurity,
        "Weak DKIM key (< 1024 bits)",
        "Rotate DKIM keys to RSA 2048 bits."),
    MtaStsMissing => ("mta_sts_missing", EmailSecurity,
        "No MTA-STS policy",
        "Publish MTA-STS (_mta-sts TXT and https://mta-sts.<domain>/.well-known/mta-sts.txt) to enforce TLS for inbound mail."),
    TlsRptMissing => ("tls_rpt_missing", EmailSecurity,
        "No SMTP TLS reporting (TLS-RPT)",
        "Publish _smtp._tls TXT with rua= to receive reports on mail-delivery TLS failures."),

    // ── DNS & domain ───────────────────────────────────────────────────
    DnssecMissing => ("dnssec_missing", DnsDomain,
        "DNSSEC not enabled",
        "Enable DNSSEC signing at the DNS provider and publish the DS record at the registrar."),
    CaaMissing => ("caa_missing", DnsDomain,
        "No CAA record",
        "Publish CAA records listing the CAs allowed to issue certificates for the domain."),
    NameserverRedundancy => ("nameserver_redundancy", DnsDomain,
        "Insufficient nameserver redundancy",
        "Use at least two nameservers on different networks."),
    ZoneTransferAllowed => ("zone_transfer_allowed", DnsDomain,
        "DNS zone transfer (AXFR) allowed to anyone",
        "Restrict AXFR to secondary nameservers (allow-transfer / TSIG)."),
    DanglingCname => ("dangling_cname", DnsDomain,
        "Dangling CNAME (target does not resolve)",
        "Remove DNS records pointing to resources that no longer exist."),
    SubdomainTakeover => ("subdomain_takeover", DnsDomain,
        "Possible subdomain takeover",
        "Remove the CNAME or reclaim the resource at the cloud provider now: an attacker can serve content on this subdomain."),
    DomainExpiringSoon => ("domain_expiring_soon", DnsDomain,
        "Domain registration expires within 30 days",
        "Renew the domain and enable auto-renewal."),
    DomainTransferLockMissing => ("domain_transfer_lock_missing", DnsDomain,
        "Domain transfer lock not set",
        "Enable clientTransferProhibited (registrar lock)."),
    WildcardDns => ("wildcard_dns", Context,
        "Wildcard DNS record",
        "Informational: every subdomain resolves, which hides typos and enlarges the attack surface."),

    // ── Web ────────────────────────────────────────────────────────────
    HttpsNotEnforced => ("https_not_enforced", WebSecurity,
        "HTTP not redirected to HTTPS",
        "Redirect all plain-HTTP requests to HTTPS (301) and enable HSTS."),
    HstsMissing => ("hsts_missing", WebSecurity,
        "HSTS header missing",
        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains."),
    CspMissing => ("csp_missing", WebSecurity,
        "Content-Security-Policy header missing",
        "Define a Content-Security-Policy to limit script sources (mitigates XSS)."),
    ClickjackingProtectionMissing => ("clickjacking_protection_missing", WebSecurity,
        "No clickjacking protection",
        "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'/'self'."),
    ContentTypeOptionsMissing => ("content_type_options_missing", WebSecurity,
        "X-Content-Type-Options header missing",
        "Send X-Content-Type-Options: nosniff."),
    InsecureCookie => ("insecure_cookie", WebSecurity,
        "Cookies set without Secure / HttpOnly",
        "Mark every cookie Secure; mark session cookies HttpOnly too, and set SameSite=Lax or Strict."),
    VersionDisclosure => ("version_disclosure", WebSecurity,
        "Software version disclosed in HTTP headers",
        "Hide version numbers (ServerTokens Prod, server_tokens off, expose_php = Off)."),
    SecurityTxtMissing => ("security_txt_missing", WebSecurity,
        "No security.txt (RFC 9116)",
        "Publish /.well-known/security.txt with a contact for vulnerability disclosure (NIS2 Art. 21(2)(e))."),

    // ── Reputation ─────────────────────────────────────────────────────
    IpBlocklisted => ("ip_blocklisted", Reputation,
        "IP address on a public blocklist",
        "Find out why the IP was listed (spam, malware, compromise), clean up and request delisting."),
    DomainBlocklisted => ("domain_blocklisted", Reputation,
        "Domain on a public blocklist",
        "Investigate a possible compromise or abuse of the domain and request delisting."),

    // ── Context (informational, no penalty by default) ─────────────────
    HostingOutsideEea => ("hosting_outside_eea", Context,
        "Assets hosted outside the EU/EEA",
        "Informational for supply-chain and data-location assessments (GDPR, NIS2 Art. 21(3))."),
    SharedHosting => ("shared_hosting", Context,
        "Assets on shared IP addresses",
        "Informational: the IP also serves unrelated domains, so findings on it may belong to the hosting provider or another tenant."),
}

impl Serialize for RuleId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.key())
    }
}

impl RuleId {
    pub fn from_key(key: &str) -> Option<RuleId> {
        RuleId::ALL.iter().copied().find(|r| r.key() == key)
    }

    /// Rules whose score is computed from data (CVSS/KEV/EPSS) rather than
    /// taken from the rules file.
    pub fn is_computed(self) -> bool {
        matches!(self, RuleId::VulnerableSoftware)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_unique() {
        let mut keys: Vec<_> = RuleId::ALL.iter().map(|r| r.key()).collect();
        keys.sort();
        let before = keys.len();
        keys.dedup();
        assert_eq!(before, keys.len());
    }
}
