//! Catalog of services that should not be reachable from the Internet.
//! Single source of truth for both classifying findings and choosing the
//! ports nmap must always scan.

use crate::model::{RuleId, Service, ServiceSource};

pub struct RiskyService {
    pub rule: RuleId,
    /// Default ports (used when only the port number is known, e.g. Shodan).
    pub ports: &'static [u16],
    /// nmap service names that identify it on any port.
    pub names: &'static [&'static str],
    /// Substrings of nmap's product name (lower-case). Needed for services
    /// that speak HTTP: nmap names them "http" and puts the real product here.
    pub products: &'static [&'static str],
    pub label: &'static str,
}

pub const CATALOG: &[RiskyService] = &[
    // First: consoles built on other products ("Elasticsearch Kibana",
    // "Portainer Docker UI") must not be taken for the product itself.
    RiskyService {
        rule: RuleId::ExposedAdminInterface,
        // 9090 (Prometheus) is too generic to flag by port alone.
        ports: &[5601],
        names: &[],
        products: &["kibana", "prometheus", "portainer", "grafana"],
        label: "monitoring / admin console",
    },
    RiskyService {
        rule: RuleId::ExposedSmb,
        ports: &[139, 445],
        names: &["microsoft-ds", "netbios-ssn"],
        products: &["samba"],
        label: "SMB/NetBIOS",
    },
    RiskyService {
        rule: RuleId::ExposedRdp,
        ports: &[3389],
        names: &["ms-wbt-server"],
        products: &["terminal services", "xrdp"],
        label: "RDP",
    },
    RiskyService {
        rule: RuleId::ExposedVnc,
        ports: &[5900, 5901, 5902],
        names: &["vnc"],
        products: &["vnc"],
        label: "VNC",
    },
    RiskyService {
        rule: RuleId::ExposedTelnet,
        ports: &[23, 2323],
        names: &["telnet"],
        products: &[],
        label: "Telnet",
    },
    RiskyService {
        rule: RuleId::ExposedFtp,
        ports: &[21],
        names: &["ftp"],
        products: &[],
        label: "FTP",
    },
    RiskyService {
        rule: RuleId::ExposedDatabase,
        ports: &[
            1433, 1521, 3306, 5432, 5984, 6379, 7474, 8086, 9042, 9200, 9300, 11211, 27017, 27018,
            28017,
        ],
        names: &[
            "ms-sql-s",
            "oracle-tns",
            "mysql",
            "postgresql",
            "couchdb",
            "redis",
            "neo4j",
            "cassandra",
            "elasticsearch",
            "memcached",
            "mongodb",
            "mongod",
        ],
        products: &[
            "elasticsearch",
            "opensearch",
            "influxdb",
            "couchdb",
            "neo4j",
            "mongodb",
            "redis",
            "mysql",
            "mariadb",
            "postgresql",
            "clickhouse",
            "memcached",
        ],
        label: "database",
    },
    RiskyService {
        rule: RuleId::ExposedContainerApi,
        ports: &[2375, 2376, 2379, 6443, 10250, 10255],
        names: &["docker", "etcd-client", "kubernetes"],
        products: &["docker", "etcd", "kubernetes", "kubelet"],
        label: "container/orchestration API",
    },
    RiskyService {
        rule: RuleId::ExposedWinRm,
        ports: &[5985, 5986],
        names: &["wsman", "wsmans"],
        products: &[],
        label: "WinRM",
    },
    RiskyService {
        rule: RuleId::ExposedLdap,
        ports: &[389, 636, 3268, 3269],
        names: &["ldap", "ldapssl"],
        products: &["openldap", "active directory ldap"],
        label: "LDAP",
    },
    RiskyService {
        rule: RuleId::ExposedMessageBroker,
        ports: &[1883, 2181, 4222, 5672, 8883, 9092, 15672, 61613, 61616],
        names: &["mqtt", "secure-mqtt", "amqp", "zookeeper", "kafka", "nats"],
        products: &[
            "rabbitmq",
            "mosquitto",
            "kafka",
            "zookeeper",
            "activemq",
            "nats",
            "emqx",
        ],
        label: "message broker / coordination service",
    },
    RiskyService {
        rule: RuleId::ExposedFileShare,
        ports: &[873, 2049],
        names: &["rsync", "nfs"],
        products: &["rsync", "nfs"],
        label: "file sharing (NFS/rsync)",
    },
    RiskyService {
        rule: RuleId::ExposedSnmp,
        // SNMP runs on UDP and nmap scans TCP only: in practice this is
        // found from Shodan data, not by nmap.
        ports: &[161],
        names: &["snmp"],
        products: &["snmp"],
        label: "SNMP",
    },
    RiskyService {
        rule: RuleId::ExposedSsh,
        ports: &[22, 2222],
        names: &["ssh"],
        products: &["openssh", "dropbear"],
        label: "SSH",
    },
];

/// Which catalog entry, if any, a service belongs to.
///
/// With nmap data: service name first, then product name (services speaking
/// HTTP are named "http" and only the product says what they are). If nmap
/// identified the service and it matches neither, it is not in the catalog.
/// The default port decides only when nothing better is known: Shodan data,
/// or nmap could not identify the service.
pub fn classify(svc: &Service) -> Option<&'static RiskyService> {
    if svc.source == ServiceSource::Nmap {
        if let Some(name) = svc.name.as_deref()
            && let Some(r) = CATALOG.iter().find(|r| r.names.contains(&name))
        {
            return Some(r);
        }
        if let Some(product) = svc.product.as_deref().map(str::to_ascii_lowercase)
            && let Some(r) = CATALOG
                .iter()
                .find(|r| r.products.iter().any(|p| product.contains(p)))
        {
            return Some(r);
        }
        if svc.name.as_deref().is_some_and(|n| n != "unknown") {
            return None;
        }
    }
    CATALOG.iter().find(|r| r.ports.contains(&svc.port))
}

/// Every default port of the catalog, sorted: nmap always scans these.
pub fn all_ports() -> Vec<u16> {
    let mut ports: Vec<u16> = CATALOG
        .iter()
        .flat_map(|r| r.ports.iter().copied())
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc(port: u16, source: ServiceSource, name: Option<&str>, product: Option<&str>) -> Service {
        Service {
            port,
            transport: "tcp".into(),
            name: name.map(str::to_string),
            product: product.map(str::to_string),
            version: None,
            extrainfo: None,
            cpes: Vec::new(),
            tls: false,
            source,
            tls_scan: None,
        }
    }

    fn rule_of(s: &Service) -> Option<RuleId> {
        classify(s).map(|r| r.rule)
    }

    /// nmap names services speaking HTTP "http": the product (as in
    /// nmap-service-probes) says what they are.
    #[test]
    fn http_services_are_recognised_by_product() {
        let cases = [
            (
                9200,
                "Elasticsearch REST API",
                Some(RuleId::ExposedDatabase),
            ),
            (5984, "CouchDB httpd", Some(RuleId::ExposedDatabase)),
            (
                5601,
                "Elasticsearch Kibana",
                Some(RuleId::ExposedAdminInterface),
            ),
            (
                9000,
                "Portainer Docker UI",
                Some(RuleId::ExposedAdminInterface),
            ),
            (8086, "nginx", None),
        ];
        for (port, product, rule) in cases {
            let s = svc(port, ServiceSource::Nmap, Some("http"), Some(product));
            assert_eq!(rule_of(&s), rule, "{product}");
        }
    }

    #[test]
    fn nmap_identification_wins_over_the_port() {
        let redis = svc(7000, ServiceSource::Nmap, Some("redis"), None);
        assert_eq!(rule_of(&redis), Some(RuleId::ExposedDatabase));
        let ssh_on_5432 = svc(5432, ServiceSource::Nmap, Some("ssh"), Some("OpenSSH"));
        assert_eq!(rule_of(&ssh_on_5432), Some(RuleId::ExposedSsh));
        let unidentified = svc(6379, ServiceSource::Nmap, None, None);
        assert_eq!(rule_of(&unidentified), Some(RuleId::ExposedDatabase));
    }

    #[test]
    fn shodan_ports_are_classified_by_number() {
        let cases = [
            (6379, RuleId::ExposedDatabase),
            (27017, RuleId::ExposedDatabase),
            (5672, RuleId::ExposedMessageBroker),
            (9092, RuleId::ExposedMessageBroker),
            (2049, RuleId::ExposedFileShare),
            (161, RuleId::ExposedSnmp),
        ];
        for (port, rule) in cases {
            assert_eq!(
                rule_of(&svc(port, ServiceSource::InternetDb, None, None)),
                Some(rule),
                "port {port}"
            );
        }
        assert_eq!(
            rule_of(&svc(9090, ServiceSource::InternetDb, None, None)),
            None
        );
    }
}
