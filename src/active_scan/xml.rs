//! Serde model of the parts of nmap's XML output (`-oX`) we use.

use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct NmapRun {
    #[serde(rename = "host", default)]
    pub hosts: Vec<Host>,
}

#[derive(Debug, Deserialize)]
pub struct Host {
    #[serde(rename = "address", default)]
    pub addresses: Vec<Address>,
    pub ports: Option<Ports>,
    pub os: Option<Os>,
}

#[derive(Debug, Deserialize)]
pub struct Address {
    #[serde(rename = "@addr")]
    pub addr: String,
    #[serde(rename = "@addrtype")]
    pub addrtype: String,
}

#[derive(Debug, Deserialize)]
pub struct Ports {
    #[serde(rename = "port", default)]
    pub ports: Vec<Port>,
}

#[derive(Debug, Deserialize)]
pub struct Port {
    #[serde(rename = "@protocol")]
    pub protocol: String,
    #[serde(rename = "@portid")]
    pub portid: u16,
    pub state: State,
    pub service: Option<ServiceEl>,
    #[serde(rename = "script", default)]
    pub scripts: Vec<Script>,
}

#[derive(Debug, Deserialize)]
pub struct State {
    #[serde(rename = "@state")]
    pub state: String,
}

#[derive(Debug, Deserialize)]
pub struct ServiceEl {
    #[serde(rename = "@name")]
    pub name: Option<String>,
    #[serde(rename = "@product")]
    pub product: Option<String>,
    #[serde(rename = "@version")]
    pub version: Option<String>,
    #[serde(rename = "@extrainfo")]
    pub extrainfo: Option<String>,
    #[serde(rename = "@tunnel")]
    pub tunnel: Option<String>,
    #[serde(rename = "cpe", default)]
    pub cpes: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct Script {
    #[serde(rename = "@id")]
    pub id: String,
    #[serde(rename = "table", default)]
    pub tables: Vec<Table>,
    #[serde(rename = "elem", default)]
    pub elems: Vec<Elem>,
}

#[derive(Debug, Deserialize)]
pub struct Table {
    #[serde(rename = "@key")]
    pub key: Option<String>,
    #[serde(rename = "table", default)]
    pub tables: Vec<Table>,
    #[serde(rename = "elem", default)]
    pub elems: Vec<Elem>,
}

#[derive(Debug, Deserialize)]
pub struct Elem {
    #[serde(rename = "@key")]
    pub key: Option<String>,
    #[serde(rename = "$text", default)]
    pub value: String,
}

#[derive(Debug, Deserialize)]
pub struct Os {
    #[serde(rename = "osmatch", default)]
    pub matches: Vec<OsMatch>,
}

#[derive(Debug, Deserialize)]
pub struct OsMatch {
    #[serde(rename = "@name")]
    pub name: String,
    #[serde(rename = "@accuracy")]
    pub accuracy: u8,
}

impl Table {
    pub fn elem(&self, key: &str) -> Option<&str> {
        self.elems
            .iter()
            .find(|e| e.key.as_deref() == Some(key))
            .map(|e| e.value.as_str())
    }

    pub fn table(&self, key: &str) -> Option<&Table> {
        self.tables.iter().find(|t| t.key.as_deref() == Some(key))
    }
}

impl Script {
    pub fn elem(&self, key: &str) -> Option<&str> {
        self.elems
            .iter()
            .find(|e| e.key.as_deref() == Some(key))
            .map(|e| e.value.as_str())
    }
}
