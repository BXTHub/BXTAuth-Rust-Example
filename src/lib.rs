use reqwest::blocking::Client;
use serde_json::Value;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

pub const API_URL: &str = "https://bxthub.com/bxt-auth/api/1.2/";

pub mod v1_2 {
    pub use super::BXTAuthApi;
}

pub struct BXTAuthApi {
    pub name: String,
    pub ownerid: String,
    pub secret: String,
    pub version: String,
    pub api_url: String,
    pub sessionid: String,
    pub initialized: bool,
    client: Client,
}

fn resolve_via_cloudflare_dns(host: &str) -> Vec<SocketAddr> {
    let mut addrs = Vec::new();
    let doh_client = match Client::builder().timeout(Duration::from_secs(5)).build() {
        Ok(c) => c,
        Err(_) => return addrs,
    };
    for dns_ip in ["1.1.1.1", "1.0.0.1"] {
        let url = format!("https://{}/dns-query?name={}&type=A", dns_ip, host);
        if let Ok(resp) = doh_client
            .get(&url)
            .header("Accept", "application/dns-json")
            .send()
        {
            if let Ok(json) = resp.json::<Value>() {
                if let Some(answers) = json.get("Answer").and_then(|v| v.as_array()) {
                    for ans in answers {
                        if ans.get("type").and_then(|t| t.as_u64()) == Some(1) {
                            if let Some(ip_str) = ans.get("data").and_then(|d| d.as_str()) {
                                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                                    addrs.push(SocketAddr::new(ip, 443));
                                }
                            }
                        }
                    }
                }
            }
        }
        if !addrs.is_empty() {
            break;
        }
    }
    addrs
}

impl BXTAuthApi {
    pub fn new(name: &str, ownerid: &str, secret: &str, version: &str, api_url: &str) -> Self {
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("BXTAuth");

        // Resolve all bxthub.com IPv4 addresses via Cloudflare DNS (1.1.1.1 / 1.0.0.1) with automatic failover
        let addrs = resolve_via_cloudflare_dns("bxthub.com");
        if !addrs.is_empty() {
            builder = builder.resolve_to_addrs("bxthub.com", &addrs);
        }

        let client = builder.build().expect("Failed to build BXTAuth HTTP client");
        Self {
            name: name.to_string(),
            ownerid: ownerid.to_string(),
            secret: secret.to_string(),
            version: version.to_string(),
            api_url: if api_url.is_empty() {
                API_URL.to_string()
            } else {
                api_url.to_string()
            },
            sessionid: String::new(),
            initialized: false,
            client,
        }
    }

    fn post(&self, params: &HashMap<&str, String>) -> Result<Value, String> {
        let resp = self
            .client
            .post(&self.api_url)
            .form(params)
            .send()
            .map_err(|e| format!("Network error: {}", e))?;

        let text = resp.text().map_err(|e| format!("Read error: {}", e))?;
        if text == "BXTAuth_Invalid" {
            return Err("Application does not exist (BXTAuth_Invalid)".to_string());
        }
        if text.trim().is_empty() {
            return Ok(serde_json::json!({ "success": true }));
        }
        serde_json::from_str::<Value>(&text)
            .map_err(|e| format!("Invalid JSON response: {} ({})", e, text))
    }

    pub fn init(&mut self, hash: Option<&str>) -> Result<Value, String> {
        let mut params = HashMap::new();
        params.insert("type", "init".to_string());
        params.insert("name", self.name.clone());
        params.insert("ownerid", self.ownerid.clone());
        params.insert("ver", self.version.clone());
        if let Some(h) = hash {
            params.insert("hash", h.to_string());
        }

        let json = self.post(&params)?;
        if json.get("success").and_then(|v| v.as_bool()) != Some(true) {
            let msg = json
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("Initialization failed");
            return Err(msg.to_string());
        }
        self.sessionid = json
            .get("sessionid")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        self.initialized = true;
        Ok(json)
    }

    pub fn get_hwid() -> String {
        #[cfg(target_os = "windows")]
        {
            if let Ok(out) = std::process::Command::new("powershell")
                .args(["-NoProfile", "-Command", "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value"])
                .output()
            {
                let sid = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !sid.is_empty() {
                    return sid;
                }
            }
        }
        String::new()
    }

    pub fn login(&self, username: &str, password: &str, hwid: Option<String>) -> Result<Value, String> {
        if !self.initialized {
            return Err("BXTAuth not initialized. Call init() first.".to_string());
        }
        let mut params = HashMap::new();
        params.insert("type", "login".to_string());
        params.insert("username", username.to_string());
        params.insert("pass", password.to_string());
        params.insert("hwid", hwid.unwrap_or_else(Self::get_hwid));
        params.insert("sessionid", self.sessionid.clone());
        params.insert("name", self.name.clone());
        params.insert("ownerid", self.ownerid.clone());

        let json = self.post(&params)?;
        if json.get("success").and_then(|v| v.as_bool()) != Some(true) {
            let msg = json
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("Login failed");
            return Err(msg.to_string());
        }
        Ok(json)
    }

    pub fn register(&self, username: &str, password: &str, key: &str, hwid: Option<String>) -> Result<Value, String> {
        if !self.initialized {
            return Err("BXTAuth not initialized. Call init() first.".to_string());
        }
        let mut params = HashMap::new();
        params.insert("type", "register".to_string());
        params.insert("username", username.to_string());
        params.insert("pass", password.to_string());
        params.insert("key", key.to_string());
        params.insert("hwid", hwid.unwrap_or_default());
        params.insert("sessionid", self.sessionid.clone());
        params.insert("name", self.name.clone());
        params.insert("ownerid", self.ownerid.clone());

        let json = self.post(&params)?;
        if json.get("success").and_then(|v| v.as_bool()) != Some(true) {
            let msg = json
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("Registration failed");
            return Err(msg.to_string());
        }
        Ok(json)
    }

    pub fn license(&self, key: &str, hwid: Option<String>) -> Result<Value, String> {
        if !self.initialized {
            return Err("BXTAuth not initialized. Call init() first.".to_string());
        }
        let mut params = HashMap::new();
        params.insert("type", "license".to_string());
        params.insert("key", key.to_string());
        params.insert("hwid", hwid.unwrap_or_default());
        params.insert("sessionid", self.sessionid.clone());
        params.insert("name", self.name.clone());
        params.insert("ownerid", self.ownerid.clone());

        let json = self.post(&params)?;
        if json.get("success").and_then(|v| v.as_bool()) != Some(true) {
            let msg = json
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("License login failed");
            return Err(msg.to_string());
        }
        Ok(json)
    }

    pub fn check(&self) -> Result<Value, String> {
        if !self.initialized {
            return Err("BXTAuth not initialized. Call init() first.".to_string());
        }
        let mut params = HashMap::new();
        params.insert("type", "check".to_string());
        params.insert("sessionid", self.sessionid.clone());
        params.insert("name", self.name.clone());
        params.insert("ownerid", self.ownerid.clone());

        let json = self.post(&params)?;
        if json.get("success").and_then(|v| v.as_bool()) != Some(true) {
            let msg = json
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("Session check failed");
            return Err(msg.to_string());
        }
        Ok(json)
    }

    pub fn log(&self, message: &str) -> Result<Value, String> {
        if !self.initialized {
            return Err("BXTAuth not initialized. Call init() first.".to_string());
        }
        let pcuser = std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "Unknown".to_string());
        let mut params = HashMap::new();
        params.insert("type", "log".to_string());
        params.insert("pcuser", pcuser);
        params.insert("message", message.to_string());
        params.insert("sessionid", self.sessionid.clone());
        params.insert("name", self.name.clone());
        params.insert("ownerid", self.ownerid.clone());

        self.post(&params)
    }
}
