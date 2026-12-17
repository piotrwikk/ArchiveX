use reqwest::header::{HeaderMap, HeaderValue, USER_AGENT};
use serde::Serialize;
use serde_json::Value;
use sha1::{Digest, Sha1};
use std::time::Duration;
use url::Url;
use zeroize::Zeroize;

#[derive(Serialize)]
struct ArchiveResponse { availability: Value, snapshots: Vec<Value> }

fn safe_url(input: &str) -> Result<String, String> {
    let candidate = if input.starts_with("http://") || input.starts_with("https://") { input.to_string() } else { format!("https://{input}") };
    let parsed = Url::parse(&candidate).map_err(|_| "Enter a valid website URL or domain.".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") { return Err("Only HTTP and HTTPS URLs are supported.".into()); }
    let host = parsed.host_str().ok_or("Missing hostname")?.to_lowercase();
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") || host == "127.0.0.1" || host == "::1" || host.starts_with("10.") || host.starts_with("192.168.") || host.starts_with("169.254.") || host.starts_with("172.16.") || host.starts_with("172.17.") || host.starts_with("172.18.") || host.starts_with("172.19.") || host.starts_with("172.2") || host.starts_with("172.30.") || host.starts_with("172.31.") { return Err("Local and private network addresses are not allowed.".into()); }
    Ok(parsed.to_string())
}

#[tauri::command]
async fn archive_lookup(input: String) -> Result<ArchiveResponse, String> {
    let url = safe_url(&input)?;
    let client = reqwest::Client::builder().timeout(Duration::from_secs(25)).user_agent("ArchiveX/0.1.0").build().map_err(|e| e.to_string())?;
    let availability_url = Url::parse_with_params("https://archive.org/wayback/available", &[("url", url.as_str())]).map_err(|e| e.to_string())?;
    let response = client.get(availability_url).send().await.map_err(|e| format!("Internet Archive request failed: {e}"))?;
    if !response.status().is_success() { return Err(format!("Internet Archive returned HTTP {}", response.status())); }
    let json: Value = response.json().await.map_err(|e| e.to_string())?;
    let availability = json.get("archived_snapshots").and_then(|v| v.get("closest")).cloned().unwrap_or(Value::Null);
    let cdx = Url::parse_with_params("https://web.archive.org/cdx/search/cdx", &[("url",url.as_str()),("output","json"),("filter","statuscode:200"),("collapse","timestamp:6"),("fl","timestamp,original,statuscode")]).map_err(|e| e.to_string())?;
    let response = client.get(cdx).send().await.map_err(|e| format!("CDX request failed: {e}"))?;
    let mut snapshots = Vec::new();
    if response.status().is_success() {
        let body = response.text().await.unwrap_or_default();
        let mut lines = body.lines(); let _ = lines.next();
        for line in lines.take(100) {
            if let Ok(row) = serde_json::from_str::<Vec<String>>(line) {
                if row.len() >= 3 { snapshots.push(serde_json::json!({"timestamp":row[0],"original":row[1],"statuscode":row[2]})); }
            }
        }
    }
    Ok(ArchiveResponse { availability, snapshots })
}

#[tauri::command]
async fn check_password_exposure(mut password: String) -> Result<Value, String> {
    if password.is_empty() || password.len() > 1024 { password.zeroize(); return Err("Enter a password between 1 and 1024 bytes.".into()); }
    let digest = hex::encode_upper(Sha1::digest(password.as_bytes()));
    let (prefix, suffix) = digest.split_at(5);
    password.zeroize();
    let client = reqwest::Client::builder().timeout(Duration::from_secs(20)).user_agent("ArchiveX/0.1.0").build().map_err(|e| e.to_string())?;
    let response = client.get(format!("https://api.pwnedpasswords.com/range/{prefix}")).header("Add-Padding","true").send().await.map_err(|e| format!("Pwned Passwords request failed: {e}"))?;
    if !response.status().is_success() { return Err(format!("Pwned Passwords returned HTTP {}",response.status())); }
    let body = response.text().await.map_err(|e| e.to_string())?;
    let count = body.lines().find_map(|line| { let (s,n)=line.split_once(':')?; if s.eq_ignore_ascii_case(suffix) { n.trim().parse::<u64>().ok() } else { None } }).unwrap_or(0);
    Ok(serde_json::json!({"count":count}))
}

fn encode_component(s:&str)->String { s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.@".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect() }

#[tauri::command]
async fn email_breach_lookup(email:String, api_key:String)->Result<Vec<Value>,String> {
    if !email.contains('@') || email.len()>320 { return Err("Enter a valid email address.".into()); }
    if api_key.trim().is_empty() { return Err("A Have I Been Pwned API key is required.".into()); }
    let mut headers=HeaderMap::new();
    headers.insert("hibp-api-key",HeaderValue::from_str(api_key.trim()).map_err(|_|"Invalid API key characters.")?);
    headers.insert(USER_AGENT,HeaderValue::from_static("ArchiveX/0.1.0"));
    let client=reqwest::Client::builder().default_headers(headers).timeout(Duration::from_secs(20)).build().map_err(|e|e.to_string())?;
    let url=format!("https://haveibeenpwned.com/api/v3/breachedaccount/{}?truncateResponse=false",encode_component(&email));
    let response=client.get(url).send().await.map_err(|e|format!("Have I Been Pwned request failed: {e}"))?;
    if response.status()==reqwest::StatusCode::NOT_FOUND { return Ok(Vec::new()); }
    if response.status()==reqwest::StatusCode::UNAUTHORIZED { return Err("The API key was rejected. Check your key.".into()); }
    if response.status()==reqwest::StatusCode::TOO_MANY_REQUESTS { return Err("Provider rate limit reached. Try again later.".into()); }
    if !response.status().is_success() { return Err(format!("Have I Been Pwned returned HTTP {}",response.status())); }
    response.json::<Vec<Value>>().await.map_err(|e|format!("Could not read breach response: {e}"))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default().invoke_handler(tauri::generate_handler![archive_lookup,check_password_exposure,email_breach_lookup]).run(tauri::generate_context!()).expect("error while running ArchiveX");
}
