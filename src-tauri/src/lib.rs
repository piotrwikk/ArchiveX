use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{time::Duration, net::IpAddr, path::PathBuf};
use tauri::{AppHandle, Manager};
use url::Url;

fn http_client(seconds:u64)->Result<reqwest::Client,String>{
    reqwest::Client::builder().timeout(Duration::from_secs(seconds)).user_agent("ArchiveX/0.3.0").build().map_err(|e|e.to_string())
}
fn private_ip(ip:IpAddr)->bool{
    match ip{
        IpAddr::V4(v)=>v.is_private()||v.is_loopback()||v.is_link_local()||v.is_unspecified()||v.is_broadcast()||v.is_multicast(),
        IpAddr::V6(v)=>v.is_loopback()||v.is_unspecified()||v.is_unique_local()||v.is_unicast_link_local()||v.is_multicast()
    }
}
fn domain_name(input:&str)->Result<String,String>{
    let p=Url::parse(&format!("https://{}",input.trim().trim_end_matches('.'))).map_err(|_|"Invalid domain name.")?;
    let h=p.host_str().ok_or("Missing hostname")?.to_lowercase();
    if h.parse::<IpAddr>().is_ok()||h=="localhost"||h.ends_with(".local")||!h.contains('.')||h.len()>253{return Err("Enter a public DNS domain name.".into());}
    if h.chars().any(|c|!(c.is_ascii_alphanumeric()||c=='.'||c=='-'))||h.split('.').any(|label|label.is_empty()||label.len()>63||label.starts_with('-')||label.ends_with('-')){return Err("Invalid domain characters.".into());}
    Ok(h)
}
async fn dns_query(domain:&str,kind:&str)->Value{
    let c=match http_client(12){Ok(c)=>c,Err(e)=>return serde_json::json!({"error":e})};
    let u=match Url::parse_with_params("https://cloudflare-dns.com/dns-query",&[("name",domain),("type",kind)]){Ok(u)=>u,Err(e)=>return serde_json::json!({"error":e.to_string()})};
    match c.get(u).header("accept","application/dns-json").send().await{
        Ok(r)if r.status().is_success()=>r.json::<Value>().await.unwrap_or(Value::Null),
        Ok(r)=>serde_json::json!({"error":format!("HTTP {}",r.status())}),
        Err(e)=>serde_json::json!({"error":e.to_string()})
    }
}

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
        let rows=response.json::<Vec<Vec<String>>>().await.unwrap_or_default();
        for row in rows.into_iter().skip(1).take(100) {
            if row.len()>=3 {
                snapshots.push(serde_json::json!({"timestamp":row[0],"original":row[1],"statuscode":row[2]}));
            }
        }
    }
    Ok(ArchiveResponse { availability, snapshots })
}

#[tauri::command]
async fn domain_intel(input:String)->Result<Value,String>{
    let d=domain_name(&input)?;
    let c=http_client(20)?;
    let rdap=format!("https://rdap.org/domain/{d}");
    let cert=Url::parse_with_params("https://crt.sh/",&[("q",format!("%.{}",d)),("output","json".into())]).map_err(|e|e.to_string())?;
    let dmarc_name=format!("_dmarc.{d}");
    let (a,aaaa,mx,ns,txt,caa,dmarc,rdap_r,cert_r)=tokio::join!(
        dns_query(&d,"A"),dns_query(&d,"AAAA"),dns_query(&d,"MX"),dns_query(&d,"NS"),
        dns_query(&d,"TXT"),dns_query(&d,"CAA"),dns_query(&dmarc_name,"TXT"),
        c.get(rdap).send(),c.get(cert).send()
    );
    let rdap=match rdap_r{
        Ok(r)if r.status().is_success()=>r.json::<Value>().await.unwrap_or(Value::Null),
        Ok(r)=>serde_json::json!({"error":format!("RDAP HTTP {}",r.status())}),
        Err(e)=>serde_json::json!({"error":e.to_string()})
    };
    let certificates=match cert_r{
        Ok(r)if r.status().is_success()=>r.json::<Value>().await.unwrap_or(Value::Null),
        Ok(r)=>serde_json::json!({"error":format!("crt.sh HTTP {}",r.status())}),
        Err(e)=>serde_json::json!({"error":e.to_string()})
    };
    let mut subdomains=std::collections::BTreeSet::new();
    if let Some(records)=certificates.as_array(){
        for record in records.iter().take(5000){
            if let Some(names)=record.get("name_value").and_then(Value::as_str){
                for name in names.lines(){
                    let clean=name.trim().trim_start_matches("*.").to_ascii_lowercase();
                    if clean==d || clean.ends_with(&format!(".{d}")) { subdomains.insert(clean); }
                }
            }
        }
    }
    let txt_answers=txt.get("Answer").and_then(Value::as_array).cloned().unwrap_or_default();
    let spf:Vec<String>=txt_answers.iter().filter_map(|v|v.get("data").and_then(Value::as_str))
        .filter(|v|v.to_ascii_lowercase().contains("v=spf1")).map(|v|v.trim_matches('"').to_string()).collect();
    let dmarc_answers=dmarc.get("Answer").and_then(Value::as_array).cloned().unwrap_or_default();
    let dmarc_records:Vec<String>=dmarc_answers.iter().filter_map(|v|v.get("data").and_then(Value::as_str))
        .map(|v|v.trim_matches('"').to_string()).collect();
    let mx_records=mx.get("Answer").cloned().unwrap_or(Value::Null);
    Ok(serde_json::json!({
        "domain":d,
        "dns":{"A":a,"AAAA":aaaa,"MX":mx,"NS":ns,"TXT":txt,"CAA":caa},
        "email_security":{"spf_records":spf,"dmarc_records":dmarc_records,"mx_records":mx_records},
        "rdap":rdap,
        "subdomains":subdomains.into_iter().take(500).collect::<Vec<_>>(),
        "certificate_records":certificates.as_array().map(|a|a.len()).unwrap_or(0),
        "sources":["Cloudflare DNS over HTTPS","RDAP","crt.sh certificate transparency"]
    }))
}
#[tauri::command]
async fn ip_intel(input:String)->Result<Value,String>{let ip:IpAddr=input.trim().parse().map_err(|_|"Enter a valid IP address.")?;if private_ip(ip){return Err("Private and reserved IP addresses are not queried.".into());}let c=http_client(15)?;let r=c.get(format!("https://ipwho.is/{ip}")).send().await.map_err(|e|e.to_string())?;if !r.status().is_success(){return Err(format!("IP provider HTTP {}",r.status()));}let v=r.json::<Value>().await.map_err(|e|e.to_string())?;if v.get("success")==Some(&Value::Bool(false)){return Err(v["message"].as_str().unwrap_or("Lookup failed").into());}Ok(v)}
#[derive(Serialize)]
struct UsernameResult { site:String, status:String, detail:String, url:String }

async fn username_probe(client:reqwest::Client,site:&str,api_url:String,profile_url:String,expects_array:bool)->UsernameResult{
    let (status,detail)=match client.get(api_url).header("accept","application/json").send().await{
        Ok(response)=>{
            let code=response.status();
            if code.is_success(){
                let body=response.json::<Value>().await.unwrap_or(Value::Null);
                let found=if expects_array { body.as_array().map(|a|!a.is_empty()).unwrap_or(false) } else { body.as_object().map(|o|!o.is_empty()).unwrap_or(false) };
                if found { ("Confirmed by public API".to_string(),"The platform API returned an account record for this exact username.".to_string()) }
                else { ("No exact account returned".to_string(),"The API responded, but did not return an account record.".to_string()) }
            }else if code==reqwest::StatusCode::NOT_FOUND || code==reqwest::StatusCode::NO_CONTENT {
                ("Not found".to_string(),"The platform API returned no account for this username.".to_string())
            }else{
                (format!("Unverified (HTTP {})",code),"The platform did not provide a reliable public account response.".to_string())
            }
        },
        Err(e)=>("Unavailable".to_string(),format!("Request failed: {e}"))
    };
    UsernameResult{site:site.into(),status,detail,url:profile_url}
}

#[tauri::command]
async fn username_search(username:String)->Result<Vec<UsernameResult>,String>{
    let u=username.trim();
    if u.len()<2||u.len()>39||!u.chars().all(|c|c.is_ascii_alphanumeric()||c=='_'||c=='-'||c=='.'){
        return Err("Username must be 2–39 letters, numbers, dots, underscores or hyphens.".into());
    }
    let client=http_client(12)?;
    let gitlab=Url::parse_with_params("https://gitlab.com/api/v4/users",&[("username",u)]).map_err(|e|e.to_string())?.to_string();
    let devto=Url::parse_with_params("https://dev.to/api/users/by_username",&[("username",u)]).map_err(|e|e.to_string())?.to_string();
    let (github,gitlab_result,codeberg,devto_result)=tokio::join!(
        username_probe(client.clone(),"GitHub",format!("https://api.github.com/users/{u}"),format!("https://github.com/{u}"),false),
        username_probe(client.clone(),"GitLab",gitlab,format!("https://gitlab.com/{u}"),true),
        username_probe(client.clone(),"Codeberg",format!("https://codeberg.org/api/v1/users/{u}"),format!("https://codeberg.org/{u}"),false),
        username_probe(client.clone(),"Dev.to",devto,format!("https://dev.to/{u}"),false)
    );
    Ok(vec![github,gitlab_result,codeberg,devto_result])
}
#[tauri::command]
async fn hash_lookup(input:String)->Result<Value,String>{let h=input.trim().to_ascii_lowercase();if h.len()!=64||!h.chars().all(|c|c.is_ascii_hexdigit()){return Err("Enter a 64-character SHA-256 hash.".into());}let c=http_client(15)?;let r=c.get(format!("https://hashlookup.circl.lu/lookup/sha256/{h}")).send().await.map_err(|e|e.to_string())?;if r.status()==reqwest::StatusCode::NOT_FOUND{return Ok(serde_json::json!({"found":false,"hash":h}));}if !r.status().is_success(){return Err(format!("Hashlookup HTTP {}",r.status()));}Ok(serde_json::json!({"found":true,"hash":h,"record":r.json::<Value>().await.map_err(|e|e.to_string())?}))}

#[tauri::command]
async fn github_intel(username:String)->Result<Value,String>{
    let u=username.trim();
    if u.is_empty()||u.len()>39||!u.chars().all(|c|c.is_ascii_alphanumeric()||c=='-'){
        return Err("Enter a valid GitHub username (letters, numbers and hyphens; up to 39 characters).".into());
    }
    let client=http_client(18)?;
    let profile_url=format!("https://api.github.com/users/{u}");
    let repos_url=format!("https://api.github.com/users/{u}/repos?sort=updated&per_page=10&type=owner");
    let (profile_response,repos_response)=tokio::join!(client.get(profile_url).send(),client.get(repos_url).send());
    let profile_response=profile_response.map_err(|e|format!("GitHub profile request failed: {e}"))?;
    if profile_response.status()==reqwest::StatusCode::NOT_FOUND{return Ok(serde_json::json!({"found":false,"username":u}));}
    if profile_response.status()==reqwest::StatusCode::FORBIDDEN{return Err("GitHub API rate limit reached. Try again later.".into());}
    if !profile_response.status().is_success(){return Err(format!("GitHub profile API returned HTTP {}",profile_response.status()));}
    let profile=profile_response.json::<Value>().await.map_err(|e|e.to_string())?;
    let repos_response=repos_response.map_err(|e|format!("GitHub repositories request failed: {e}"))?;
    if repos_response.status()==reqwest::StatusCode::FORBIDDEN{return Err("GitHub API rate limit reached while retrieving repositories.".into());}
    if !repos_response.status().is_success(){return Err(format!("GitHub repositories API returned HTTP {}",repos_response.status()));}
    let repos=repos_response.json::<Vec<Value>>().await.map_err(|e|e.to_string())?;
    let repositories:Vec<Value>=repos.into_iter().map(|r|serde_json::json!({
        "name":r.get("full_name").cloned().unwrap_or(Value::Null),
        "description":r.get("description").cloned().unwrap_or(Value::Null),
        "language":r.get("language").cloned().unwrap_or(Value::Null),
        "stars":r.get("stargazers_count").cloned().unwrap_or(Value::Null),
        "forks":r.get("forks_count").cloned().unwrap_or(Value::Null),
        "updated_at":r.get("updated_at").cloned().unwrap_or(Value::Null),
        "url":r.get("html_url").cloned().unwrap_or(Value::Null),
        "archived":r.get("archived").cloned().unwrap_or(Value::Null)
    })).collect();
    Ok(serde_json::json!({
        "found":true,
        "profile":{"login":profile.get("login"),"name":profile.get("name"),"bio":profile.get("bio"),"company":profile.get("company"),"location":profile.get("location"),"blog":profile.get("blog"),"public_repos":profile.get("public_repos"),"followers":profile.get("followers"),"following":profile.get("following"),"created_at":profile.get("created_at"),"profile_url":profile.get("html_url")},
        "recent_public_repositories":repositories,
        "source":"GitHub public REST API",
        "caution":"Public profile details are self-reported and do not establish a real-world identity."
    }))
}

fn database(app:&AppHandle)->Result<rusqlite::Connection,String>{let mut p:PathBuf=app.path().app_data_dir().map_err(|e|e.to_string())?;std::fs::create_dir_all(&p).map_err(|e|e.to_string())?;p.push("archivex.sqlite3");let c=rusqlite::Connection::open(p).map_err(|e|e.to_string())?;c.execute_batch("PRAGMA foreign_keys=ON; CREATE TABLE IF NOT EXISTS cases(id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP); CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY AUTOINCREMENT,case_id INTEGER NOT NULL,kind TEXT NOT NULL,title TEXT NOT NULL,detail TEXT NOT NULL,source_url TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE);").map_err(|e|e.to_string())?;Ok(c)}
#[tauri::command]
fn case_list(app:AppHandle)->Result<Vec<Value>,String>{let c=database(&app)?;let mut s=c.prepare("SELECT id,title,created_at,(SELECT COUNT(*) FROM findings WHERE case_id=cases.id) FROM cases ORDER BY id DESC").map_err(|e|e.to_string())?;let rows=s.query_map([],|r|Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"title":r.get::<_,String>(1)?,"created_at":r.get::<_,String>(2)?,"findings":r.get::<_,i64>(3)?}))).map_err(|e|e.to_string())?;rows.collect::<Result<Vec<_>,_>>().map_err(|e|e.to_string())}
#[tauri::command]
fn case_create(app:AppHandle,title:String)->Result<i64,String>{let t=title.trim();if t.is_empty()||t.len()>160{return Err("Case title must be 1–160 characters.".into());}let c=database(&app)?;c.execute("INSERT INTO cases(title) VALUES(?1)",[t]).map_err(|e|e.to_string())?;Ok(c.last_insert_rowid())}
#[tauri::command]
fn case_add_finding(app:AppHandle,case_id:i64,kind:String,title:String,detail:String,source_url:Option<String>)->Result<(),String>{if title.len()>300||detail.len()>12000{return Err("Finding exceeds size limit.".into());}let c=database(&app)?;c.execute("INSERT INTO findings(case_id,kind,title,detail,source_url) VALUES(?1,?2,?3,?4,?5)",rusqlite::params![case_id,kind,title,detail,source_url.unwrap_or_default()]).map_err(|e|e.to_string())?;Ok(())}
#[tauri::command]
fn case_findings(app:AppHandle,case_id:i64)->Result<Vec<Value>,String>{let c=database(&app)?;let mut s=c.prepare("SELECT id,kind,title,detail,source_url,created_at FROM findings WHERE case_id=?1 ORDER BY id DESC").map_err(|e|e.to_string())?;let rows=s.query_map([case_id],|r|Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"kind":r.get::<_,String>(1)?,"title":r.get::<_,String>(2)?,"detail":r.get::<_,String>(3)?,"source_url":r.get::<_,String>(4)?,"created_at":r.get::<_,String>(5)?}))).map_err(|e|e.to_string())?;rows.collect::<Result<Vec<_>,_>>().map_err(|e|e.to_string())}
#[tauri::command]
fn case_delete(app:AppHandle,case_id:i64)->Result<(),String>{let c=database(&app)?;c.execute("DELETE FROM findings WHERE case_id=?1",[case_id]).map_err(|e|e.to_string())?;c.execute("DELETE FROM cases WHERE id=?1",[case_id]).map_err(|e|e.to_string())?;Ok(())}
#[derive(Serialize,Deserialize,Clone)]struct PluginManifest{id:String,name:String,description:String,category:String,endpoint:String,query_parameter:Option<String>}
fn plugins_dir(app:&AppHandle)->Result<PathBuf,String>{let mut p=app.path().app_config_dir().map_err(|e|e.to_string())?;p.push("plugins");std::fs::create_dir_all(&p).map_err(|e|e.to_string())?;Ok(p)}
#[tauri::command]
fn plugin_list(app:AppHandle)->Result<Vec<PluginManifest>,String>{let mut out=Vec::new();for e in std::fs::read_dir(plugins_dir(&app)?).map_err(|e|e.to_string())?{let p=e.map_err(|e|e.to_string())?.path();if p.extension().and_then(|x|x.to_str())!=Some("json"){continue;}if let Ok(s)=std::fs::read_to_string(p){if let Ok(m)=serde_json::from_str::<PluginManifest>(&s){out.push(m);}}}Ok(out)}
#[tauri::command]
async fn plugin_run(app:AppHandle,plugin_id:String,query:String)->Result<Value,String>{if plugin_id.len()>80||!plugin_id.chars().all(|c|c.is_ascii_alphanumeric()||c=='-'||c=='_'){return Err("Invalid plugin ID.".into());}let raw=std::fs::read_to_string(plugins_dir(&app)?.join(format!("{plugin_id}.json"))).map_err(|_|"Plugin manifest not found.")?;let m:PluginManifest=serde_json::from_str(&raw).map_err(|e|e.to_string())?;if m.id!=plugin_id{return Err("Plugin ID mismatch.".into());}let mut u=Url::parse(&m.endpoint).map_err(|_|"Invalid plugin URL.")?;if u.scheme()!="https"{return Err("Plugins must use HTTPS.".into());}let host=u.host_str().ok_or("Missing plugin host")?.to_lowercase();if host=="localhost"||host.ends_with(".local")||host.ends_with(".localhost"){return Err("Local plugin hosts are blocked.".into());}if let Ok(ip)=host.parse::<IpAddr>(){if private_ip(ip){return Err("Private plugin hosts are blocked.".into());}}let resolved=tokio::net::lookup_host((host.as_str(),443)).await.map_err(|_|"Plugin host could not be resolved.")?;if resolved.into_iter().any(|a|private_ip(a.ip())){return Err("Plugin host resolves to a private address.".into());}u.query_pairs_mut().append_pair(m.query_parameter.as_deref().unwrap_or("q"),&query);let r=http_client(20)?.get(u).send().await.map_err(|e|e.to_string())?;if !r.status().is_success(){return Err(format!("Plugin HTTP {}",r.status()));}let b=r.bytes().await.map_err(|e|e.to_string())?;if b.len()>1_000_000{return Err("Plugin response exceeds 1 MB.".into());}Ok(serde_json::from_slice(&b).unwrap_or_else(|_|serde_json::json!({"text":String::from_utf8_lossy(&b)})))}
#[derive(Clone)]struct LocalApiState{token:String}
fn authorize(h:&axum::http::HeaderMap,t:&str)->Result<(),(axum::http::StatusCode,String)>{if h.get("authorization").and_then(|v|v.to_str().ok())==Some(format!("Bearer {t}").as_str()){Ok(())}else{Err((axum::http::StatusCode::UNAUTHORIZED,"Bearer token required.".into()))}}
async fn local_health(h:axum::http::HeaderMap,axum::extract::State(s):axum::extract::State<LocalApiState>)->Result<axum::Json<Value>,(axum::http::StatusCode,String)>{authorize(&h,&s.token)?;Ok(axum::Json(serde_json::json!({"service":"ArchiveX Local API","version":"0.3.0","status":"ready"})))}
async fn local_domain(h:axum::http::HeaderMap,axum::extract::State(s):axum::extract::State<LocalApiState>,axum::Json(v):axum::Json<Value>)->Result<axum::Json<Value>,(axum::http::StatusCode,String)>{authorize(&h,&s.token)?;let d=v.get("domain").and_then(Value::as_str).ok_or((axum::http::StatusCode::BAD_REQUEST,"domain is required".into()))?;domain_intel(d.into()).await.map(axum::Json).map_err(|e|(axum::http::StatusCode::BAD_REQUEST,e))}
#[tauri::command]
async fn start_local_api()->Result<Value,String>{use std::sync::{Mutex,OnceLock};static API:OnceLock<Mutex<Option<Value>>>=OnceLock::new();let slot=API.get_or_init(||Mutex::new(None));if let Some(v)=slot.lock().map_err(|e|e.to_string())?.clone(){return Ok(v);}let token=uuid::Uuid::new_v4().to_string();let app=axum::Router::new().route("/api/v1/health",axum::routing::get(local_health)).route("/api/v1/domain",axum::routing::post(local_domain)).with_state(LocalApiState{token:token.clone()});let listener=tokio::net::TcpListener::bind("127.0.0.1:8765").await.map_err(|e|e.to_string())?;tokio::spawn(async move{let _=axum::serve(listener,app).await;});let v=serde_json::json!({"url":"http://127.0.0.1:8765","token":token});*slot.lock().map_err(|e|e.to_string())?=Some(v.clone());Ok(v)}



#[derive(Serialize)]
struct OsintToolInfo {
    id: &'static str,
    name: &'static str,
    category: &'static str,
    description: &'static str,
    executable: &'static str,
    project_url: &'static str,
    license: &'static str,
    install_windows: &'static str,
    install_linux: &'static str,
    install_method: &'static str,
    available: bool,
}
fn osint_catalog() -> Vec<(&'static str,&'static str,&'static str,&'static str,&'static str,&'static str,&'static str,&'static str,&'static str,&'static str)> {
    vec![
        ("sherlock","Sherlock","Username","Searches public websites for accounts matching an exact username.","sherlock","https://github.com/sherlock-project/sherlock","MIT","pipx install sherlock-project","pipx install sherlock-project","pipx"),
        ("maigret","Maigret","Username","Username search with profile metadata and report output.","maigret","https://github.com/soxoj/maigret","MIT","pipx install maigret","pipx install maigret","pipx"),
        ("holehe","Holehe","Email","Checks public registration signals for an email address; provider-dependent.","holehe","https://github.com/megadose/holehe","GPL-3.0","pipx install holehe","pipx install holehe","pipx"),
        ("theharvester","theHarvester","Domain","Collects public emails, hosts and names from supported sources.","theHarvester","https://github.com/laramies/theHarvester","GPL-2.0","pipx install theHarvester","pipx install theHarvester","pipx"),
        ("subfinder","Subfinder","Domain","Passive subdomain discovery using configured public sources.","subfinder","https://github.com/projectdiscovery/subfinder","MIT","Automatic: official prebuilt Windows/Linux release","Automatic: official prebuilt Linux release","release"),
        ("httpx","ProjectDiscovery httpx","Web probe","Checks an explicitly supplied host for HTTP status, page title and detected technologies. Only use on authorized targets.","httpx","https://github.com/projectdiscovery/httpx","MIT","Automatic: official prebuilt Windows/Linux release","Automatic: official prebuilt Linux release","release"),
        ("dnsx","dnsx","DNS","Resolves DNS records for a supplied domain using a fast DNS toolkit.","dnsx","https://github.com/projectdiscovery/dnsx","MIT","Automatic: official prebuilt Windows/Linux release","Automatic: official prebuilt Linux release","release"),
        ("katana","Katana","Web crawler","Crawls a supplied website to depth two. Only use on sites you own or are authorized to assess.","katana","https://github.com/projectdiscovery/katana","MIT","Automatic: official prebuilt Windows/Linux release","Automatic: official prebuilt Linux release","release"),
        ("gau","GetAllURLs (gau)","URLs","Collects known URLs for a domain from public sources.","gau","https://github.com/lc/gau","MIT","Automatic: official prebuilt Windows/Linux release","Automatic: official prebuilt Linux release","release"),
        ("waybackurls","waybackurls","URLs","Retrieves URLs known to the Internet Archive for a domain.","waybackurls","https://github.com/tomnomnom/waybackurls","MIT","Install manually: upstream does not publish a supported binary release","Install manually: upstream does not publish a supported binary release","manual"),
    ]
}
fn command_with_tool_path(program: &str) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    let mut paths: Vec<std::path::PathBuf> = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect();
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        paths.push(std::path::PathBuf::from(&home).join("go").join("bin"));
        paths.push(std::path::PathBuf::from(&home).join(".local").join("bin"));
    }
    if let Ok(path) = std::env::join_paths(paths) { command.env("PATH", path); }
    command
}
#[tauri::command]
fn osint_tool_status() -> Vec<OsintToolInfo> {
    osint_catalog().into_iter().map(|(id,name,category,description,executable,project_url,license,install_windows,install_linux,install_method)| {
        let available = command_with_tool_path(executable).arg("--version").output().is_ok();
        OsintToolInfo { id,name,category,description,executable,project_url,license,install_windows,install_linux,install_method,available }
    }).collect()
}
async fn install_prebuilt_release(tool_id:&str)->Result<Value,String>{
    let (repo,executable)=match tool_id {
        "subfinder"=>("projectdiscovery/subfinder","subfinder"),
        "httpx"=>("projectdiscovery/httpx","httpx"),
        "dnsx"=>("projectdiscovery/dnsx","dnsx"),
        "katana"=>("projectdiscovery/katana","katana"),
        "gau"=>("lc/gau","gau"),
        _=>return Err("No prebuilt release is configured for this tool.".into()),
    };
    let os=if cfg!(target_os="windows"){"windows"}else if cfg!(target_os="linux"){"linux"}else{return Err("Prebuilt installation is currently supported on Windows and Linux.".into())};
    if !cfg!(target_arch="x86_64"){return Err("Prebuilt installer currently supports x86_64 only.".into());}
    let client=http_client(90)?;
    let release:Value=client.get(format!("https://api.github.com/repos/{repo}/releases/latest"))
        .header("Accept","application/vnd.github+json").send().await.map_err(|e|format!("Could not retrieve official release metadata: {e}"))?
        .error_for_status().map_err(|e|format!("Upstream release lookup failed: {e}"))?.json().await.map_err(|e|format!("Invalid release metadata: {e}"))?;
    let assets=release.get("assets").and_then(Value::as_array).ok_or("Upstream release has no downloadable assets.")?;
    let asset=assets.iter().find(|a|{
        let n=a.get("name").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        let archive_ok=if tool_id=="gau" && os=="linux"{n.ends_with(".tar.gz")}else{n.ends_with(".zip")};
        archive_ok && n.contains(os) && (n.contains("amd64")||n.contains("x86_64"))
    }).ok_or_else(||format!("No official {os} x86_64 ZIP asset was published for {tool_id}."))?;
    let name=asset.get("name").and_then(Value::as_str).unwrap_or("release.zip");
    let url=asset.get("browser_download_url").and_then(Value::as_str).ok_or("Release asset has no download URL.")?;
    let bytes=client.get(url).send().await.map_err(|e|e.to_string())?.error_for_status().map_err(|e|e.to_string())?.bytes().await.map_err(|e|e.to_string())?;
    if bytes.len()>100_000_000{return Err("Release archive exceeds the 100 MB safety limit.".into());}
    let mut archive_path=std::env::temp_dir();archive_path.push(format!("archivex-{tool_id}-release.zip"));
    std::fs::write(&archive_path,&bytes).map_err(|e|format!("Could not save temporary release archive: {e}"))?;
    let mut extract_dir=std::env::temp_dir();extract_dir.push(format!("archivex-{tool_id}-extract"));
    let _=std::fs::remove_dir_all(&extract_dir);std::fs::create_dir_all(&extract_dir).map_err(|e|e.to_string())?;
    let extraction=if name.ends_with(".tar.gz"){
        std::process::Command::new("tar").arg("-xzf").arg(&archive_path).arg("-C").arg(&extract_dir).status()
    }else if cfg!(target_os="windows"){
        std::process::Command::new("powershell").args(["-NoProfile","-NonInteractive","-Command"]).arg(format!("Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",archive_path.to_string_lossy().replace("'","''"),extract_dir.to_string_lossy().replace("'","''"))).status()
    }else{
        std::process::Command::new("unzip").arg("-q").arg("-o").arg(&archive_path).arg("-d").arg(&extract_dir).status()
    }.map_err(|e|format!("Could not extract official release archive: {e}. Ensure the system ZIP utility is installed."))?;
    let _=std::fs::remove_file(&archive_path);
    if !extraction.success(){let _=std::fs::remove_dir_all(&extract_dir);return Err("Could not extract the official release archive.".into());}
    fn find_binary(dir:&std::path::Path,wanted:&str)->Option<PathBuf>{
        for entry in std::fs::read_dir(dir).ok()?{let path=entry.ok()?.path();if path.is_dir(){if let Some(found)=find_binary(&path,wanted){return Some(found);}}else if path.file_name().and_then(|x|x.to_str()).map(|x|x.eq_ignore_ascii_case(wanted)).unwrap_or(false){return Some(path);}}
        None
    }
    let filename=if cfg!(target_os="windows"){format!("{executable}.exe")}else{executable.to_string()};
    let binary=find_binary(&extract_dir,&filename).ok_or_else(||format!("The official archive {name} did not contain {filename}."))?;
    let home=std::env::var_os("USERPROFILE").or_else(||std::env::var_os("HOME")).ok_or("Could not determine the user home directory.")?;
    let mut bin_dir=PathBuf::from(home);bin_dir.push(".local");bin_dir.push("bin");std::fs::create_dir_all(&bin_dir).map_err(|e|e.to_string())?;
    let destination=bin_dir.join(&filename);std::fs::copy(&binary,&destination).map_err(|e|format!("Could not install executable: {e}"))?;
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt;let mut p=std::fs::metadata(&destination).map_err(|e|e.to_string())?.permissions();p.set_mode(0o755);std::fs::set_permissions(&destination,p).map_err(|e|e.to_string())?; }
    let _=std::fs::remove_dir_all(&extract_dir);
    Ok(serde_json::json!({"success":true,"stdout":format!("Installed official prebuilt binary from {repo} release asset {name} to {}",destination.display()),"stderr":"","duration_ms":0}))
}
#[derive(Serialize)]
struct PrerequisiteStatus { id: &'static str, name: &'static str, available: bool, detail: &'static str }

fn command_available(program:&str,args:&[&str])->bool{
    command_with_tool_path(program).args(args).output().map(|o|o.status.success()).unwrap_or(false)
}

#[tauri::command]
fn prerequisite_status()->Vec<PrerequisiteStatus>{
    let windows=cfg!(target_os="windows");
    let python=if windows{command_available("py",&["--version"])}else{command_available("python3",&["--version"])};
    let pipx=command_available("pipx",&["--version"]);
    vec![
        PrerequisiteStatus{id:"python",name:"Python 3",available:python,detail:if windows{"Python launcher (py)"}else{"python3 runtime"}},
        PrerequisiteStatus{id:"pipx",name:"pipx",available:pipx,detail:"Isolated Python application installer"}
    ]
}

#[tauri::command]
async fn install_prerequisite(prerequisite_id:String)->Result<Value,String>{
    if !matches!(prerequisite_id.as_str(),"python"|"pipx"){return Err("Unknown prerequisite.".into());}
    tokio::task::spawn_blocking(move||{
        use std::{process::Stdio,time::{Duration,Instant},thread,io::Read};
        let mut command:std::process::Command;
        if cfg!(target_os="windows"){
            if prerequisite_id=="python"{
                command=std::process::Command::new("winget");
                command.args(["install","--id","Python.Python.3.13","--exact","--silent","--accept-package-agreements","--accept-source-agreements"]);
            }else{
                if !command_available("py",&["--version"]){return Err("Install Python 3 first, then install pipx.".into());}
                command=std::process::Command::new("py");
                command.args(["-m","pip","install","--user","--only-binary=:all:","pipx"]);
            }
        }else if cfg!(target_os="linux"){
            let manager=["apt-get","dnf","zypper","pacman"].into_iter().find(|p|command_available(p,&["--version"])).ok_or("No supported Linux package manager found (apt, dnf, zypper or pacman).")?;
            command=std::process::Command::new("pkexec");
            match manager{
                "apt-get"=>{command.args(["apt-get","install","-y","python3","python3-pip","pipx"]);},
                "dnf"=>{command.args(["dnf","install","-y","python3","python3-pip","pipx"]);},
                "zypper"=>{command.args(["zypper","--non-interactive","install","python3","python3-pip","python3-pipx"]);},
                "pacman"=>{command.args(["pacman","-S","--needed","--noconfirm","python","python-pipx"]);},
                _=>return Err("Unsupported Linux package manager.".into())
            }
            if prerequisite_id=="python" && command_available("python3",&["--version"]){
                return Ok(serde_json::json!({"success":true,"stdout":"Python 3 is already installed.","stderr":"","duration_ms":0}));
            }
        }else{return Err("In-app prerequisite installation supports Windows and Linux only.".into());}
        let mut child=command_with_tool_path(command.get_program().to_string_lossy().as_ref())
            .args(command.get_args()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
            .map_err(|e|format!("Could not start prerequisite installer: {e}. On Windows install App Installer (winget); on Linux install pkexec/polkit."))?;
        let stdout=child.stdout.take().ok_or("Could not capture installer output")?;
        let stderr=child.stderr.take().ok_or("Could not capture installer errors")?;
        let out_thread=thread::spawn(move||{let mut b=Vec::new();let _=stdout.take(200_000).read_to_end(&mut b);String::from_utf8_lossy(&b).to_string()});
        let err_thread=thread::spawn(move||{let mut b=Vec::new();let _=stderr.take(200_000).read_to_end(&mut b);String::from_utf8_lossy(&b).to_string()});
        let started=Instant::now();
        let status=loop{
            if let Some(s)=child.try_wait().map_err(|e|e.to_string())?{break s;}
            if started.elapsed()>Duration::from_secs(600){let _=child.kill();let _=child.wait();return Err("Prerequisite installation exceeded ten minutes.".into());}
            thread::sleep(Duration::from_millis(250));
        };
        let stdout=out_thread.join().unwrap_or_default();
        let stderr=err_thread.join().unwrap_or_default();
        if !status.success(){return Err(format!("Prerequisite installer exited with {:?}.\\n{}\\n{}",status.code(),stdout,stderr));}
        Ok(serde_json::json!({"success":true,"stdout":stdout,"stderr":stderr,"duration_ms":started.elapsed().as_millis(),"note":"Restart ArchiveX if a newly installed executable is not detected."}))
    }).await.map_err(|e|e.to_string())?
}

#[tauri::command]
async fn install_osint_tool(tool_id: String) -> Result<Value,String> {
    if matches!(tool_id.as_str(),"subfinder"|"httpx"|"dnsx"|"katana"|"gau") {
        return install_prebuilt_release(&tool_id).await;
    }
    let (program,args):(String,Vec<String>) = match tool_id.as_str() {
        "sherlock" => ("pipx".into(),vec!["install".into(),"--pip-args=--only-binary=:all:".into(),"sherlock-project".into()]),
        "maigret" => ("pipx".into(),vec!["install".into(),"--pip-args=--only-binary=:all:".into(),"maigret".into()]),
        "holehe" => ("pipx".into(),vec!["install".into(),"--pip-args=--only-binary=:all:".into(),"holehe".into()]),
        "theharvester" => ("pipx".into(),vec!["install".into(),"--pip-args=--only-binary=:all:".into(),"theHarvester".into()]),
        "waybackurls" => return Err("The upstream project does not publish a supported prebuilt release. ArchiveX will not build it from source.".into()),
        _ => return Err("Unknown or unsupported GitHub tool.".into()),
    };
    tokio::task::spawn_blocking(move || {
        use std::{io::Read,process::Stdio,thread,time::{Duration,Instant}};
        let mut child=command_with_tool_path(&program).args(&args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
            .map_err(|e| format!("pipx is required for this tool. Install pipx first, then restart ArchiveX. Details: {e}"))?;
        let stdout=child.stdout.take().ok_or("Could not capture installer output")?;
        let stderr=child.stderr.take().ok_or("Could not capture installer errors")?;
        let out_thread=thread::spawn(move || {let mut b=Vec::new();let _=stdout.take(200_000).read_to_end(&mut b);String::from_utf8_lossy(&b).to_string()});
        let err_thread=thread::spawn(move || {let mut b=Vec::new();let _=stderr.take(200_000).read_to_end(&mut b);String::from_utf8_lossy(&b).to_string()});
        let started=Instant::now();
        let status=loop {
            if let Some(s)=child.try_wait().map_err(|e|e.to_string())? {break s;}
            if started.elapsed()>Duration::from_secs(300) {let _=child.kill();let _=child.wait();return Err("Installation exceeded the five-minute limit.".into());}
            thread::sleep(Duration::from_millis(200));
        };
        let stdout=out_thread.join().unwrap_or_else(|_|"Installer output reader failed".into());
        let stderr=err_thread.join().unwrap_or_else(|_|"Installer error reader failed".into());
        if !status.success() {
            return Err(format!("Installer exited with {:?}.\\n{}\\n{}",status.code(),stdout,stderr));
        }
        Ok(serde_json::json!({"success":true,"stdout":stdout,"stderr":stderr,"duration_ms":started.elapsed().as_millis()}))
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn run_osint_tool(tool_id: String, input: String) -> Result<Value,String> {
    let value=input.trim().to_string();
    if value.is_empty() || value.len()>2048 { return Err("Enter a non-empty query (maximum 2048 characters).".into()); }
    let (program,args)=match tool_id.as_str() {
        "sherlock" | "maigret" => {
            if value.len()>39 || !value.chars().all(|c|c.is_ascii_alphanumeric()||matches!(c,'_'|'-'|'.')) { return Err("Enter a valid username (letters, numbers, dots, underscores or hyphens; maximum 39 characters).".into()); }
            if tool_id=="sherlock" { ("sherlock",vec!["--print-found".to_string(),value.clone()]) }
            else { ("maigret",vec![value.clone(),"--timeout".into(),"15".into()]) }
        },
        "holehe" => {
            if !value.contains('@') || value.len()>254 || value.chars().any(char::is_whitespace) { return Err("Enter a valid email address.".into()); }
            ("holehe",vec![value.clone()])
        },
        "theharvester" | "subfinder" | "dnsx" | "httpx" | "katana" | "gau" | "waybackurls" => {
            let d=domain_name(&value)?;
            match tool_id.as_str() {
                "theharvester" => ("theHarvester",vec!["-d".into(),d,"-b".into(),"all".into()]),
                "subfinder" => ("subfinder",vec!["-d".into(),d,"-silent".into()]),
                "dnsx" => ("dnsx",vec!["-d".into(),d,"-resp".into(),"-silent".into()]),
                "httpx" => ("httpx",vec!["-u".into(),format!("https://{d}"),"-status-code".into(),"-title".into(),"-tech-detect".into(),"-silent".into()]),
                "katana" => ("katana",vec!["-u".into(),format!("https://{d}"),"-silent".into(),"-d".into(),"2".into()]),
                "gau" => ("gau",vec![d]),
                "waybackurls" => ("waybackurls",vec![d]),
                _ => return Err("Unsupported domain tool.".into()),
            }
        },
        _ => return Err("Unknown or unsupported GitHub tool.".into()),
    };
    let id=tool_id.clone();
    tokio::task::spawn_blocking(move || {
        use std::{io::Read,process::Stdio,thread,time::{Duration,Instant}};
        let mut child=command_with_tool_path(program).args(&args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
            .map_err(|e|format!("Could not start {program}: {e}. Install it first and ensure its executable is on PATH."))?;
        let stdout=child.stdout.take().ok_or("Could not capture tool output")?;
        let stderr=child.stderr.take().ok_or("Could not capture tool errors")?;
        let out_thread=thread::spawn(move || { let mut b=Vec::new(); let _=stdout.take(500_000).read_to_end(&mut b); String::from_utf8_lossy(&b).to_string() });
        let err_thread=thread::spawn(move || { let mut b=Vec::new(); let _=stderr.take(500_000).read_to_end(&mut b); String::from_utf8_lossy(&b).to_string() });
        let started=Instant::now();
        let status=loop {
            if let Some(status)=child.try_wait().map_err(|e|e.to_string())? { break status; }
            if started.elapsed()>Duration::from_secs(90) { let _=child.kill(); let _=child.wait(); return Err("Tool exceeded the 90-second execution limit.".into()); }
            thread::sleep(Duration::from_millis(100));
        };
        let stdout=out_thread.join().unwrap_or_else(|_|"Output reader failed".into());
        let stderr=err_thread.join().unwrap_or_else(|_|"Error reader failed".into());
        Ok(serde_json::json!({"tool":id,"success":status.success(),"exit_code":status.code(),"stdout":stdout,"stderr":stderr,"duration_ms":started.elapsed().as_millis(),"output_truncated_at_bytes":1000000}))
    }).await.map_err(|e|e.to_string())?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            archive_lookup, domain_intel, ip_intel, username_search, hash_lookup,
            github_intel, case_list, case_create, case_add_finding, case_findings,
            case_delete, plugin_list, plugin_run, osint_tool_status, prerequisite_status, install_prerequisite, install_osint_tool, run_osint_tool,
            start_local_api
        ])
        .run(tauri::generate_context!())
        .expect("error while running ArchiveX");
}
