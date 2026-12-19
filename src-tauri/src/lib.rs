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

#[tauri::command]
async fn github_repository_intel(input:String)->Result<Value,String>{
 let raw=input.trim();
 let parts:Vec<&str>=raw.split('/').collect();
 if parts.len()!=2||parts.iter().any(|p|p.is_empty()||p.len()>100||!p.chars().all(|c|c.is_ascii_alphanumeric()||matches!(c,'-'|'_'|'.'))){return Err("Enter a repository as owner/name.".into());}
 let c=http_client(18)?;
 let url=format!("https://api.github.com/repos/{}/{}",parts[0],parts[1]);
 let r=c.get(&url).send().await.map_err(|e|format!("GitHub request failed: {e}"))?;
 if r.status()==reqwest::StatusCode::NOT_FOUND{return Ok(serde_json::json!({"found":false,"repository":raw}));}
 if r.status()==reqwest::StatusCode::FORBIDDEN{return Err("GitHub API rate limit reached. Try again later.".into());}
 if !r.status().is_success(){return Err(format!("GitHub API returned HTTP {}",r.status()));}
 let v=r.json::<Value>().await.map_err(|e|e.to_string())?;
 let languages_url=v.get("languages_url").and_then(Value::as_str).unwrap_or("");
 let contributors_url=v.get("contributors_url").and_then(Value::as_str).unwrap_or("");
 let (langs,contributors)=tokio::join!(c.get(languages_url).send(),c.get(contributors_url).query(&[("per_page","8")]).send());
 let languages=match langs{Ok(r)if r.status().is_success()=>r.json::<Value>().await.unwrap_or(Value::Null),_=>Value::Null};
 let contributors=match contributors{Ok(r)if r.status().is_success()=>r.json::<Vec<Value>>().await.unwrap_or_default().into_iter().map(|x|serde_json::json!({"login":x.get("login"),"contributions":x.get("contributions"),"profile":x.get("html_url")})).collect::<Vec<_>>(),_=>Vec::new()};
 Ok(serde_json::json!({"found":true,"repository":v.get("full_name"),"description":v.get("description"),"visibility":v.get("visibility"),"stars":v.get("stargazers_count"),"forks":v.get("forks_count"),"open_issues":v.get("open_issues_count"),"created_at":v.get("created_at"),"last_push":v.get("pushed_at"),"default_branch":v.get("default_branch"),"topics":v.get("topics"),"license":v.pointer("/license/spdx_id"),"languages_bytes":languages,"top_contributors":contributors,"url":v.get("html_url"),"source":"GitHub public REST API"}))
}
#[tauri::command]
async fn bitcoin_address_intel(input:String)->Result<Value,String>{
 let address=input.trim();
 if address.len()<14||address.len()>90||address.chars().any(|c|c.is_whitespace()||!c.is_ascii()){return Err("Enter a valid-looking public Bitcoin address.".into());}
 let c=http_client(20)?;
 let url=format!("https://mempool.space/api/address/{}",url::form_urlencoded::byte_serialize(address.as_bytes()).collect::<String>());
 let r=c.get(url).send().await.map_err(|e|format!("mempool.space request failed: {e}"))?;
 if r.status()==reqwest::StatusCode::NOT_FOUND||r.status()==reqwest::StatusCode::BAD_REQUEST{return Err("Address was rejected by the public blockchain explorer.".into());}
 if !r.status().is_success(){return Err(format!("Blockchain explorer returned HTTP {}",r.status()));}
 let v=r.json::<Value>().await.map_err(|e|e.to_string())?;
 let chain=&v["chain_stats"];let mempool=&v["mempool_stats"];
 let funded=chain["funded_txo_sum"].as_i64().unwrap_or(0)+mempool["funded_txo_sum"].as_i64().unwrap_or(0);
 let spent=chain["spent_txo_sum"].as_i64().unwrap_or(0)+mempool["spent_txo_sum"].as_i64().unwrap_or(0);
 Ok(serde_json::json!({"address":address,"balance_sats":funded-spent,"balance_btc":(funded-spent) as f64/100_000_000.0,"confirmed_transactions":chain["tx_count"],"unconfirmed_transactions":mempool["tx_count"],"total_received_sats":funded,"total_sent_sats":spent,"explorer_url":format!("https://mempool.space/address/{address}"),"source":"mempool.space public API","caution":"Address activity does not identify its owner. No transaction tracing or attribution is performed."}))
}

#[tauri::command]
async fn ethereum_address_intel(input:String)->Result<Value,String>{
    let address=input.trim().to_lowercase();
    if address.len()!=42||!address.starts_with("0x")||!address[2..].chars().all(|c|c.is_ascii_hexdigit()){
        return Err("Enter a 42-character Ethereum address beginning with 0x.".into());
    }
    let c=http_client(20)?;
    let url=format!("https://eth.blockscout.com/api/v2/addresses/{address}");
    let r=c.get(&url).send().await.map_err(|e|format!("Ethereum explorer request failed: {e}"))?;
    if !r.status().is_success(){return Err(format!("Ethereum explorer returned HTTP {}",r.status()));}
    let v=r.json::<Value>().await.map_err(|e|e.to_string())?;
    let wei=v.get("coin_balance").and_then(Value::as_str).unwrap_or("0").parse::<f64>().unwrap_or(0.0);
    Ok(serde_json::json!({
        "address":address,"balance_wei":v.get("coin_balance").cloned().unwrap_or(Value::Null),
        "balance_eth":wei/1_000_000_000_000_000_000.0,
        "transaction_count":v.get("transactions_count").or_else(||v.get("transaction_count")).cloned().unwrap_or(Value::Null),
        "ens_name":v.get("ens_domain_name").cloned().unwrap_or(Value::Null),
        "is_contract":v.get("is_contract").cloned().unwrap_or(Value::Null),
        "is_verified_contract":v.get("is_verified").cloned().unwrap_or(Value::Null),
        "explorer_url":format!("https://eth.blockscout.com/address/{address}"),
        "source":"Ethereum mainnet Blockscout public API",
        "caution":"An address is a pseudonymous identifier. Public chain activity does not establish who controls it."
    }))
}
#[tauri::command]
async fn ethereum_transaction_intel(input:String)->Result<Value,String>{
    let hash=input.trim().to_lowercase();
    if hash.len()!=66||!hash.starts_with("0x")||!hash[2..].chars().all(|c|c.is_ascii_hexdigit()){
        return Err("Enter a 66-character Ethereum transaction hash beginning with 0x.".into());
    }
    let c=http_client(20)?;
    let url=format!("https://eth.blockscout.com/api/v2/transactions/{hash}");
    let r=c.get(&url).send().await.map_err(|e|format!("Ethereum explorer request failed: {e}"))?;
    if !r.status().is_success(){return Err(format!("Ethereum explorer returned HTTP {}",r.status()));}
    let v=r.json::<Value>().await.map_err(|e|e.to_string())?;
    let from=v.get("from").and_then(|x|x.get("hash")).cloned().unwrap_or(Value::Null);
    let to=v.get("to").and_then(|x|x.get("hash")).cloned().unwrap_or(Value::Null);
    Ok(serde_json::json!({
        "transaction_hash":hash,"status":v.get("status").cloned().unwrap_or(Value::Null),
        "block":v.get("block").cloned().unwrap_or(Value::Null),"timestamp":v.get("timestamp").cloned().unwrap_or(Value::Null),
        "from":from,"to":to,"value_wei":v.get("value").cloned().unwrap_or(Value::Null),
        "gas_used":v.get("gas_used").cloned().unwrap_or(Value::Null),"fee":v.get("fee").cloned().unwrap_or(Value::Null),
        "method":v.get("method").cloned().unwrap_or(Value::Null),
        "explorer_url":format!("https://eth.blockscout.com/tx/{hash}"),
        "source":"Ethereum mainnet Blockscout public API"
    }))
}

#[tauri::command]
async fn gravatar_lookup(input:String)->Result<Value,String>{
 let email=input.trim().to_lowercase();
 if email.len()>254||email.is_empty()||!email.contains('@')||email.chars().any(|c|c.is_whitespace()||!c.is_ascii()){return Err("Enter a valid email address.".into());}
 let digest=format!("{:x}",md5::compute(email.as_bytes()));
 let c=http_client(12)?;
 let url=format!("https://www.gravatar.com/{digest}.json");
 let r=c.get(url).send().await.map_err(|e|e.to_string())?;
 if r.status()==reqwest::StatusCode::NOT_FOUND{return Ok(serde_json::json!({"found":false,"email_hash":digest,"source":"Gravatar public profile API"}));}
 if !r.status().is_success(){return Err(format!("Gravatar returned HTTP {}",r.status()));}
 let v=r.json::<Value>().await.map_err(|e|e.to_string())?;
 Ok(serde_json::json!({"found":true,"email_hash":digest,"profile":v,"profile_url":format!("https://gravatar.com/{digest}"),"source":"Gravatar public profile API","caution":"A matching profile is not proof of email ownership or real-world identity. Only the normalized email hash is sent to Gravatar."}))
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
        ("enola","Enola","Username discovery","Sherlock-family Go username hunter. Searches public social profiles and exports JSON/CSV.","enola","https://github.com/TheYahya/enola","MIT","Official prebuilt Windows x86_64 release","Official prebuilt Linux x86_64 release","release"),
        ("maigret","Maigret","Username investigation","Builds a username dossier from public profiles, extracts profile details and linked identifiers, and produces structured reports. Official standalone binary is Windows-only.","maigret_standalone","https://github.com/soxoj/maigret","MIT","Official standalone Windows executable","No official Linux standalone executable; Enola is available on Linux","release_windows"),
    ]
}
fn quiet_command(program: &str) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    // A GUI application must not spawn visible Windows console windows for helper tools.
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    command
}
fn command_with_tool_path(program: &str) -> std::process::Command {
    let mut command = quiet_command(program);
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
    osint_catalog().into_iter().map(|(id,name,category,description,executable,project_url,license,install_windows,install_linux,method)| {
        let install_method=if method=="release_windows" && !cfg!(target_os="windows") {"manual"} else {method};
        let exe=if cfg!(target_os="windows") {format!("{executable}.exe")} else {executable.to_string()};
        let available=command_with_tool_path(&exe).arg("--version").output().is_ok();
        OsintToolInfo { id,name,category,description,executable,project_url,license,install_windows,install_linux,install_method,available }
    }).collect()
}
async fn install_prebuilt_release(tool_id:&str)->Result<Value,String>{
    let (repo,executable,asset_rule)=match tool_id {
        "enola"=>("TheYahya/enola","enola","archive"),
        "maigret" if cfg!(target_os="windows")=>("soxoj/maigret","maigret_standalone","standalone"),
        "maigret"=>return Err("Maigret's standalone executable is officially published for Windows only. Use Enola on Linux; ArchiveX will not install Python or pip packages.".into()),
        _=>return Err("No vetted official binary release is configured for this tool.".into()),
    };
    if !cfg!(any(target_os="windows",target_os="linux")) {return Err("Binary installation is supported on Windows and Linux.".into());}
    if !cfg!(target_arch="x86_64") {return Err("Official binary installation currently supports x86_64.".into());}
    let os=if cfg!(target_os="windows"){"windows"}else{"linux"};
    let client=http_client(180)?;
    let release:Value=client.get(format!("https://api.github.com/repos/{repo}/releases/latest"))
        .header("Accept","application/vnd.github+json").send().await.map_err(|e|format!("Could not retrieve official release metadata: {e}"))?
        .error_for_status().map_err(|e|format!("Upstream release lookup failed: {e}"))?.json().await.map_err(|e|format!("Invalid release metadata: {e}"))?;
    let assets=release.get("assets").and_then(Value::as_array).ok_or("Upstream release has no downloadable assets.")?;
    let asset=assets.iter().find(|asset|{
        let name=asset.get("name").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        if asset_rule=="standalone" {name=="maigret_standalone.exe"}
        else if asset_rule=="phoneinfoga" {name==format!("phoneinfoga_{}_x86_64.tar.gz", if cfg!(target_os="windows") {"Windows"} else {"Linux"})}
        else {name.contains(os)&&name.contains("amd64")&&name.ends_with(".tar.gz")}
    }).ok_or_else(||format!("No official {os} x86_64 binary asset was published for {tool_id}."))?;
    let name=asset.get("name").and_then(Value::as_str).unwrap_or("release.bin");
    let url=asset.get("browser_download_url").and_then(Value::as_str).ok_or("Release asset has no download URL.")?;
    let bytes=client.get(url).send().await.map_err(|e|e.to_string())?.error_for_status().map_err(|e|e.to_string())?.bytes().await.map_err(|e|e.to_string())?;
    if bytes.len()>100_000_000{return Err("Release asset exceeds the 100 MB safety limit.".into());}
    let temp=std::env::temp_dir().join(format!("archivex-{tool_id}-{}-asset",uuid::Uuid::new_v4()));
    std::fs::write(&temp,&bytes).map_err(|e|format!("Could not write temporary asset: {e}"))?;
    let filename=if cfg!(target_os="windows"){format!("{executable}.exe")}else{executable.to_string()};
    let home=std::env::var_os("USERPROFILE").or_else(||std::env::var_os("HOME")).ok_or("Could not determine user home directory.")?;
    let bin=PathBuf::from(home).join(".local").join("bin");std::fs::create_dir_all(&bin).map_err(|e|e.to_string())?;
    let destination=bin.join(&filename);
    if asset_rule=="standalone" {
        std::fs::copy(&temp,&destination).map_err(|e|format!("Could not install executable: {e}"))?;
        let _=std::fs::remove_file(&temp);
    } else {
        let dir=std::env::temp_dir().join(format!("archivex-{tool_id}-{}-extract",uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).map_err(|e|e.to_string())?;
        let status=quiet_command("tar").arg("-xzf").arg(&temp).arg("-C").arg(&dir).status()
            .map_err(|e|format!("Could not extract official tar.gz archive: {e}. Windows 10/11 and standard Linux distributions include tar."))?;
        let _=std::fs::remove_file(&temp);
        if !status.success(){let _=std::fs::remove_dir_all(&dir);return Err("Official release archive extraction failed.".into());}
        fn find_file(dir:&std::path::Path,wanted:&str)->Option<PathBuf>{
            for entry in std::fs::read_dir(dir).ok()?{
                let path=entry.ok()?.path();
                if path.is_dir(){if let Some(found)=find_file(&path,wanted){return Some(found);}}
                else if path.file_name().and_then(|v|v.to_str()).map(|v|v.eq_ignore_ascii_case(wanted)).unwrap_or(false){return Some(path);}
            }None
        }
        let found=find_file(&dir,&filename).ok_or_else(||format!("Official archive {name} did not contain {filename}."))?;
        std::fs::copy(&found,&destination).map_err(|e|format!("Could not install executable: {e}"))?;
        let _=std::fs::remove_dir_all(&dir);
    }
    #[cfg(unix)] {use std::os::unix::fs::PermissionsExt;let mut p=std::fs::metadata(&destination).map_err(|e|e.to_string())?.permissions();p.set_mode(0o755);std::fs::set_permissions(&destination,p).map_err(|e|e.to_string())?;}
    Ok(serde_json::json!({"success":true,"stdout":format!("Installed {repo} official release asset {name} to {}",destination.display()),"stderr":"","duration_ms":0}))
}
#[tauri::command]
async fn install_osint_tool(tool_id: String) -> Result<Value,String> {
    install_prebuilt_release(&tool_id).await
}
#[tauri::command]
async fn run_osint_tool(tool_id: String, input: String, profile: String) -> Result<Value,String> {
    let username=input.trim().to_string();
    if username.is_empty() || username.len()>64 || !username.chars().all(|c|c.is_ascii_alphanumeric()||matches!(c,'_'|'-'|'.')) {
        return Err("Enter a username containing only letters, numbers, dots, underscores or hyphens (maximum 64 characters).".into());
    }
    let scan_profile=match profile.as_str() {
        "quick"=>"quick",
        "balanced"=>"balanced",
        "deep"=>"deep",
        _=>return Err("Choose a supported scan profile: quick, balanced or deep.".into()),
    }.to_string();
    let id=tool_id.clone();
    tokio::task::spawn_blocking(move || {
        use std::{io::Read,process::Stdio,thread,time::{Duration,Instant}};
        let workspace=std::env::temp_dir().join(format!("archivex-{}-{}",id,uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&workspace).map_err(|e|e.to_string())?;
        let (program,args,report_path,timeout)=match id.as_str() {
            "enola"=>{
                let report=workspace.join("enola-results.json");
                let program=if cfg!(target_os="windows") {"enola.exe"} else {"enola"};
                (program.to_string(),vec![username.clone(),"--output".into(),report.to_string_lossy().to_string()],report,Duration::from_secs(90))
            },
            "maigret" if cfg!(target_os="windows")=>{
                let report=workspace.join("report");
                std::fs::create_dir_all(&report).map_err(|e|e.to_string())?;
                let report_file=report.join(format!("report_{username}_ndjson.json"));
                let (top_sites,site_timeout,run_timeout)=match scan_profile.as_str() {
                    "quick"=>("75","5",Duration::from_secs(90)),
                    "balanced"=>("250","8",Duration::from_secs(180)),
                    _=>("500","10",Duration::from_secs(300)),
                };
                ("maigret_standalone.exe".to_string(),vec![
                    username.clone(),"-J".into(),"ndjson".into(),"-fo".into(),report.to_string_lossy().to_string(),
                    "--no-color".into(),"--no-progressbar".into(),"--no-recursion".into(),"--print-errors".into(),
                    "--top-sites".into(),top_sites.into(),"--timeout".into(),site_timeout.into(),"--retries".into(),"0".into()
                ],report_file,run_timeout)
            },
            "maigret"=>return Err("Maigret's standalone executable is currently published for Windows only. Use Enola on Linux.".into()),
            _=>return Err("Unknown or unsupported username OSINT tool.".into()),
        };
        let mut child=command_with_tool_path(&program).args(&args).current_dir(&workspace).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
            .map_err(|e|format!("Could not start {program}: {e}. Install the official binary first."))?;
        let stdout=child.stdout.take().ok_or("Could not capture tool output")?;
        let stderr=child.stderr.take().ok_or("Could not capture tool errors")?;
        let out_thread=thread::spawn(move || {
            let mut reader=stdout;let mut chunk=[0u8;8192];let mut captured=Vec::new();
            loop {match reader.read(&mut chunk){Ok(0)|Err(_)=>break,Ok(n)=>{let keep=(500_000usize.saturating_sub(captured.len())).min(n);captured.extend_from_slice(&chunk[..keep]);}}}
            let mut text=String::from_utf8_lossy(&captured).to_string();if captured.len()>=500_000{text.push_str("\n[stdout truncated; remaining output drained]");}text
        });
        let err_thread=thread::spawn(move || {
            let mut reader=stderr;let mut chunk=[0u8;8192];let mut captured=Vec::new();
            loop {match reader.read(&mut chunk){Ok(0)|Err(_)=>break,Ok(n)=>{let keep=(500_000usize.saturating_sub(captured.len())).min(n);captured.extend_from_slice(&chunk[..keep]);}}}
            let mut text=String::from_utf8_lossy(&captured).to_string();if captured.len()>=500_000{text.push_str("\n[stderr truncated; remaining output drained]");}text
        });
        let started=Instant::now();
        let status=loop {
            if let Some(status)=child.try_wait().map_err(|e|e.to_string())? {break status;}
            if started.elapsed()>timeout {let _=child.kill();let _=child.wait();let _=std::fs::remove_dir_all(&workspace);return Err(format!("Username search exceeded the {}-second safety limit.",timeout.as_secs()));}
            thread::sleep(Duration::from_millis(100));
        };
        let stdout=out_thread.join().unwrap_or_else(|_|"Output reader failed".into());
        let stderr=err_thread.join().unwrap_or_else(|_|"Error reader failed".into());
        let mut findings:Vec<Value>=Vec::new();
        if report_path.exists() {
            let metadata=std::fs::metadata(&report_path).map_err(|e|e.to_string())?;
            if metadata.len()>5_000_000 {let _=std::fs::remove_dir_all(&workspace);return Err("Structured report exceeded the 5 MB safety limit.".into());}
            let report=std::fs::read_to_string(&report_path).map_err(|e|e.to_string())?;
            if id=="enola" {
                let rows:Vec<Value>=serde_json::from_str(&report).map_err(|e|format!("Enola produced an invalid JSON report: {e}"))?;
                for row in rows {
                    if row.get("found").and_then(Value::as_bool)==Some(true) {
                        findings.push(serde_json::json!({
                            "site":row.get("title").cloned().unwrap_or(Value::Null),
                            "profile_url":row.get("url").cloned().unwrap_or(Value::Null),
                            "verdict":"Account candidate",
                            "confidence":"not graded by Enola",
                            "evidence":{},
                            "source":"Enola",
                            "identity_link":"not assessed"
                        }));
                    }
                }
            } else {
                for (line_no,line) in report.lines().enumerate() {
                    if line.trim().is_empty(){continue;}
                    let row:Value=serde_json::from_str(line).map_err(|e|format!("Maigret report line {} is invalid: {e}",line_no+1))?;
                    let state=row.pointer("/status/status").and_then(Value::as_str).unwrap_or("");
                    let similar=row.get("is_similar").and_then(Value::as_bool).unwrap_or(false);
                    if state.eq_ignore_ascii_case("claimed") || similar {
                        findings.push(serde_json::json!({
                            "site":row.get("sitename").cloned().unwrap_or(Value::Null),
                            "profile_url":row.get("url_user").cloned().unwrap_or(Value::Null),
                            "verdict":if similar {"Similar-name candidate"} else {"Account candidate"},
                            "confidence":row.pointer("/status/confidence").cloned().unwrap_or(Value::Null),
                            "evidence":row.pointer("/status/ids").cloned().unwrap_or(serde_json::json!({})),
                            "http_status":row.get("http_status").cloned().unwrap_or(Value::Null),
                            "check_type":row.pointer("/site/checkType").cloned().unwrap_or(Value::Null),
                            "similar_name":similar,
                            "source":"Maigret",
                            "identity_link":"not assessed"
                        }));
                    }
                }
            }
        }
        let _=std::fs::remove_dir_all(&workspace);
        let match_count=findings.len();
        let collected_at_unix=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        Ok(serde_json::json!({
            "tool":id,"username":username,"profile":scan_profile,"collected_at_unix":collected_at_unix,"success":status.success(),
            "exit_code":status.code(),"findings":findings,"match_count":match_count,
            "stdout":stdout,"stderr":stderr,"duration_ms":started.elapsed().as_millis(),
            "note":"Account existence is separate from real-world identity. Verify each profile independently; low-confidence and similar-name results are leads only."
        }))
    }).await.map_err(|e|e.to_string())?
}

#[tauri::command]
fn phoneinfoga_status()->bool{
    let executable=if cfg!(target_os="windows"){"phoneinfoga.exe"}else{"phoneinfoga"};
    command_with_tool_path(executable).arg("version").output().map(|o|o.status.success()).unwrap_or(false)
}
#[tauri::command]
async fn install_phoneinfoga()->Result<Value,String>{install_prebuilt_release("phoneinfoga").await}
#[tauri::command]
async fn phoneinfoga_scan(number:String)->Result<Value,String>{
    let value=number.trim().to_string();
    let digits=value.trim_start_matches('+');
    if !value.starts_with('+')||digits.len()<8||digits.len()>15||!digits.chars().all(|c|c.is_ascii_digit()){
        return Err("Enter an international phone number in E.164 form, including + and country code (for example +442079460958).".into());
    }
    tokio::task::spawn_blocking(move||{
        use std::{process::Stdio,io::Read,thread,time::{Duration,Instant}};
        let mut child=command_with_tool_path(if cfg!(target_os="windows"){"phoneinfoga.exe"}else{"phoneinfoga"})
            .args(["scan","-n",&value]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
            .map_err(|e|format!("Could not start PhoneInfoga: {e}. Install the official binary first."))?;
        let stdout=child.stdout.take().ok_or("Could not capture PhoneInfoga output")?;
        let stderr=child.stderr.take().ok_or("Could not capture PhoneInfoga errors")?;
        let out_thread=thread::spawn(move||{let mut s=String::new();let _=stdout.take(500_000).read_to_string(&mut s);s});
        let err_thread=thread::spawn(move||{let mut s=String::new();let _=stderr.take(100_000).read_to_string(&mut s);s});
        let started=Instant::now();
        let status=loop{
            if let Some(s)=child.try_wait().map_err(|e|e.to_string())?{break s;}
            if started.elapsed()>Duration::from_secs(120){let _=child.kill();let _=child.wait();return Err("PhoneInfoga exceeded the 120-second safety limit.".into());}
            thread::sleep(Duration::from_millis(100));
        };
        let stdout=out_thread.join().unwrap_or_default();
        let stderr=err_thread.join().unwrap_or_default();
        let mut findings:Vec<Value>=Vec::new();let mut scanner=String::from("PhoneInfoga");
        for line in stdout.lines(){
            let line=line.trim();
            if let Some(name)=line.strip_prefix("Results for "){scanner=name.trim().to_string();continue;}
            if let Some((key,val))=line.split_once(':'){
                let key=key.trim();let val=val.trim();
                if !key.is_empty()&&!val.is_empty()&&!key.starts_with("PhoneInfoga")&&!key.starts_with("Usage"){
                    if let Some(row)=findings.iter_mut().find(|r|r["scanner"]==scanner){
                        row["details"].as_array_mut().map(|a|a.push(serde_json::json!({"label":key,"value":val})));
                    }else{
                        findings.push(serde_json::json!({"scanner":scanner,"details":[{"label":key,"value":val}]}));
                    }
                }
            }
        }
        Ok(serde_json::json!({"number":value,"success":status.success(),"findings":findings,"stderr":stderr.trim(),"source":"PhoneInfoga v2.11.0","note":"Results are limited to public scanner data and numbering-plan metadata. Carrier data may be absent or outdated; no live location or subscriber identity is provided."}))
    }).await.map_err(|e|e.to_string())?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            archive_lookup, domain_intel, ip_intel, username_search, hash_lookup,
            github_intel, github_repository_intel, bitcoin_address_intel, ethereum_address_intel, ethereum_transaction_intel, gravatar_lookup, phoneinfoga_status, install_phoneinfoga, phoneinfoga_scan, case_list, case_create, case_add_finding, case_findings,
            case_delete, plugin_list, plugin_run, osint_tool_status, install_osint_tool, run_osint_tool,
            start_local_api
        ])
        .run(tauri::generate_context!())
        .expect("error while running ArchiveX");
}
