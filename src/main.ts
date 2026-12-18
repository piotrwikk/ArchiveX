import { invoke } from "@tauri-apps/api/core";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/500.css";
import "@fontsource/jetbrains-mono/600.css";
import "@fontsource/jetbrains-mono/700.css";
import "./style.css";
type Item={title:string;detail:string;url?:string};
const root=document.querySelector<HTMLDivElement>("#app")!;
root.innerHTML='<aside><h2>◈ ArchiveX</h2><p>OPEN-SOURCE INTELLIGENCE</p><nav><button data-tab="archive">Web archives</button><button data-tab="username">Username discovery</button><button data-tab="domain">Domain intelligence</button><button data-tab="ip">IP intelligence</button><button data-tab="hash">SHA-256 lookup</button><button data-tab="github">GitHub intelligence</button><button data-tab="file">File analysis</button><button data-tab="osint">OSINT toolchain</button><button data-tab="cases">Local cases</button><button data-tab="plugins">Plugins</button><button data-tab="api">Local API</button><button data-tab="about">About & sources</button></nav><small>LOCAL DESKTOP WORKSPACE<br>Version 0.3.0</small></aside><main><header><div><small>INTELLIGENCE WORKSPACE</small><h1 id="title">Web archive search</h1></div><span>● ONLINE LOOKUPS</span></header><section id="view"></section><footer>Public-source research only. Results may be incomplete or contain false matches.</footer></main>';
const view=document.querySelector<HTMLElement>("#view")!,title=document.querySelector<HTMLElement>("#title")!;
type Tab="archive"|"password"|"email"|"about"|"username"|"domain"|"ip"|"hash"|"url"|"github"|"file"|"osint"|"cases"|"plugins"|"api";
const esc=(s:string)=>s.replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]!));
function results(items:Item[]){const el=document.querySelector<HTMLElement>("#results")!;if(!items.length){el.className="results";el.innerHTML="<b>No matching records returned</b><p>This does not prove that no archive or exposure exists.</p>";return;}el.className="results";el.innerHTML=items.map(x=>'<article><div><b>'+esc(x.title)+'</b><p>'+esc(x.detail)+'</p></div>'+(x.url?'<a target="_blank" rel="noreferrer" href="'+esc(x.url)+'">Open source ↗</a>':"")+"</article>").join("");}
async function run(task:()=>Promise<Item[]>){const el=document.querySelector<HTMLElement>("#results")!;el.className="results";el.textContent="Contacting public source…";try{const items=await task();results(items);if(activeCaseId!==null){for(const item of items){await invoke("case_add_finding",{caseId:activeCaseId,kind:"public lookup",title:item.title,detail:item.detail,sourceUrl:item.url||null});}}}catch(e){el.className="results error";el.textContent=e instanceof Error?e.message:String(e);}}

let activeCaseId:number|null=null;
function renderStructured(el:HTMLElement,value:unknown){
 el.replaceChildren();
 const add=(parent:HTMLElement,key:string,val:unknown)=>{
  const row=document.createElement("div");row.className="data-row";
  const name=document.createElement("span");name.className="data-key";name.textContent=key;
  const content=document.createElement("div");content.className="data-value";
  if(val===null||val===undefined){content.textContent="—";}
  else if(typeof val==="object"){
   const details=document.createElement("details");details.open=Array.isArray(val);
   const summary=document.createElement("summary");summary.textContent=Array.isArray(val)?`${val.length} records`:"View details";
   details.append(summary);
   const nested=document.createElement("div");nested.className="data-nested";
   if(Array.isArray(val)){if(!val.length)nested.textContent="No records returned";else val.forEach((item,i)=>add(nested,String(i+1),item));}
   else Object.entries(val as Record<string,unknown>).forEach(([k,v])=>add(nested,k,v));
   details.append(nested);content.append(details);
  }else{content.textContent=String(val);}
  row.append(name,content);parent.append(row);
 };
 if(Array.isArray(value)){if(!value.length){el.textContent="No records returned.";return;}value.forEach((v,i)=>add(el,String(i+1),v));}
 else if(value&&typeof value==="object")Object.entries(value as Record<string,unknown>).forEach(([k,v])=>add(el,k,v));
 else el.textContent=String(value);
}
function extraPage(tab:Tab,kicker:string,heading:string,description:string,field:string,button:string,note:string,task:(v:string)=>Promise<unknown>){
 document.querySelectorAll<HTMLButtonElement>("nav button").forEach(b=>b.classList.toggle("active",b.dataset.tab===tab));title.textContent=heading;
 view.innerHTML='<div class="intro"><label>'+kicker+'</label><h2>'+heading+'</h2><p>'+description+'</p></div><form id="extra-form"><b>SEARCH VALUE</b><input id="extra-value" placeholder="'+field+'" required><div class="row"><button>'+button+'</button></div><small>'+note+'</small></form><div id="results" class="results">Waiting for input.</div>';
 document.querySelector<HTMLFormElement>("#extra-form")!.addEventListener("submit",e=>{e.preventDefault();const v=document.querySelector<HTMLInputElement>("#extra-value")!.value.trim(),el=document.querySelector<HTMLElement>("#results")!;el.textContent="Querying public sources...";void task(v).then(async x=>{renderStructured(el,x);if(activeCaseId!==null){await invoke("case_add_finding",{caseId:activeCaseId,kind:tab,title:heading,detail:JSON.stringify(x),sourceUrl:null});}}).catch(x=>{el.textContent=String(x);el.className="results error";});});
}
function renderUsername(){extraPage("username","IDENTITY / PUBLIC PROFILES","Username discovery","Check exact usernames through public platform APIs. Confirmed accounts still do not prove that two profiles belong to the same person.","example_user","SEARCH PROFILES","No private account access. Some platforms block automated requests.",v=>invoke("username_search",{username:v}));}
function renderDomain(){extraPage("domain","INFRASTRUCTURE / DOMAIN","Domain intelligence","DNS records, RDAP registration data, certificate-derived subdomains, SPF and DMARC email-security records.","example.com","ANALYZE DOMAIN","Cloudflare DNS over HTTPS / RDAP / crt.sh. Certificate data can be incomplete or delayed.",v=>invoke("domain_intel",{input:v}));}
function renderIp(){extraPage("ip","INFRASTRUCTURE / IP","IP intelligence","Public IP network, ASN and approximate geolocation. Private addresses are rejected.","1.1.1.1","LOOK UP IP","ipwho.is. Geolocation is approximate.",v=>invoke("ip_intel",{input:v}));}
function renderHash(){extraPage("hash","THREAT INTELLIGENCE / HASH","SHA-256 reputation lookup","Check a SHA-256 hash against CIRCL hashlookup. Unknown hashes are not proof of safety.","64 hexadecimal characters","LOOK UP HASH","CIRCL hashlookup.",v=>invoke("hash_lookup",{input:v}));}
function renderUrl(){extraPage("url","WEB / SECURITY POSTURE","URL and website audit","Inspect a public website's HTTP response, redirect behavior and security headers. This makes one request and does not crawl the site.","https://example.com","INSPECT WEBSITE","Only public HTTP/HTTPS destinations are accepted. Redirects are not followed automatically.",v=>invoke("url_inspect",{input:v}));}
function renderGithub(){extraPage("github","PUBLIC CODE / GITHUB","GitHub profile intelligence","Retrieve a public GitHub profile and up to 10 recently updated public repositories, including language, stars and forks.","octocat","LOOK UP GITHUB USER","Uses unauthenticated GitHub public API. Rate limits apply; private data is not accessed.",v=>invoke("github_intel",{username:v}));}
function renderFile(){
 document.querySelectorAll<HTMLButtonElement>("nav button").forEach(b=>b.classList.toggle("active",b.dataset.tab==="file"));title.textContent="File analysis";
 view.innerHTML='<div class="intro"><label>FILES / LOCAL ANALYSIS</label><h2>File analysis lab</h2><p>Hash and inspect a file selected on this device. File contents are not uploaded.</p></div><div class="results"><b>SELECT A LOCAL FILE</b><input id="local-file" type="file"></div><div id="results" class="results">Choose a file.</div>';
 document.querySelector<HTMLInputElement>("#local-file")!.addEventListener("change",async e=>{const f=(e.target as HTMLInputElement).files?.[0];if(!f)return;const el=document.querySelector<HTMLElement>("#results")!;try{const buf=await f.arrayBuffer(),d=await crypto.subtle.digest("SHA-256",buf),hash=Array.from(new Uint8Array(d)).map(x=>x.toString(16).padStart(2,"0")).join("");let metadata=null;if(f.type.startsWith("image/")){try{metadata=await (await import("exifr")).parse(f);}catch{metadata="No readable EXIF metadata";}}const b=new Uint8Array(buf.slice(0,4)),sig=b[0]===0x25&&b[1]===0x50?"PDF":b[0]===0x89&&b[1]===0x50?"PNG":b[0]===0xff&&b[1]===0xd8?"JPEG":b[0]===0x4d&&b[1]===0x5a?"WINDOWS PE":b[0]===0x50&&b[1]===0x4b?"ZIP / OFFICE":"UNKNOWN";el.textContent=JSON.stringify({name:f.name,size:f.size,mime:f.type,signature:sig,sha256:hash,exif:metadata},null,2);}catch(err){el.textContent=String(err);}});
}
async function renderCases(){
 document.querySelectorAll<HTMLButtonElement>("nav button").forEach(b=>b.classList.toggle("active",b.dataset.tab==="cases"));title.textContent="Local investigations";
 view.innerHTML='<div class="intro"><label>WORKSPACE / SQLITE</label><h2>Investigation cases</h2><p>Keep findings from lookups together. Cases remain on this device. Open a case to review, export or delete its records.</p></div><form id="case-form"><b>NEW CASE</b><div class="row"><input id="case-title" placeholder="Investigation name" maxlength="160" required><button>CREATE CASE</button></div></form><div id="case-list" class="results"></div><div id="case-detail"></div>';
 const list=document.querySelector<HTMLElement>("#case-list")!,detail=document.querySelector<HTMLElement>("#case-detail")!;
 const refresh=async()=>{
  const cs=await invoke<{id:number,title:string,created_at:string,findings:number}[]>("case_list");
  list.replaceChildren();
  if(!cs.length){list.textContent="No cases yet.";return;}
  for(const c of cs){
   const article=document.createElement("article"),info=document.createElement("div"),name=document.createElement("b"),meta=document.createElement("p"),open=document.createElement("button"),remove=document.createElement("button");
   name.textContent=c.title;meta.textContent=c.findings+" findings · "+c.created_at;info.append(name,meta);
   open.textContent="OPEN";open.addEventListener("click",()=>void showCase(c));
   remove.textContent="DELETE";remove.addEventListener("click",async()=>{if(!confirm("Delete this case and all its findings?"))return;await invoke("case_delete",{caseId:c.id});if(activeCaseId===c.id)activeCaseId=null;detail.replaceChildren();await refresh();});
   article.append(info,open,remove);list.append(article);
  }
 };
 const showCase=async(c:{id:number,title:string})=>{
  activeCaseId=c.id;
  const rows=await invoke<{id:number,kind:string,title:string,detail:string,source_url:string,created_at:string}[]>("case_findings",{caseId:c.id});
  detail.replaceChildren();
  const heading=document.createElement("h3");heading.textContent="CASE: "+c.title;
  const toolbar=document.createElement("div");toolbar.className="case-toolbar";
  const exportJson=document.createElement("button");exportJson.textContent="EXPORT JSON";
  exportJson.addEventListener("click",()=>{const blob=new Blob([JSON.stringify({case:c,findings:rows},null,2)],{type:"application/json"});const url=URL.createObjectURL(blob);const a=document.createElement("a");a.href=url;a.download="archivex-case-"+c.id+".json";a.click();URL.revokeObjectURL(url);});
  const exportCsv=document.createElement("button");exportCsv.textContent="EXPORT CSV";
  exportCsv.addEventListener("click",()=>{const cell=(v:unknown)=>'"'+String(v??"").replace(/"/g,'""')+'"';const lines=[["id","kind","title","detail","source_url","created_at"],...rows.map(r=>[r.id,r.kind,r.title,r.detail,r.source_url,r.created_at])].map(r=>r.map(cell).join(",")).join("\r\n");const blob=new Blob([lines],{type:"text/csv;charset=utf-8"});const url=URL.createObjectURL(blob);const a=document.createElement("a");a.href=url;a.download="archivex-case-"+c.id+".csv";a.click();URL.revokeObjectURL(url);});
  const stop=document.createElement("button");stop.textContent="STOP ADDING TO THIS CASE";stop.addEventListener("click",()=>{activeCaseId=null;stop.textContent="CASE DISCONNECTED";stop.disabled=true;});
  toolbar.append(exportJson,exportCsv,stop);detail.append(heading,toolbar);
  const panel=document.createElement("div");panel.className="results";
  if(!rows.length)panel.textContent="This case has no findings yet. Run a lookup while this case is active to save its result.";
  for(const r of rows){const article=document.createElement("article"),body=document.createElement("div"),b=document.createElement("b"),p=document.createElement("p"),pre=document.createElement("pre");b.textContent=r.title;p.textContent=r.kind+" · "+r.created_at;pre.textContent=r.detail;body.append(b,p,pre);if(r.source_url){const a=document.createElement("a");a.href=r.source_url;a.target="_blank";a.rel="noreferrer";a.textContent="Open source";body.append(a);}article.append(body);panel.append(article);}
  detail.append(panel);
 };
 document.querySelector<HTMLFormElement>("#case-form")!.addEventListener("submit",async e=>{e.preventDefault();activeCaseId=await invoke<number>("case_create",{title:document.querySelector<HTMLInputElement>("#case-title")!.value});await refresh();const cs=await invoke<{id:number,title:string}[]>("case_list");const created=cs.find(c=>c.id===activeCaseId);if(created)await showCase(created);});
 await refresh();
}

async function renderPlugins(){
 document.querySelectorAll<HTMLButtonElement>("nav button").forEach(b=>b.classList.toggle("active",b.dataset.tab==="plugins"));title.textContent="Plugin registry";
 view.innerHTML='<div class="intro"><label>EXTENSIONS / LOCAL PLUGINS</label><h2>Plugin registry</h2><p>Local JSON manifests can add HTTPS-based public data providers. Plugins do not execute arbitrary native code.</p></div><button id="refresh-plugins">REFRESH</button><div id="plugin-list" class="results"></div>';
 const load=async()=>{const rows=await invoke<{id:string,name:string,description:string,category:string}[]>("plugin_list");const el=document.querySelector<HTMLElement>("#plugin-list")!;el.innerHTML=rows.map(p=>"<article><div><b>"+esc(p.name)+"</b><p>"+esc(p.category)+" · "+esc(p.description)+"</p></div><form class=\"plugin-query\" data-id=\""+esc(p.id)+"\"><input name=\"q\" placeholder=\"Query\" required><button>RUN</button></form></article>").join("")||"No plugins installed. Add JSON manifests to the app configuration plugins directory.";el.querySelectorAll<HTMLFormElement>(".plugin-query").forEach(f=>f.addEventListener("submit",e=>{e.preventDefault();const q=(new FormData(f).get("q")||"").toString();const out=document.createElement("pre");el.append(out);void invoke("plugin_run",{pluginId:f.dataset.id,query:q}).then(v=>out.textContent=JSON.stringify(v,null,2)).catch(err=>out.textContent=String(err));}));};document.querySelector("#refresh-plugins")!.addEventListener("click",()=>void load());await load();
}

async function renderOsintTools(){
 document.querySelectorAll<HTMLButtonElement>("nav button").forEach(b=>b.classList.toggle("active",b.dataset.tab==="osint"));
 title.textContent="Integrated OSINT toolchain";
 view.innerHTML='<div class="intro"><label>OPEN-SOURCE TOOL ADAPTERS</label><h2>External intelligence engines</h2><p>Run established open-source OSINT projects from one workspace. Tools run locally as separate processes; install only the tools you need. Their original authors and licences remain separate from ArchiveX.</p></div><div class="tool-toolbar"><button id="refresh-osint">CHECK INSTALLATIONS</button><span>90-second execution limit · 1 MB output cap</span></div><div id="osint-list" class="tool-grid">Checking installed tools…</div>';
 const list=document.querySelector<HTMLElement>("#osint-list")!;
 const load=async()=>{
  const tools=await invoke<{id:string,name:string,category:string,description:string,executable:string,project_url:string,license:string,install_windows:string,install_linux:string,available:boolean}[]>("osint_tool_status");
  list.replaceChildren();
  for(const tool of tools){
   const card=document.createElement("article");card.className="tool-card";
   const top=document.createElement("div");top.className="tool-top";
   const titleEl=document.createElement("b");titleEl.textContent=tool.name;
   const state=document.createElement("span");state.className=tool.available?"tool-ready":"tool-missing";state.textContent=tool.available?"INSTALLED":"NOT INSTALLED";
   top.append(titleEl,state);
   const desc=document.createElement("p");desc.textContent=tool.category+" · "+tool.description;\n   const source=document.createElement("a");source.href=tool.project_url;source.target="_blank";source.rel="noreferrer";source.textContent="UPSTREAM SOURCE ↗ · "+tool.license;source.className="tool-source";
   const form=document.createElement("form");form.className="tool-run";
   const input=document.createElement("input");input.required=true;input.placeholder=tool.category==="Username"?"username":tool.category==="Email"?"name@example.com":"example.com";
   const button=document.createElement("button");button.textContent="RUN TOOL";button.disabled=!tool.available;
   form.append(input,button);
   const install=document.createElement("details");const summary=document.createElement("summary");summary.textContent="Installation instructions";const win=document.createElement("pre");win.textContent="Windows (PowerShell): "+tool.install_windows;const linux=document.createElement("pre");linux.textContent="Linux (terminal): "+tool.install_linux;install.append(summary,win,linux);
   const output=document.createElement("pre");output.className="tool-output";output.textContent=tool.available?"Ready.":"Install the tool and ensure its executable is available on PATH, then refresh.";
   form.addEventListener("submit",async e=>{
    e.preventDefault();button.disabled=true;button.textContent="RUNNING…";output.textContent="Executing locally. This may take up to 90 seconds.";
    try{const result=await invoke<{success:boolean,exit_code:number|null,stdout:string,stderr:string,duration_ms:number}>("run_osint_tool",{toolId:tool.id,input:input.value.trim()});
     output.textContent="Exit: "+result.exit_code+" · "+result.duration_ms+" ms\n\n"+(result.stdout||"No standard output.")+(result.stderr?"\n\nSTDERR\n"+result.stderr:"");
     if(activeCaseId!==null)await invoke("case_add_finding",{caseId:activeCaseId,kind:tool.name,title:tool.name+" — "+input.value.trim(),detail:output.textContent,sourceUrl:null});
    }catch(err){output.textContent=String(err);}finally{button.disabled=false;button.textContent="RUN TOOL";}
   });
   card.append(top,desc,source,form,install,output);list.append(card);
  }
 };
 document.querySelector("#refresh-osint")!.addEventListener("click",()=>void load());await load();
}

async function renderApi(){
 document.querySelectorAll<HTMLButtonElement>("nav button").forEach(b=>b.classList.toggle("active",b.dataset.tab==="api"));title.textContent="Local API";
 view.innerHTML='<div class="intro"><label>DEVELOPER / LOCAL HTTP SERVICE</label><h2>ArchiveX API engine</h2><p>Optional API bound to 127.0.0.1 only and protected by a temporary bearer token.</p></div><button id="start-api">START LOCAL API</button><div id="api-result" class="results">Service stopped.</div>';
 document.querySelector("#start-api")!.addEventListener("click",async()=>{const data=await invoke("start_local_api");document.querySelector<HTMLElement>("#api-result")!.textContent=JSON.stringify(data,null,2);});
}

function render(tab:Tab){
document.querySelectorAll<HTMLButtonElement>("nav button").forEach(b=>b.classList.toggle("active",b.dataset.tab===tab));
if(tab==="archive"){title.textContent="Web archive search";view.innerHTML='<div class="intro"><label>INTERNET ARCHIVE</label><h2>Find historical versions of a website</h2><p>Search public Wayback Machine snapshots and historical capture records.</p></div><form id="archive-form"><b>Website URL or domain</b><div class="row"><input id="archive-url" placeholder="https://example.com" required><button>Search archives →</button></div><small>Uses the Internet Archive Availability API and CDX index.</small></form><div id="results" class="results">Enter a website to search its archive history.</div>';
document.querySelector<HTMLFormElement>("#archive-form")!.addEventListener("submit",e=>{e.preventDefault();const input=(document.querySelector<HTMLInputElement>("#archive-url")!).value.trim();void run(async()=>{const d=await invoke<{availability:{url?:string;timestamp?:string};snapshots:{timestamp:string;original:string}[]}>("archive_lookup",{input});const a:Item[]=[];if(d.availability?.url)a.push({title:"Latest available snapshot",detail:d.availability.timestamp||"Available",url:d.availability.url});for(const s of d.snapshots||[])a.push({title:s.timestamp,detail:"Archived snapshot",url:"https://web.archive.org/web/"+s.timestamp+"/"+s.original});return a;});});
}else if(tab==="password"){title.textContent="Password exposure check";view.innerHTML='<div class="intro"><label>PWNED PASSWORDS</label><h2>Check whether a password is known to be exposed</h2><p>Password is hashed locally; only its first five SHA-1 hash characters are sent to the service.</p></div><form id="password-form"><b>Password to check</b><div class="row"><input id="password-value" type="password" autocomplete="off" required placeholder="Enter password"><button>Check exposure →</button></div><small>Raw password is not transmitted or stored. Avoid entering a password you still use.</small></form><div id="results" class="results">Results appear here.</div>';
document.querySelector<HTMLFormElement>("#password-form")!.addEventListener("submit",e=>{e.preventDefault();const input=document.querySelector<HTMLInputElement>("#password-value")!,password=input.value;void run(async()=>{const d=await invoke<{count:number}>("check_password_exposure",{password});return[{title:d.count?"Password found in known exposure data":"No match found",detail:d.count?"Seen "+d.count.toLocaleString()+" times. Change it anywhere you use it.":"No match in current corpus; this does not guarantee safety."}];});input.value="";});
}else if(tab==="email"){title.textContent="Email breach lookup";view.innerHTML='<div class="intro"><label>HAVE I BEEN PWNED</label><h2>Check an email against known breaches</h2><p>Requires your own Have I Been Pwned API key. ArchiveX does not download credential dumps.</p></div><form id="email-form"><b>Email address</b><input id="email-value" type="email" placeholder="you@example.com" required><b>API key</b><input id="hibp-key" type="password" placeholder="Paste API key" required><div class="row actions"><a href="https://haveibeenpwned.com/API/Key" target="_blank">Get API key ↗</a><button>Check breaches →</button></div><small>Key is used for this request only and is not saved.</small></form><div id="results" class="results">Breach records appear here.</div>';
document.querySelector<HTMLFormElement>("#email-form")!.addEventListener("submit",e=>{e.preventDefault();const email=document.querySelector<HTMLInputElement>("#email-value")!.value.trim(),apiKey=document.querySelector<HTMLInputElement>("#hibp-key")!.value.trim();void run(async()=>{const data=await invoke<{Name:string;Title:string;BreachDate:string;DataClasses:string[]}[]>("email_breach_lookup",{email,apiKey});return data.map(b=>({title:b.Title||b.Name,detail:"Breach date: "+(b.BreachDate||"Unknown")+" · Exposed categories: "+((b.DataClasses||[]).join(", ")||"Not specified"),url:"https://haveibeenpwned.com/PwnedWebsites#"+encodeURIComponent(b.Name)}));});document.querySelector<HTMLInputElement>("#hibp-key")!.value="";});
}else if(tab==="username"){renderUsername();}else if(tab==="domain"){renderDomain();}else if(tab==="ip"){renderIp();}else if(tab==="hash"){renderHash();}else if(tab==="url"){renderUrl();}else if(tab==="github"){renderGithub();}else if(tab==="file"){renderFile();}else if(tab==="osint"){void renderOsintTools();}else if(tab==="cases"){void renderCases();}else if(tab==="plugins"){void renderPlugins();}else if(tab==="api"){void renderApi();}else{title.textContent="About ArchiveX";view.innerHTML='<div class="intro"><label>OPEN SOURCE</label><h2>Research with transparent sources</h2><p>Local desktop workspace for public web archive and security exposure checks.</p></div><div class="sources"><article><b>Internet Archive</b><p>Historical website snapshots and CDX records.</p><a href="https://web.archive.org/" target="_blank">web.archive.org ↗</a></article><article><b>Have I Been Pwned</b><p>Email breach lookup using your own API key.</p><a href="https://haveibeenpwned.com/" target="_blank">haveibeenpwned.com ↗</a></article><article><b>Pwned Passwords</b><p>Password exposure checks using k-anonymity.</p><a href="https://haveibeenpwned.com/Passwords" target="_blank">Password service ↗</a></article></div><div class="notice"><b>Privacy</b><p>ArchiveX does not retrieve or store stolen passwords. Password checks send only a partial hash prefix. Email lookups send the email address to the selected provider.</p></div>';}
}
document.querySelectorAll<HTMLButtonElement>("nav button").forEach(b=>b.addEventListener("click",()=>render(b.dataset.tab as Tab)));render("archive");
