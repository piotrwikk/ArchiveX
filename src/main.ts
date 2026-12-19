import { invoke } from "@tauri-apps/api/core";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/500.css";
import "@fontsource/jetbrains-mono/600.css";
import "@fontsource/jetbrains-mono/700.css";
import "./style.css";
type Item={title:string;detail:string;url?:string};
const root=document.querySelector<HTMLDivElement>("#app")!;
root.innerHTML='<aside class="sidebar"><div class="brand-lockup"><div class="brand-mark">AX</div><div class="brand-copy"><strong>ARCHIVEX</strong><small>INVESTIGATION DESK</small></div></div><div class="sidebar-caption">WORKSPACE</div><nav><button data-tab="osint"><span>Identity research</span></button><button data-tab="cases"><span>Cases</span></button><button data-tab="plugins"><span>Extensions</span></button><button data-tab="api"><span>Local API</span></button><button data-tab="about"><span>About & sources</span></button></nav><div class="sidebar-bottom"><span>LOCAL CASE STORAGE</span><small>ARCHIVEX · 0.3.0</small></div></aside><main class="app-main"><header class="topbar"><div class="breadcrumb"><span>ARCHIVEX</span><i>/</i><h1 id="title">Identity research</h1></div><span class="topbar-version">0.3.0</span></header><section id="view" class="workspace-view"></section><footer><span>ARCHIVEX</span><span>Public-source research · Verify findings independently</span></footer></main>';
const view=document.querySelector<HTMLElement>("#view")!,title=document.querySelector<HTMLElement>("#title")!;
type Tab="about"|"osint"|"cases"|"plugins"|"api";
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
function extraPage(tab:string,kicker:string,heading:string,description:string,field:string,button:string,note:string,task:(v:string)=>Promise<unknown>){
 document.querySelectorAll<HTMLButtonElement>("nav button").forEach(b=>b.classList.toggle("active",b.dataset.tab===tab));title.textContent=heading;
 view.innerHTML='<div class="intro"><label>'+kicker+'</label><h2>'+heading+'</h2><p>'+description+'</p></div><form id="extra-form"><b>SEARCH VALUE</b><input id="extra-value" placeholder="'+field+'" required><div class="row"><button>'+button+'</button></div><small>'+note+'</small></form><div id="results" class="results">Waiting for input.</div>';
 document.querySelector<HTMLFormElement>("#extra-form")!.addEventListener("submit",e=>{e.preventDefault();const v=document.querySelector<HTMLInputElement>("#extra-value")!.value.trim(),el=document.querySelector<HTMLElement>("#results")!;el.textContent="Querying public sources...";void task(v).then(async x=>{renderStructured(el,x);if(activeCaseId!==null){await invoke("case_add_finding",{caseId:activeCaseId,kind:tab,title:heading,detail:JSON.stringify(x),sourceUrl:null});}}).catch(x=>{el.textContent=String(x);el.className="results error";});});
}
function renderUsername(){extraPage("username","IDENTITY / PUBLIC PROFILES","Username discovery","Check exact usernames through public platform APIs. Confirmed accounts still do not prove that two profiles belong to the same person.","example_user","SEARCH PROFILES","No private account access. Some platforms block automated requests.",v=>invoke("username_search",{username:v}));}
function renderDomain(){extraPage("domain","INFRASTRUCTURE / DOMAIN","Domain intelligence","DNS records, RDAP registration data, certificate-derived subdomains, SPF and DMARC email-security records.","example.com","ANALYZE DOMAIN","Cloudflare DNS over HTTPS / RDAP / crt.sh. Certificate data can be incomplete or delayed.",v=>invoke("domain_intel",{input:v}));}
function renderIp(){extraPage("ip","INFRASTRUCTURE / IP","IP intelligence","Public IP network, ASN and approximate geolocation. Private addresses are rejected.","1.1.1.1","LOOK UP IP","ipwho.is. Geolocation is approximate.",v=>invoke("ip_intel",{input:v}));}
function renderHash(){extraPage("hash","THREAT INTELLIGENCE / HASH","SHA-256 reputation lookup","Check a SHA-256 hash against CIRCL hashlookup. Unknown hashes are not proof of safety.","64 hexadecimal characters","LOOK UP HASH","CIRCL hashlookup.",v=>invoke("hash_lookup",{input:v}));}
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
  for(const r of rows){
   const article=document.createElement("article"),body=document.createElement("div"),b=document.createElement("b"),p=document.createElement("p"),pre=document.createElement("pre");
   b.textContent=r.title;p.textContent=r.kind+" · "+r.created_at;
   let parsed:any=null;try{parsed=JSON.parse(r.detail);}catch{}
   if(parsed&&Array.isArray(parsed.findings)){const structured=document.createElement("div");renderToolResult(structured,parsed);body.append(b,p,structured);}
   else{pre.textContent=r.detail;body.append(b,p,pre);}
   if(r.source_url){const a=document.createElement("a");a.href=r.source_url;a.target="_blank";a.rel="noreferrer";a.textContent="Open source";body.append(a);}
   article.append(body);panel.append(article);
  }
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

function renderToolResult(el:HTMLElement,result:{findings:any[],match_count:number,duration_ms:number,profile:string,note:string,stdout?:string,stderr?:string,success:boolean,collected_at_unix?:number}){
 el.replaceChildren();
 const findings=(result.findings||[]).filter(f=>f&&f.profile_url);
 if(!findings.length){
  const empty=document.createElement("p");empty.className="tool-result-note";empty.textContent="No profiles found.";el.append(empty);return;
 }
 for(const finding of findings){
  const card=document.createElement("article");card.className="finding-card";
  const head=document.createElement("div");head.className="finding-head";
  const site=document.createElement("b");site.textContent=String(finding.site||"Unknown site");
  head.append(site);
  if(finding.confidence&&String(finding.confidence)!=="ungraded"){
   const confidence=document.createElement("span");confidence.className="finding-confidence";confidence.textContent=String(finding.confidence);head.append(confidence);
  }
  card.append(head);
  const link=document.createElement("a");link.href=String(finding.profile_url);link.target="_blank";link.rel="noreferrer";link.textContent=String(finding.profile_url);card.append(link);
  if(finding.evidence&&typeof finding.evidence==="object"&&Object.keys(finding.evidence).length){
   const details=document.createElement("details");const summary=document.createElement("summary");summary.textContent="Profile details";
   const pre=document.createElement("pre");pre.textContent=JSON.stringify(finding.evidence,null,2);details.append(summary,pre);card.append(details);
  }
  el.append(card);
 }
}
async function renderOsintTools(){
 document.querySelectorAll<HTMLButtonElement>("nav button").forEach(b=>b.classList.toggle("active",b.dataset.tab==="osint"));
 title.textContent="Identity intelligence";
 view.innerHTML='<div class="intro identity-intro"><div class="intro-copy"><label>PUBLIC-SOURCE INVESTIGATION</label><h2>Identity research</h2><p>Search public accounts and supporting records. Save relevant findings to a local case.</p></div></div><form id="batch-run" class="batch-run"><div class="search-field"><b>SUBJECT / USERNAME</b><input id="batch-username" placeholder="Enter a username…" maxlength="64" required></div><div class="depth-field"><b>SEARCH DEPTH</b><select id="scan-profile"><option value="quick">QUICK · 75 SITES</option><option value="balanced">STANDARD · 250 SITES</option><option value="deep">EXTENDED · 500 SITES</option></select></div><button type="submit" id="batch-button"><span>RUN SEARCH</span><span class="button-arrow">↗</span></button><div class="search-footnote"><span>↳</span> Searches are sent to public services. A match is a lead, not proof of identity.</div></form><div id="batch-results" class="batch-results" aria-live="polite"></div><div class="section-heading"><div><span>TOOLS</span><h3>Collection tools</h3></div><button id="refresh-osint" type="button">↻ &nbsp; REFRESH STATUS</button></div><div id="osint-list" class="tool-grid">Checking installed tools…</div>';
 const list=document.querySelector<HTMLElement>("#osint-list")!;
 const refreshButton=document.querySelector<HTMLButtonElement>("#refresh-osint")!;
 let loading=false;
 let availableTools:{id:string,name:string,category:string,description:string,executable:string,project_url:string,license:string,install_windows:string,install_linux:string,install_method:string,available:boolean}[]=[];
 const load=async()=>{
  if(loading)return;
  loading=true;refreshButton.disabled=true;refreshButton.textContent="CHECKING…";
  try{
   const tools=await invoke<{id:string,name:string,category:string,description:string,executable:string,project_url:string,license:string,install_windows:string,install_linux:string,install_method:string,available:boolean}[]>("osint_tool_status");
   availableTools=tools;
   list.replaceChildren();
   for(const tool of tools){
    const card=document.createElement("article");card.className="tool-card";
    const top=document.createElement("div");top.className="tool-top";
    const titleEl=document.createElement("b");titleEl.textContent=tool.name;
    const state=document.createElement("span");state.className=tool.available?"tool-ready":"tool-missing";state.textContent=tool.available?"INSTALLED":"NOT INSTALLED";
    top.append(titleEl,state);
    const desc=document.createElement("p");desc.textContent=tool.category+" · "+tool.description;
    const source=document.createElement("a");source.href=tool.project_url;source.target="_blank";source.rel="noreferrer";source.textContent="UPSTREAM PROJECT · "+tool.license;source.className="tool-source";
    const output=document.createElement("div");output.className="tool-output";output.setAttribute("aria-live","polite");output.textContent=tool.available?"Ready.":"Not installed.";
    const installButton=document.createElement("button");installButton.type="button";installButton.className="tool-install";installButton.textContent=tool.available?"REINSTALL / UPDATE":"INSTALL TOOL";installButton.disabled=tool.install_method==="manual";
    const form=document.createElement("form");form.className="tool-run";
    const input=document.createElement("input");input.required=true;input.placeholder="username";
    const runButton=document.createElement("button");runButton.type="submit";runButton.textContent="RUN TOOL";runButton.disabled=!tool.available;
    form.append(input,runButton);
    const install=document.createElement("details");const summary=document.createElement("summary");summary.textContent="Installation instructions";const win=document.createElement("pre");win.textContent="Windows: "+tool.install_windows;const linux=document.createElement("pre");linux.textContent="Linux: "+tool.install_linux;install.append(summary,win,linux);
    installButton.addEventListener("click",async()=>{
     if(installButton.disabled)return;
     installButton.disabled=true;runButton.disabled=true;installButton.textContent="INSTALLING…";output.classList.remove("tool-error");output.textContent="Installing "+tool.name+". This may take a few minutes. Keep ArchiveX open.";
     try{
      const result=await invoke<{success:boolean,stdout:string,stderr:string,duration_ms?:number}>("install_osint_tool",{toolId:tool.id});
      const check=await invoke<typeof tools>("osint_tool_status");
      const current=check.find(x=>x.id===tool.id);
      if(!current?.available)throw new Error("Installer finished, but ArchiveX cannot find the executable. Check the installation output and PATH.");
      state.className="tool-ready";state.textContent="INSTALLED";
      runButton.disabled=false;installButton.textContent="REINSTALL / UPDATE";installButton.disabled=false;
      output.textContent="Installation verified"+(result.duration_ms?" · "+result.duration_ms+" ms":"")+".\n\n"+(result.stdout||"No installer output.")+(result.stderr?"\n\nNOTES\n"+result.stderr:"");
     }catch(err){
      state.className="tool-missing";state.textContent="NOT INSTALLED";
      installButton.disabled=false;installButton.textContent="RETRY INSTALL";
      runButton.disabled=true;output.classList.add("tool-error");output.textContent="Installation failed.\n\n"+String(err);
     }
    });
    form.addEventListener("submit",async e=>{
     e.preventDefault();if(runButton.disabled)return;
     runButton.disabled=true;installButton.disabled=true;runButton.textContent="RUNNING…";output.classList.remove("tool-error");output.textContent="Executing locally using the selected scan profile.";
     try{
      const result=await invoke<{success:boolean,exit_code:number|null,findings:any[],match_count:number,stdout:string,stderr:string,duration_ms:number,profile:string,note:string}>("run_osint_tool",{toolId:tool.id,input:input.value.trim(),profile:(document.querySelector<HTMLSelectElement>("#scan-profile")?.value||"quick")});
      renderToolResult(output,result);
      if(activeCaseId!==null)await invoke("case_add_finding",{caseId:activeCaseId,kind:tool.name,title:tool.name+" — "+input.value.trim(),detail:JSON.stringify(result),sourceUrl:null});
     }catch(err){output.classList.add("tool-error");output.textContent=String(err);}
     finally{runButton.disabled=false;runButton.textContent="RUN TOOL";installButton.disabled=false;}
    });
    card.append(top,desc,source,installButton,form,install,output);list.append(card);
   }
  }catch(err){list.textContent="Could not check installed tools: "+String(err);}
  finally{loading=false;refreshButton.disabled=false;refreshButton.textContent="CHECK INSTALLATIONS";}
 };
 refreshButton.addEventListener("click",()=>void load());await load();
 const extra=document.createElement("section");extra.className="research-modules";
 extra.innerHTML='<div class="section-heading"><div><span>ADDITIONAL RESEARCH</span><h3>Other evidence sources</h3></div><small>PUBLIC DATA · NO RECONNAISSANCE</small></div><div class="research-grid"><article class="research-card"><div class="research-card-head"><span>01 / REPOSITORY</span><h4>GitHub repository</h4><p>Public repository metadata, language breakdown and recent contributors.</p></div><form id="repo-lookup"><label>OWNER / REPOSITORY</label><input name="repo" placeholder="owner/repository" required maxlength="100"><button type="submit">LOOK UP REPOSITORY</button></form><pre class="research-output" id="repo-output">Awaiting input.</pre></article><article class="research-card"><div class="research-card-head"><span>02 / BLOCKCHAIN</span><h4>Bitcoin address</h4><p>Public on-chain balance and transaction totals from the mempool.space API.</p></div><form id="btc-lookup"><label>BITCOIN ADDRESS</label><input name="address" placeholder="Paste a public address" required maxlength="100"><button type="submit">INSPECT ADDRESS</button></form><pre class="research-output" id="btc-output">Awaiting input.</pre></article><article class="research-card"><div class="research-card-head"><span>03 / BLOCKCHAIN</span><h4>Ethereum address</h4><p>Inspect a public Ethereum address for native balance, transaction count, ENS name and contract status.</p></div><form id="eth-address-lookup"><label>ETHEREUM ADDRESS</label><input name="address" placeholder="0x…" required maxlength="42" spellcheck="false" autocomplete="off"><button type="submit">INSPECT ADDRESS</button></form><pre class="research-output" id="eth-address-output">Awaiting input.</pre></article><article class="research-card"><div class="research-card-head"><span>04 / BLOCKCHAIN</span><h4>Ethereum transaction</h4><p>Inspect a transaction hash for status, block, sender, recipient and transferred value.</p></div><form id="eth-tx-lookup"><label>TRANSACTION HASH</label><input name="hash" placeholder="0x…" required maxlength="66" spellcheck="false" autocomplete="off"><button type="submit">INSPECT TRANSACTION</button></form><pre class="research-output" id="eth-tx-output">Awaiting input.</pre></article><article class="research-card"><div class="research-card-head"><span>03 / EMAIL IDENTITY</span><h4>Gravatar profile</h4><p>Checks for a public profile associated with the normalized email hash. This is a weak signal, not an email ownership check.</p></div><form id="email-lookup"><label>EMAIL ADDRESS</label><input name="email" type="email" placeholder="name@example.com" required maxlength="254"><button type="submit">CHECK PUBLIC PROFILE</button></form><pre class="research-output" id="email-output">Awaiting input.</pre></article><article class="research-card phone-card"><div class="research-card-head"><span>04 / PHONE NUMBER</span><h4>Phone intelligence</h4><p>Validate and inspect an international number with PhoneInfoga. Local parsing works without API keys; optional scanners may need them.</p></div><div class="phone-tool-state"><span id="phone-status">Checking PhoneInfoga…</span><button type="button" id="phone-install">INSTALL PHONE TOOL</button></div><form id="phone-lookup"><label>INTERNATIONAL NUMBER</label><input name="number" placeholder="+1 202 555 0123" required maxlength="24" autocomplete="off"><button type="submit" id="phone-run" disabled>INSPECT NUMBER</button></form><pre class="research-output" id="phone-output">Install PhoneInfoga to enable phone-number research.</pre><small class="phone-note">No live location tracking. A number match does not identify its subscriber.</small></article></div>';
 view.append(extra);
 const bindLookup=(formId:string,outputId:string,command:string,arg:string)=>{
  const form=document.querySelector<HTMLFormElement>("#"+formId)!;
  const output=document.querySelector<HTMLElement>("#"+outputId)!;
  form.addEventListener("submit",async e=>{
   e.preventDefault();const input=form.elements.namedItem(arg) as HTMLInputElement;
   const button=form.querySelector<HTMLButtonElement>("button")!;button.disabled=true;button.textContent="QUERYING…";output.textContent="Retrieving public data…";
   try{const result=await invoke(command,{input:input.value.trim()});output.textContent=JSON.stringify(result,null,2);if(activeCaseId!==null)await invoke("case_add_finding",{caseId:activeCaseId,kind:command,title:command+" — "+input.value.trim(),detail:JSON.stringify(result),sourceUrl:null});}
   catch(err){output.textContent=String(err);}
   finally{button.disabled=false;button.textContent=formId==="repo-lookup"?"LOOK UP REPOSITORY":formId==="btc-lookup"||formId==="eth-address-lookup"?"INSPECT ADDRESS":formId==="eth-tx-lookup"?"INSPECT TRANSACTION":"CHECK PUBLIC PROFILE";}
  });
 };
 bindLookup("repo-lookup","repo-output","github_repository_intel","repo");
 bindLookup("btc-lookup","btc-output","bitcoin_address_intel","address");
 bindLookup("eth-address-lookup","eth-address-output","ethereum_address_intel","address");
 bindLookup("eth-tx-lookup","eth-tx-output","ethereum_transaction_intel","hash");

 bindLookup("email-lookup","email-output","gravatar_lookup","email");
 const phoneStatus=document.querySelector<HTMLElement>("#phone-status")!;
 const phoneInstall=document.querySelector<HTMLButtonElement>("#phone-install")!;
 const phoneRun=document.querySelector<HTMLButtonElement>("#phone-run")!;
 const phoneOutput=document.querySelector<HTMLElement>("#phone-output")!;
 const refreshPhone=async()=>{
  const ready=await invoke<boolean>("phoneinfoga_status");
  phoneStatus.textContent=ready?"PhoneInfoga installed":"PhoneInfoga not installed";
  phoneInstall.textContent=ready?"REINSTALL / UPDATE":"INSTALL PHONE TOOL";
  phoneRun.disabled=!ready;
  return ready;
 };
 phoneInstall.addEventListener("click",async()=>{
  phoneInstall.disabled=true;phoneInstall.textContent="INSTALLING…";phoneOutput.textContent="Downloading the official PhoneInfoga binary…";
  try{const result=await invoke<any>("install_phoneinfoga");await refreshPhone();phoneOutput.textContent=result.stdout||"PhoneInfoga installed.";}
  catch(err){phoneOutput.textContent=String(err);}
  finally{phoneInstall.disabled=false;}
 });
 document.querySelector<HTMLFormElement>("#phone-lookup")!.addEventListener("submit",async e=>{
  e.preventDefault();if(phoneRun.disabled)return;
  const number=(document.querySelector<HTMLInputElement>("#phone-lookup input[name=number]")!.value||"").trim();
  phoneRun.disabled=true;phoneRun.textContent="INSPECTING…";phoneOutput.textContent="Running PhoneInfoga local and available public scanners…";
  try{
   const result=await invoke<any>("phoneinfoga_scan",{number});
   const rows=Array.isArray(result.findings)?result.findings:[];
   phoneOutput.textContent=rows.length?rows.map((row:any)=>row.scanner+"\n"+(row.details||[]).map((x:any)=>x.label+": "+x.value).join("\n")).join("\n\n"):"No scanner findings returned.";
   if(activeCaseId!==null)await invoke("case_add_finding",{caseId:activeCaseId,kind:"Phone intelligence",title:"Phone number — "+number,detail:JSON.stringify(result),sourceUrl:"https://github.com/sundowndev/phoneinfoga"});
  }catch(err){phoneOutput.textContent=String(err);}
  finally{phoneRun.disabled=false;phoneRun.textContent="INSPECT NUMBER";}
 });
 void refreshPhone();
 const batch=document.querySelector<HTMLFormElement>("#batch-run")!;
 const batchButton=document.querySelector<HTMLButtonElement>("#batch-button")!;
 const batchResults=document.querySelector<HTMLElement>("#batch-results")!;
 batch.addEventListener("submit",async e=>{
  e.preventDefault();
  const username=(document.querySelector<HTMLInputElement>("#batch-username")!.value||"").trim();
  const profile=(document.querySelector<HTMLSelectElement>("#scan-profile")!.value||"quick");
  if(!username)return;
  batchButton.disabled=true;batchButton.textContent="RUNNING IN PARALLEL…";
  batchResults.replaceChildren();
  const heading=document.createElement("p");heading.textContent="Enola and Maigret are running concurrently. Results appear as each tool finishes.";batchResults.append(heading);
  const tasks=availableTools.filter(t=>t.available);
  heading.textContent=(tasks.map(t=>t.name).join(" and ")||"Available tools")+" are running concurrently. Results appear as each tool finishes.";
  const cards=tasks.map(t=>{const card=document.createElement("section");card.className="batch-card";const h=document.createElement("b");h.textContent=t.name+" · RUNNING";const body=document.createElement("div");body.className="batch-card-body";body.textContent="Waiting for result…";card.append(h,body);batchResults.append(card);return {tool:t,card,h,body};});
  await Promise.all(cards.map(async item=>{
   try{
    const result=await invoke<any>("run_osint_tool",{toolId:item.tool.id,input:username,profile});
    item.h.textContent=item.tool.name+" · "+result.match_count+" candidates · "+result.duration_ms+" ms";
    renderToolResult(item.body,result);
    if(activeCaseId!==null)await invoke("case_add_finding",{caseId:activeCaseId,kind:item.tool.name,title:item.tool.name+" — "+username,detail:JSON.stringify(result),sourceUrl:null});
   }catch(err){item.h.textContent=item.tool.name+" · ERROR";item.body.textContent=String(err);}
  }));
  if(!cards.length)batchResults.textContent="Install at least one tool before running a search.";
  batchButton.disabled=false;batchButton.textContent="RUN AVAILABLE TOOLS IN PARALLEL";
 });
}
async function renderApi(){
 document.querySelectorAll<HTMLButtonElement>("nav button").forEach(b=>b.classList.toggle("active",b.dataset.tab==="api"));title.textContent="Local API";
 view.innerHTML='<div class="intro"><label>DEVELOPER / LOCAL HTTP SERVICE</label><h2>ArchiveX API engine</h2><p>Optional API bound to 127.0.0.1 only and protected by a temporary bearer token.</p></div><button id="start-api">START LOCAL API</button><div id="api-result" class="results">Service stopped.</div>';
 document.querySelector("#start-api")!.addEventListener("click",async()=>{const data=await invoke("start_local_api");document.querySelector<HTMLElement>("#api-result")!.textContent=JSON.stringify(data,null,2);});
}

function render(tab:Tab){
 if(tab==="osint"){void renderOsintTools();}
 else if(tab==="cases"){void renderCases();}
 else if(tab==="plugins"){void renderPlugins();}
 else if(tab==="api"){void renderApi();}
 else {title.textContent="About ArchiveX";document.querySelectorAll<HTMLButtonElement>("nav button").forEach(b=>b.classList.toggle("active",b.dataset.tab==="about"));view.innerHTML='<div class="intro"><label>OPEN SOURCE / LOCAL FIRST</label><h2>ArchiveX tool workspace</h2><p>Investigate public identities, phone numbers and public records. Cases remain local; external lookups contact the named public providers.</p></div><div class="sources"><article><b>Username OSINT tools</b><p>ArchiveX installs official prebuilt standalone binaries. Each upstream project remains separately licensed and maintained.</p><a href="https://github.com/TheYahya/enola" target="_blank" rel="noreferrer">Enola ↗</a> <a href="https://github.com/soxoj/maigret" target="_blank" rel="noreferrer">Maigret ↗</a></article><article><b>Local investigations</b><p>Cases and findings are stored in the local SQLite database. Export records as JSON or CSV.</p></article><article><b>Plugin registry</b><p>Extend ArchiveX with local JSON manifests for HTTPS-based public data providers.</p></article><article><b>Safety and attribution</b><p>Only run scans against systems you own or are authorized to assess. Public-source results can be incomplete or misleading; verify findings independently.</p></article></div>';}
}
document.querySelectorAll<HTMLButtonElement>("nav button").forEach(b=>b.addEventListener("click",()=>render(b.dataset.tab as Tab)));render("osint");
