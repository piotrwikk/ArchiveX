# ArchiveX

ArchiveX is an open-source OSINT desktop workstation built with Rust, Tauri and TypeScript. The interface is centered on installing and running established open-source tools hosted on GitHub, with local investigation management.

## Main workspace

- GitHub Tools: install, detect and run supported upstream tools locally.
- Local SQLite investigation cases, findings and JSON/CSV export.
- JSON-based HTTPS provider plugin registry.
- Optional authenticated local API bound to 127.0.0.1.

The previous built-in Web Archive, Username Discovery, Domain Intelligence, IP Intelligence, SHA-256 Reputation, GitHub Profile Intelligence and File Analysis pages have been removed from the main interface.

## GitHub tool manager

The tool manager uses fixed tool IDs and argument mappings; it does not accept arbitrary shell commands. Installable tools are downloaded as official prebuilt binaries from upstream GitHub Releases and installed into the user's local bin directory. ArchiveX does not require Python, pip, pipx, Go, repository clones or source compilation.

| Tool | Purpose | Upstream | Licence |
|---|---|---|---|
| Tool | Purpose | Upstream | Licence |
|---|---|---|---|
| Subfinder | Passive subdomain discovery | https://github.com/projectdiscovery/subfinder | MIT |
| ProjectDiscovery httpx | HTTP metadata collection | https://github.com/projectdiscovery/httpx | MIT |
| dnsx | DNS resolution | https://github.com/projectdiscovery/dnsx | MIT |
| Katana | Authorized website crawling | https://github.com/projectdiscovery/katana | MIT |
| gau | Historical/public URL collection | https://github.com/lc/gau | MIT |
| URLFinder | Public URL discovery | https://github.com/projectdiscovery/urlfinder | MIT |
| tlsx | TLS certificate/protocol metadata | https://github.com/projectdiscovery/tlsx | MIT |
| Uncover | Public security search engines; provider keys may be required | https://github.com/projectdiscovery/uncover | MIT |
| waybackurls | Internet Archive URL collection; manual only, no supported upstream binary | https://github.com/tomnomnom/waybackurls | MIT |

### Installation

- Installable tools are downloaded from official upstream GitHub Releases as prebuilt binaries.
- No Python, pip, pipx, Go, source repository clone or source compilation is required.
- Subfinder, httpx, dnsx, Katana, gau, URLFinder, tlsx and Uncover are supported binary installs.
- waybackurls is listed for reference but has no supported prebuilt binary in this manager.
- Uncover may require provider API keys configured according to its upstream documentation.
- Installation requires internet access. Restart ArchiveX if a newly installed executable is not detected.

Tool execution has a 90-second limit and captured output is capped. Installer execution has a five-minute limit.

## Privacy and authorized use

Cases are stored locally in the operating system's application data directory. No cloud case synchronization or telemetry is included. External lookups send query data to the selected provider or installed tool. Email-registration checks can reveal investigation queries to third-party services. Use only with a legitimate basis.

Only run crawlers, HTTP probes and reconnaissance tools against systems you own or are explicitly authorized to assess. Respect rate limits, site terms and applicable law. Public-source results can be incomplete, stale or inaccurate. A username match does not establish identity.

ArchiveX does not download, index, display or distribute raw stolen credential dumps.

## Build from source

Requirements: Node.js 20+, Rust stable and Tauri 2 platform prerequisites.

```sh
npm install
npm run build
npm run tauri dev
npm run tauri build
```

GitHub Actions builds Windows and Linux test packages as workflow artifacts only. The workflow does not publish releases.

## Licence

ArchiveX application code: MIT. See [LICENSE](LICENSE). Third-party tools remain separately licensed by their respective authors.
