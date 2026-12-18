# ArchiveX

ArchiveX is an open-source OSINT desktop workstation built with Rust, Tauri and TypeScript. The interface is centered on installing and running established open-source tools hosted on GitHub, with local investigation management.

## Main workspace

- GitHub Tools: install, detect and run supported upstream tools locally.
- Local SQLite investigation cases, findings and JSON/CSV export.
- JSON-based HTTPS provider plugin registry.
- Optional authenticated local API bound to 127.0.0.1.

The previous built-in Web Archive, Username Discovery, Domain Intelligence, IP Intelligence, SHA-256 Reputation, GitHub Profile Intelligence and File Analysis pages have been removed from the main interface.

## GitHub tool manager

The tool manager uses fixed tool IDs and argument mappings; it does not accept arbitrary shell commands. A prerequisite panel installs Python and pipx directly from the application. Tools with official binary releases are downloaded from the upstream GitHub Releases API and installed into the user's local bin directory. Python tools are installed through pipx with binary-only package selection; ArchiveX will not fall back to building Python source distributions.

| Tool | Purpose | Upstream | Licence |
|---|---|---|---|
| Sherlock | Username search across public websites | https://github.com/sherlock-project/sherlock | MIT |
| Maigret | Username research and reports | https://github.com/soxoj/maigret | MIT |
| Holehe | Public email-registration signals | https://github.com/megadose/holehe | GPL-3.0 |
| theHarvester | Public domain/email/host collection | https://github.com/laramies/theHarvester | GPL-2.0 |
| Subfinder | Passive subdomain discovery | https://github.com/projectdiscovery/subfinder | MIT |
| ProjectDiscovery httpx | HTTP probing for a supplied host | https://github.com/projectdiscovery/httpx | MIT |
| dnsx | DNS resolution | https://github.com/projectdiscovery/dnsx | MIT |
| Katana | Web crawling | https://github.com/projectdiscovery/katana | MIT |
| gau | Known URL collection from public sources | https://github.com/lc/gau | MIT |
| waybackurls | Internet Archive URL collection | https://github.com/tomnomnom/waybackurls | MIT |

### Installation prerequisites

- The GitHub Tools screen includes an in-app prerequisite manager for Python 3 and pipx.
- On Windows, Python is installed through the official Python winget package; pipx is bootstrapped with the Python launcher and binary-only pip installation.
- On Linux, Python and pipx are installed through the detected system package manager using a graphical Polkit authorization prompt. Supported managers are apt, dnf, zypper and pacman.
- Subfinder, httpx, dnsx, Katana and gau use official prebuilt release archives; Go is not required.
- Sherlock, Maigret, Holehe and theHarvester use pipx-managed isolated environments and binary-only Python packages. ArchiveX does not build Python source distributions.
- Installation requires an internet connection and may require administrator approval. Restart ArchiveX if a newly installed executable is not detected.

Tool execution has a 90-second limit and captured output is capped. Installer execution has a five-minute limit. Availability detection is best-effort and checks for the executable on PATH and common local bin directories.

ArchiveX does not clone repositories or compile Go tools from source. It downloads official prebuilt release archives for supported binary tools. Python package installation is restricted to binary distributions. Their licences, dependencies, update cycles and terms continue to apply. Review upstream licences and usage terms before use.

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
