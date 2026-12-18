# ArchiveX

ArchiveX is an open-source OSINT desktop workstation built with Rust, Tauri and TypeScript. It brings public-source research, established third-party OSINT engines and local investigation management into one interface.

## Built-in modules

- Internet Archive availability and CDX historical snapshot search.
- Username checks against a small set of public platform APIs.
- Domain intelligence: DNS, RDAP, certificate transparency, SPF, DMARC and MX records.
- Public IP intelligence with private/reserved IP rejection.
- SHA-256 reputation lookup through CIRCL hashlookup.
- GitHub public profile and repository intelligence.
- Local file hashing, file signature detection and image EXIF extraction.
- Local SQLite investigation cases, findings and JSON/CSV export.
- Optional authenticated local API bound to 127.0.0.1.
- JSON HTTPS provider plugins with response-size and private-network protections.

## Integrated open-source OSINT engines

The OSINT Toolchain page detects and runs these independently installed tools as local child processes:

| Project | Purpose | Upstream licence |
|---|---|---|
| [Sherlock](https://github.com/sherlock-project/sherlock) | Username search | MIT |
| [Maigret](https://github.com/soxoj/maigret) | Username research and reports | MIT |
| [Holehe](https://github.com/megadose/holehe) | Public email-registration signals | GPL-3.0 |
| [theHarvester](https://github.com/laramies/theHarvester) | Public domain/email/host collection | GPL-2.0 |
| [Subfinder](https://github.com/projectdiscovery/subfinder) | Passive subdomain discovery | MIT |
| [OWASP Amass](https://github.com/owasp-amass/amass) | Attack-surface mapping | Review upstream licensing before distribution |

ArchiveX does not bundle or copy these projects' source code. Install them separately using the commands shown in the tool manager. Their own licences, dependencies, update cycles and terms continue to apply. Amass licensing and distribution terms must be reviewed against the exact upstream version used.

Each adapter uses a fixed executable and argument mapping; ArchiveX does not accept arbitrary shell commands. Tool execution has a 90-second limit and captured output is capped at 1 MB. Tools must be installed and available on the system PATH. Availability detection is best-effort; some tools may use different version flags on particular platforms.

## Privacy and safety

Cases are stored locally in the operating system's application data directory. No cloud case synchronization or telemetry is included. External lookups send query data to the selected provider or installed tool. Email-registration checks can reveal that an address is being investigated to third-party services. Use only with a legitimate basis.

ArchiveX does not download, index, display or distribute raw stolen credential dumps. Password checks, where present in older builds, use the Pwned Passwords k-anonymity protocol; do not enter a password you still use. Results from public sources can be incomplete, stale or inaccurate. A username match does not establish identity.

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
