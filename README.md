# ArchiveX

ArchiveX is an open-source OSINT desktop workstation built with Rust, Tauri and TypeScript. It covers public identity research, phone-number intelligence and local investigation management.

## Main workspace

- GitHub Tools: install and run vetted upstream username OSINT tools locally.
- Local SQLite investigation cases, findings and JSON/CSV export.
- JSON-based HTTPS provider plugin registry.
- Optional authenticated local API bound to 127.0.0.1.

## Phone-number intelligence

- PhoneInfoga v2.11.0 is installed from its official prebuilt Windows/Linux x86_64 release archive (GPL-3.0).
- The local scanner parses international phone numbers into normalized formats and numbering-plan details without requiring an API key.
- Optional third-party scanners are skipped unless the user configures their own provider credentials; no credentials are bundled or transmitted by ArchiveX.
- PhoneInfoga is stable but upstream is unmaintained. Carrier and line-type details may be unavailable or outdated. It does not provide live location or verified subscriber identity.

## Username OSINT tools

ArchiveX deliberately focuses on tools that investigate public usernames rather than bundling unrelated network scanners.

| Tool | Purpose | Platforms | Upstream | Licence |
|---|---|---|---|---|
| Enola | Sherlock-family username discovery across social platforms; JSON/CSV export | Windows and Linux x86_64 | https://github.com/TheYahya/enola | MIT |
| Maigret | Username dossiers, public-profile parsing, linked identifiers and structured reports | Windows x86_64 standalone executable | https://github.com/soxoj/maigret | MIT |

### Installation

- Install buttons download official prebuilt binaries from each upstream GitHub Releases page.
- No Python, pip, pipx, Go, repository clones or source compilation are used.
- Enola is available as an official prebuilt Windows/Linux release.
- Maigret's current official standalone release asset is Windows-only. It is not shown as installable on Linux.
- Sherlock itself does not currently publish an official standalone release binary. ArchiveX does not pretend a pip package is a standalone installer.
- Tools without a suitable official binary or a clearly compatible licence are excluded instead of being presented as working one-click installs.
- Installation requires an internet connection. Search results are collected from public third-party websites and may be affected by rate limits, blocks or site changes.

Username searches accept a single public handle. ArchiveX offers three Maigret scan profiles: Fast (75 sites, 5-second per-site timeout), Balanced (250 sites, 8-second timeout), and Deep (500 sites, 10-second timeout). Retries and recursive username expansion are disabled to reduce delays and avoid uncontrolled expansion. Enola and Maigret can run concurrently from the shared search form.

ArchiveX parses the native reports instead of presenting terminal text as findings. Enola results include the upstream site and profile URL; Maigret results retain the upstream confidence grade, extracted public profile fields, HTTP status and check type. Similar-name candidates are labelled separately. The raw output remains available for auditing. A zero-result scan is not evidence that no account exists: providers can block requests, time out or be missing from the tool database. ArchiveX stores structured output in the active local case when one is selected.

## Privacy and authorized use

Cases are stored locally in the operating system's application data directory. No cloud case synchronization or telemetry is included. External searches send the searched username to the relevant public websites.

A username match is only a lead, not proof that profiles belong to the same person. Verify accounts using independent evidence. Use these tools only for legitimate, lawful research; do not use findings to harass, stalk or expose people.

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
