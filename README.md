# ArchiveX

ArchiveX is an open-source OSINT desktop workstation built with Rust, Tauri and TypeScript. The redesign is being developed on the `redesign` branch and is not a release.

## Current development modules
- Username discovery across a curated set of public profile URLs. A possible match is not proof of identity.
- Domain intelligence: DNS A/AAAA/MX/NS/TXT/CAA records through Cloudflare DNS over HTTPS, RDAP registration data and certificate transparency via crt.sh.
- Public IP intelligence: network, ASN and approximate geolocation context via ipwho.is. Private and reserved IPs are rejected.
- Internet Archive Availability API and CDX historical snapshots.
- Email breach notifications through Have I Been Pwned using the user's own API key.
- Password exposure checks through Pwned Passwords k-anonymity. The raw password is hashed locally; only a five-character hash prefix is sent.
- SHA-256 reputation lookup through CIRCL hashlookup.
- Local file analysis: SHA-256 hashes, file signature detection and image EXIF metadata extraction. File bytes stay on the device.
- Local SQLite investigation cases and findings.
- Local JSON plugin registry for HTTPS API providers; plugins do not execute arbitrary native code.
- Optional authenticated local HTTP API on 127.0.0.1:8765 with health and domain endpoints.

## Privacy
Cases are stored in the operating system's application data directory. No cloud case synchronization or telemetry is included. Provider lookups send the information needed for that query to the named provider. ArchiveX does not download, index, display or distribute raw stolen credential dumps. Do not enter a password you still use.

## Plugins
Place a JSON manifest named `<id>.json` in the ArchiveX application configuration directory under `plugins/`. Example:

```json
{
  "id": "google-dns",
  "name": "Google Public DNS",
  "description": "DNS over HTTPS A-record lookup",
  "category": "DNS",
  "endpoint": "https://dns.google/resolve",
  "query_parameter": "name"
}
```

Plugins require HTTPS, block local/private targets and limit responses to 1 MB. Only install manifests you trust. This first plugin interface supports HTTPS GET providers with a configurable query parameter; it does not run arbitrary code.

## Local API
Start the API from the Developer / Local API module. It binds to localhost and creates a temporary bearer token. Endpoints: `GET /api/v1/health` and `POST /api/v1/domain` with JSON `{"domain":"example.com"}`. The token is regenerated when ArchiveX restarts.

## Build from source
Requirements: Node.js 20+, Rust stable and Tauri 2 platform prerequisites.

```sh
npm install
npm run tauri dev
npm run tauri build
```

GitHub Actions builds Windows and Linux test packages as workflow artifacts only. The development workflow does not publish releases or prereleases.

## Limitations
Public data may be incomplete, stale or inaccurate. IP geolocation is approximate, username matches require verification, and missing records do not prove safety. Use only for lawful research and systems or accounts you are authorized to investigate.

## License
MIT. See [LICENSE](LICENSE).
