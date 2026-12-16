# ArchiveX

A cross-platform desktop workspace for OSINT and cyber threat-intelligence research. Built with Tauri 2, Rust, React and TypeScript.

## Status

Initial public MVP scaffold. Includes a desktop dashboard, in-memory case management, local IOC syntax classification and a directory of public research sources. It does **not** yet query web archives, persist data between launches, or perform automatic enrichment.

## Requirements

- Node.js 20+
- Rust stable (rustup)
- Tauri prerequisites: https://v2.tauri.app/start/prerequisites/

## Run

```bash
npm install
npm run tauri dev
```

Build for the current platform with `npm run tauri build`. GitHub Actions is configured to build Windows, macOS and Linux bundles on tagged releases.

## Privacy and safety

The current prototype keeps case and indicator state in memory. No telemetry or background collection is configured. Public source links open in the user's browser. Archive availability and provider rate limits vary. Use public sources lawfully and follow their terms.

## Roadmap

- [ ] Wayback Machine and CDX archive search
- [ ] Common Crawl and Arquivo.pt integration
- [ ] Local SQLite persistence and backup/restore
- [ ] Evidence provenance and timeline
- [ ] IOC enrichment with optional user-supplied keys
- [ ] Investigation graph and report export

## License

MIT. See [LICENSE](LICENSE).
