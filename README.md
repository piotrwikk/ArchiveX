# ArchiveX

ArchiveX is a cross-platform desktop workspace for public web-archive research and security exposure checks, built with Tauri, Rust and TypeScript.

## Preview features
- **Web archives:** Internet Archive Availability API and CDX index lookups.
- **Password exposure:** Pwned Passwords check using k-anonymity. The password is hashed locally; only the first five SHA-1 hash characters are sent to the service. The raw password is not transmitted or stored.
- **Email breach lookup:** Have I Been Pwned breach API using your own API key. The key is used for the request only and is not saved by ArchiveX.

ArchiveX does not download, store, display or search raw stolen credential dumps. A positive password result means the password appeared in the Pwned Passwords corpus; it does not identify an account. Do not enter a password you still use.

## Requirements
- Node.js 20+
- Rust stable
- Tauri prerequisites for your operating system

## Run locally
~~~sh
npm install
npm run tauri dev
~~~

## Build locally
~~~sh
npm run tauri build
~~~

Windows produces an NSIS installer. Linux produces .deb and .AppImage packages, subject to the host's Tauri dependencies.

## Automated builds
GitHub Actions builds Windows and Linux packages on pushes to main, version tags (v*) and manual workflow dispatch. Download test builds from the Actions run's Artifacts section.

## Privacy and limitations
- Email checks send the entered email address to Have I Been Pwned.
- Password checks send only a five-character hash prefix to Pwned Passwords.
- Archive results depend on Internet Archive coverage.
- No result guarantees that an account or website has never been exposed.
- Use only for lawful research and accounts you are authorized to investigate.

## License
MIT. See LICENSE.
