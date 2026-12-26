<div align="center">
  <img src="icons/128.png" alt="ROT4 IT Toolbox" width="96">
  <h1>ROT4 IT Toolbox</h1>
  <p>Website intelligence and passive security observations, directly in your browser.</p>
  <p>
    <a href="https://github.com/ROT4-Solutions/rot4-it-toolbox/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ROT4-Solutions/rot4-it-toolbox/actions/workflows/ci.yml/badge.svg"></a>
    <img alt="Version 1.0.0" src="https://img.shields.io/badge/version-1.0.0-0ea5a4">
    <img alt="Manifest V3" src="https://img.shields.io/badge/Chrome-Manifest%20V3-2563eb">
    <img alt="MIT License" src="https://img.shields.io/badge/license-MIT-blue">
  </p>
  <p><a href="#getting-started">Installation</a> · <a href="#features">Features</a> · <a href="SECURITY.md">Security</a> · <a href="PRIVACY.md">Privacy</a> · <a href="https://rot4.com.eg/">ROT4 Solutions</a></p>
</div>

## Overview
A lightweight, dependency-free Chrome extension for IT teams, web administrators, developers and security professionals. Open the toolbar popup to inspect the currently selected HTTP(S) website without granting permanent access to every page.

## Features
| Module | What it shows |
| --- | --- |
| Hosting | Public DNS addresses, approximate country/city, ASN and network organization |
| DNS | A, AAAA, NS, MX and TXT records for the exact hostname |
| Email security | SPF and DMARC publication indicators; DKIM selector required |
| Technology | Observed CMS and script indicators |
| Security | HTTP/HTTPS scheme, insecure form/script references and CSP meta tag |
| SEO | Title, description, headings, image alt indicators and links |
| Performance | Navigation timing and external script hostnames |
| Reporting | Local JSON export |

The English-language popup uses a single-open accordion with a dark navy and teal interface.

## Getting started
1. [Download the repository ZIP](https://github.com/ROT4-Solutions/rot4-it-toolbox/archive/refs/heads/main.zip) and extract it.
2. Open `chrome://extensions` in Chrome.
3. Enable **Developer mode**, click **Load unpacked**, and choose the extracted folder containing `manifest.json`.
4. Pin the extension, open a website, and click the toolbar icon.
5. Optional: click **Enable public lookup** to request public DNS/hosting information. Revoke permission with **Disable public lookup** when finished.

This is an unpacked developer installation, not a Chrome Web Store listing.

## Security and privacy
- Manifest V3, activeTab and scripting permissions only by default.
- Optional narrowly scoped HTTPS provider permissions; no all-sites permission.
- No background process, third-party runtime code, cookies, form values or persistent browsing history.
- Strict extension CSP; untrusted results rendered as text.
- Explicit consent for external lookups, bounded response sizes, timeouts, no redirects and private IP filtering.
- Public providers receive the hostname/IP and connecting IP; never enable lookups on confidential names. See [Privacy](PRIVACY.md).

## Architecture
```text
manifest.json       Permissions and extension CSP
popup.html / css    Accessible accordion interface
popup.mjs           UI state, consent and report export
inspect.mjs         Read-only page metadata inspection
model.mjs           Target validation and DNS / IP lookups
icons/              Local PNG extension icons
test/               Dependency-free automated tests
.github/workflows/  Continuous integration
```

## Development
Node.js 22+ (no npm install required).
```sh
node --test
node --check model.mjs
node --check inspect.mjs
node --check popup.mjs
```

## Limitations
Public DNS results need not match the browser connection. CDN/anycast can obscure origin hosting; geolocation is approximate. DNS/email indicators concern the exact hostname, not necessarily its parent domain. DKIM, TLS certificates and response headers are not assessed. No vulnerability certification. External provider quotas, accuracy and terms may change. Automated tests do not substitute for real Chrome installation testing.

## Contributing
Report reproducible non-security issues using the issue tracker. For potential vulnerabilities, follow [SECURITY.md](SECURITY.md). See [CONTRIBUTING.md](CONTRIBUTING.md).

## License
[MIT](LICENSE) © 2026 ROT4 Advanced Technology Solutions. ROT4 branding is not licensed as a trademark by the software license.
