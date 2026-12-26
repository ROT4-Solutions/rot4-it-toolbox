# Chrome Web Store submission notes

## Store listing
Name: ROT4 IT Toolbox
Category: Developer Tools
Language: English
Publisher: ROT4 Advanced Technology Solutions
Website: https://rot4.com.eg/
Privacy policy: https://github.com/ROT4-Solutions/rot4-it-toolbox/blob/main/PRIVACY.md

### Description
Website intelligence directly in Chrome. ROT4 IT Toolbox gives IT professionals and developers a concise overview of the active website, with hosting and DNS indicators, email record publication, technology detection, SEO and performance observations, and on-demand security headers. Export a local HTML or JSON report. Public DNS and IP lookup require explicit permission. No account, browsing history collection or third-party runtime scripts.

### Single purpose
Inspect the active website and summarize its publicly observable technical characteristics.

### Permission justifications
- activeTab: temporary access to the website the user explicitly selects.
- scripting: read limited DOM and navigation timing metadata and run an explicit origin-root HEAD header check.
- Optional dns.google origin: public DNS and requested DKIM selector queries.
- Optional ipinfo.io origin: approximate country, city, ASN and network organization for returned public IP addresses.

### Privacy disclosures
Review the dashboard's actual data-category and certification questions and answer accurately: website metadata is inspected locally; when enabled, public hostname and IP are transmitted to the named providers, which also see the connecting IP. No account, analytics, browsing-history collection or persistent report storage. Report export is user-directed. Do not claim that external providers do not log data. Verify their terms and quotas before distribution.

### Packaging
Run `node --test` first. Create a ZIP with manifest.json at the root containing manifest.json, popup.html, popup.css, popup.mjs, inspect.mjs, model.mjs, diagnostics.mjs and icons/. Do not include development files, private credentials or secrets.

Use icons/128.png for the store icon. Capture one to five real screenshots at 1280×800 or 640×400 after testing the unpacked extension in Chrome. Do not submit mock screenshots as actual functionality.

Developer dashboard: https://chrome.google.com/webstore/devconsole/
Publisher registration and review instructions: https://developer.chrome.com/docs/webstore/publish
