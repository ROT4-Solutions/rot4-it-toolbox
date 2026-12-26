# Security policy
## Supported version
2.0.0 (developer preview).

## Design
- Minimal activeTab and scripting permissions; optional fixed third-party HTTPS hosts.
- Manifest V3, restrictive extension CSP, no remote scripts, no eval, no HTML injection from page or API content.
- Validate external targets and public IPs, fixed request destinations, no redirects, cookies or referrers on lookups, bounded responses, request timeouts and cancellation.
- No collection of form values, authentication credentials or cookie values. Exports happen only on user request.
- All public lookup results and web content are untrusted; rendering uses textContent.
- Public lookups may reveal split-DNS names under public suffixes; do not enable for confidential websites.

- Explicit origin root HEAD request verifies the current origin, omits credentials/referrers, rejects redirects, and returns an allowlist of response headers.
- DKIM selector and DNS names validated; DNS and CDN classifications are observations.
- HTML reports escape all dynamic content and include a restrictive static CSP.

## Reporting
Contact ROT4 privately via https://rot4.com.eg/ with reproduction steps and impact. Avoid publishing exploit details or accessing third-party data without authorization. Do not include secrets. No guarantee of zero vulnerabilities or independent security certification is made.
