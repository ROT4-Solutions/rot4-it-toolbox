# Privacy notice

ROT4 IT Toolbox inspects the active HTTP(S) tab only after the user opens the extension. The extension reads limited metadata such as the hostname, page title, markup indicators and performance timings. It does not read cookie values, credentials, form field values, or full page text. No extension analytics, accounts or persistent browsing history are implemented.

Public lookup is optional. When enabled, the exact hostname is sent to Google Public DNS and up to one public IPv4 and IPv6 address per lookup to IPinfo. Providers can see the network address of the connecting user and may retain data under their respective policies. Do not enable lookups on confidential hostnames, including internal names that use a public DNS suffix. Private IPs and known internal hostname suffixes are rejected. Provider permissions persist until revoked using the extension or browser UI.

An optional manual security-header check sends a credential-free HEAD request to the active website origin root (no URL path, query, cookies, redirect or response body is collected). DKIM lookup sends the selected selector together with the hostname to Google Public DNS only when requested. The extension does not access TLS certificate details or cookie attributes.

Local JSON and HTML exports may include page metadata, public records and timestamps. Handle these as potentially sensitive. No export happens without user action.

Provider information: https://developers.google.com/speed/public-dns/docs/doh and https://ipinfo.io/privacy-policy.

For questions, contact ROT4 at https://rot4.com.eg/.
