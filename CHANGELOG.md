# Changelog

All notable changes to Sharingan will be documented here.

---

## [1.0.0] — 2025-03-10

### Initial Release

**30 detection vectors** researched from OWASP, PortSwigger, HackerOne, Snyk CVE database, Intigriti 2024 challenges, Cure53, HackTricks, and PayloadsAllTheThings.

#### Vectors Added
- Reflected XSS with 6-context detection (HTML/Attr/JS/CSS/URL/Template)
- Path-based XSS
- Stored XSS via HTML forms (GET + POST)
- JSON API / REST / GraphQL body XSS
- DOM static taint analysis (14 sources → 15 critical sinks)
- DOM fragment / query string injection
- Blind XSS with local OAST HTTP listener
- Second-order XSS (store → delayed render)
- Header-based XSS (16 headers)
- Cookie value reflection XSS
- Web cache poisoning → XSS
- JSONP callback injection
- XSSI (Cross-Site Script Inclusion) detection
- Open redirect → javascript: URI (32 param names)
- SVG / file upload XSS
- Server-side XSS → PDF generator injection
- Markdown / rich text XSS (Snyk CVE-2024-21535)
- postMessage wildcard origin XSS
- Prototype pollution → DOM XSS gadget chains
- DOM clobbering → global variable override
- Mutation XSS (mXSS) / DOMPurify bypass
- Client-side template injection (AngularJS, Vue, Handlebars)
- Framework risk detection (Angular/Vue/React/jQuery/Handlebars)
- WAF detection + adaptive evasion
- Encoding bypass (URL/HTML/Unicode/base64/UTF-7)
- CSP deep audit (9 checks)
- Security header audit (9 headers)
- Dangling markup injection
- Self-XSS + escalation analysis
- iframe/srcdoc/object/embed XSS injection

#### Payload Arsenal
- 329 payloads across 27 categories
- 41 reflected XSS vectors
- 42 filter bypass variants
- 18 encoding bypass variants
- 16 WAF evasion payloads

#### Features
- Context-aware payload selection per injection point
- Auto WAF detection + evasion mode
- OAST blind XSS listener (built-in HTTP server)
- Site crawler with configurable depth
- Threaded scanning (configurable workers)
- Three report formats: HTML (dark theme), JSON, TXT
- Authenticated scanning (cookies + custom headers)
