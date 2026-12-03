# Phishing URL triage: dfqsn.com

An unsolicited WhatsApp message delivered a link to `dfqsn.com`. WHOIS, DNS, urlscan and VirusTotal, plus a look in an isolated VM over VPN, confirm a newly registered, Cloudflare-fronted credential-harvesting page posing as a Lidl "Christmas gift card" offer (check the evidence). The same kit swaps brand and language per visitor, so public urlscan scans show it as Sam's Club in German, English, Hebrew and Danish, which is already suspect. The verdict is easy, so I don't actually have to dig that deep, but since I have some free time, let's check it out. The useful output is a blockable IOC set, detection rules that catch the wider campaign after the front domain rotates, and a takedown path. Even so, the AI-slopped banner posted on an official commercial website is one of the first hints you should notice that it might be phishing.

| | |
|---|---|
| Analyst | del-usi0x |
| Timestamp | 2026-11-22 15:50 UTC |
| Classification | Phishing, credential harvesting |
| Delivery | Unsolicited WhatsApp message |
| Copied Brand | Lidl, and Sam's Club on urlscan |
| ATT&CK | T1598, T1583.001, T1583.006, T1608.005, T1566.003, T1204.001, T1036, T1027 |
| Disposition | Block and report for takedown |

Indicators in the text are defanged with `hxxps` and `[.]`. The values in `iocs/` and `detections/` are not, so they load into a SIEM or TIP and match without editing. Treat those as live: do not open or resolve them outside an isolated environment.

## Contents

| Path | Content |
|---|---|
| `README.md` | This report |
| `iocs/iocs.csv` | Every indicator, one row each, with an action of `block`, `hunt` or `context_only` |
| `iocs/iocs.stix2.json` | STIX 2.1 bundle of the blockable indicators and their ATT&CK techniques, for MISP or OpenCTI |
| `detections/sigma/` | The three Sigma rules from section 7 |
| `evidence/lidl-lure-fullpage.png` | Full-page screenshot of the Lidl lure, metadata stripped |

## 1. Summary

An unsolicited WhatsApp link went to `dfqsn[.]com`, a newly registered domain serving a credential-harvesting page behind Cloudflare, registered through a Hong Kong registrar that turns up often in phishing. The lure runs a fake four-question survey, fake testimonials and social share buttons, and the kit serves a different brand and language to each visitor. No credentials were entered, nothing was downloaded, and the analysis host was not touched.

Triage took about 15 minutes, enough for the verdict and the block decision. The infrastructure analysis, IOC set and detection rules below were done afterwards. Recommendation: block and report for takedown.

## 2. Indicators

| Type | Value | Note |
|---|---|---|
| URL | `hxxps://dfqsn[.]com/iffwE5WzC7D/fB1iLjlSyijqMv7duIZv5826c8` | Lure landing page |
| Domain | `dfqsn[.]com` | NRD, created 2026-09-27 |
| URL | `hxxps://dfqsn[.]com/static/js/v3/14/app[.]js` | Vue.js SPA, 166 KB, holds the lure and exfil logic |
| URL | `cdn[.]jsdelivr[.]me/static/js/xmas[.]js` | External kit loader, 58 KB |
| Domain | `cdn[.]jsdelivr[.]me` | Typosquat of `cdn.jsdelivr.net`, serves the loader |
| Domain | `cdnwix[.]com` | Fake "Wix" CDN hosting the brand image |
| Domain | `img[.]tanmi[.]net` | Tracking gif |
| Domain | `app[.]clickpoint[.]top` | Telemetry beacon at `/hm.gif` |
| Pattern | path `hzcw…`, param `?ptf=ms` | Campaign fragments, hunt only |
| IP | `188[.]114[.]97[.]8`, `188[.]114[.]96[.]8` | Cloudflare edge, not the origin. Do not block |
| Name servers | `chuck[.]ns[.]cloudflare[.]com`, `lucy[.]ns[.]cloudflare[.]com` | Cloudflare shared. Do not block |
| Registrar / abuse | West263 International Limited, `abuse@hkdns[.]hk`, `abuse.cloudflare[.]com` | For takedown |

The machine-readable copies carry the second kit bundle `/static/js/utils/tools.v2.js` on the lure origin, the two extra edge IPs seen on urlscan, and the legitimate services the kit abuses.

What not to block: the Cloudflare edge IPs and name servers are shared by a huge number of unrelated sites, so blocking them causes false positives and does not stop the campaign. They stay `context_only`, alongside the services the kit only imitates or abuses: `cdn.jsdelivr.net`, `hm.baidu.com`, `t.me` and `wa.me`.

## 3. Target scanned flow

```mermaid
flowchart TD
    A["Unsolicited WhatsApp message with link to dfqsn[.]com"] --> B["Thin 1,469-byte JS loader, server: cloudflare"]
    B --> C["Loader imports kit from typosquat cdn.jsdelivr[.]me/static/js/xmas.js"]
    C --> D["Vue.js SPA renders geo/brand-localized lure (Lidl RO: 2,000 lei gift card)"]
    D --> E["4-question survey funnel - engagement before harvest"]
    E --> F["Fabricated social proof - fake testimonials and 10/186 comment count"]
    F --> G["Data-collection step - exfil POST assembled at runtime"]
    D --> H["Share prompts (Facebook/Instagram/TikTok/YouTube, t.me + wa.me) - self-propagation"]
    G --> I["Telemetry beacon to app.clickpoint[.]top/hm.gif"]
```

## 4. Analysis

Everything here is passive. The work ran in a Kali VM through a VPN, with a snapshot taken first and reverted after. Also, before opening the link, check passive scanners like VirusTotal or Cookiebot. They are very useful, but not in this case, because most phishing sites have similar JS functions for data collection. If you are just starting out with these domains, you will find this out by yourself.

**Domain and registrar.** WHOIS gives a creation date of 2026-09-27 and an expiry of 2027-09-27, the minimum one-year term. Legitimate brands run multi-year domains. The registrar is West263 International Limited over `whois.hkdns.hk`, a low-cost Hong Kong registrar seen often in phishing and smishing, with the registrant privacy-redacted behind an implausible "Texas, US" province.

**Hosting.** The domain resolves to Cloudflare edge IPs in `188.114.96.0/22` with Cloudflare name servers, and DNSSEC is unsigned. Cloudflare gives the attacker free TLS, a hidden origin and some takedown resistance.

**The page.** The fetched HTML is only 1,469 bytes, which was literally visible on the site, a thin loader rather than the real page. The content and the credential logic load client-side from `app.js` and `tools.v2.js` plus an external module, which defeats naive source inspection and some crawlers. There is no `<form action>` in the static HTML.

**Scope, from urlscan.** Nine public urlscan submissions show the same kit as Sam's Club with a Christmas prize lure, localized to German, English, Hebrew and Danish across rotating paths. This is a templated international campaign, not one targeted link. urlscan confirms the Cloudflare fronting, the roughly 53-day domain age and a TLS certificate issued 2026-09-28.

**The lure.** The Lidl variant uses prize bait, a four-question quiz leading to a data-collection step, a fake comment section with scripted testimonials, prominent social share buttons, and a spoofed "© 2026 Lidl Inc." footer.

![Full-page capture of the Lidl lure](evidence/lidl-lure-fullpage.png)

## 5. Infrastructure pivoting

The point is to move from one link to the wider campaign and the attacker's real collection point. Capture the source without running it and look for where credentials go:

```bash
curl -sSIL --max-time 15 "<URL>"
curl -s --max-time 15 "<URL>" -o page.html
grep -Eio 'action="[^"]+"|https?://[^"'\'' ]+|@[A-Za-z0-9_]+bot|[A-Za-z0-9_]+\.php' page.html
```

The credential POST is built at runtime inside the js bundles with `fetch(r.href, …)`, so no literal exfil URL appears in the source. The loader pulls its kit from `cdn[.]jsdelivr[.]me/static/js/xmas.js`, a typosquat of `cdn.jsdelivr.net` that masquerades as a trusted CDN. Other attacker-hosted assets are `cdnwix[.]com` for the brand image and `img[.]tanmi[.]net` for a tracking gif. Collection runs through a beacon to `app[.]clickpoint[.]top/hm.gif` that mimics Baidu's `hm.gif`. The Baidu analytics, the Hong Kong registrar and the `.top`/`.me` hosts point softly toward a Chinese-origin kit.

The literal exfil endpoint could not be recovered. The POST fires only on form submission, which a passive sandbox NEVER does, and the target is assembled at runtime, so pinning it down would need authenticated dynamic analysis in a malware sandbox. That is outside passive triage.

Pivots scoped but not run: passive DNS for an origin IP that resolved before Cloudflare, Certificate Transparency for sibling domains, and favicon or content correlation on Censys or Shodan to find the origin.

## 6. MITRE ATT&CK

| Tactic | Technique | ID |
|---|---|---|
| Reconnaissance | Phishing for Information | T1598 |
| Resource Development | Acquire Infrastructure: Domains | T1583.001 |
| Resource Development | Acquire Infrastructure: Web Services | T1583.006 |
| Resource Development | Stage Capabilities: Link Target | T1608.005 |
| Initial Access | Phishing: Spearphishing via Service | T1566.003 |
| Execution | User Execution: Malicious Link | T1204.001 |
| Defense Evasion | Masquerading, typosquat CDN | T1036 |
| Defense Evasion | Obfuscated, runtime-built exfil URL | T1027 |

## 7. Detection rules

Match values in the rules are left live so they deploy as is. The same files are in [`detections/sigma/`](detections/sigma/). The front-domain rules catch this one lure; the campaign rule catches the shared hosts the kit keeps after it rotates the front domain.

### 7.1 Proxy access to the front domain

```yaml
title: HTTP Access to Phishing Domain dfqsn.com (NRD, Cloudflare-fronted)
id: 9023d14e-c818-43cf-97e3-2fed138b1d14
status: experimental
description: >
  Detects HTTP(S) access to dfqsn.com, a newly registered, Cloudflare-fronted
  credential-harvesting domain delivering a Lidl/Sam's Club gift-card phishing lure.
references:
  - phishing-triage-dfqsn/README.md (triage report in this repository, sections 2 and 7)
author: del-usi0x
date: 2026-11-22
tags:
  - attack.initial_access
  - attack.t1566.003
logsource:
  category: proxy
detection:
  selection:
    cs-host|endswith: 'dfqsn.com'
  condition: selection
falsepositives:
  - Unlikely; the domain has no legitimate business use
level: high
```

### 7.2 DNS query, Sysmon Event ID 22

```yaml
title: DNS Query for Phishing Domain dfqsn.com
id: 80cf9e55-f30a-4a77-87f6-2aed6000ff8c
status: experimental
description: >
  Detects DNS resolution of dfqsn.com (Sysmon Event ID 22). Catches endpoints that
  reached the lure even when proxy logs are unavailable.
references:
  - phishing-triage-dfqsn/README.md (triage report in this repository, sections 2 and 7)
author: del-usi0x
date: 2026-11-22
tags:
  - attack.initial_access
  - attack.t1566.003
logsource:
  product: windows
  category: dns_query
detection:
  selection:
    QueryName|endswith: 'dfqsn.com'
  condition: selection
falsepositives:
  - Unlikely; the domain has no legitimate business use
level: high
```

### 7.3 Campaign infrastructure, survives front-domain rotation

```yaml
title: Phishing Kit Infrastructure - Typosquat CDN and Beacon (jsdelivr.me / clickpoint.top)
id: 72e32841-25c1-4af1-a9e1-63df23cce5c1
status: experimental
description: >
  Campaign-level detection for shared infrastructure behind the dfqsn.com Lidl/Sam's Club
  gift-card phishing kit. These hosts persist as the kit rotates its front domains.
references:
  - phishing-triage-dfqsn/README.md (triage report in this repository, sections 2 and 7)
author: del-usi0x
date: 2026-11-22
tags:
  - attack.resource_development
  - attack.t1608.005
  - attack.defense_evasion
  - attack.t1036
logsource:
  product: windows
  category: dns_query
detection:
  campaign_infra:
    QueryName|endswith:
      - 'cdn.jsdelivr.me'
      - 'app.clickpoint.top'
      - 'cdnwix.com'
      - 'img.tanmi.net'
  condition: campaign_infra
falsepositives:
  - Unlikely; the matched hosts are campaign infrastructure. The typosquat 'cdn.jsdelivr.me' does not match the legitimate 'cdn.jsdelivr.net'.
level: high
```

## 8. Impact

I guess there is no impact (at least for me). No credentials submitted, nothing downloaded, no code run, host not compromised. The analysis ran through a VPN in an isolated VM with a snapshot that was reverted, so no personal data was exposed.

## 9. Containment and reporting

Block `dfqsn[.]com`, and the exfil endpoint once known, at the mail gateway, web proxy, DNS filter and EDR, and deploy the Sigma rules. This is not necessary for research purposes, especially for such cases. Hand off to IR to sweep logs for prior access and reset any submitted credentials, and to threat intel to track the kit. Notify the impersonated brand if possible.

Takedown status as of 2026-11-22: reported to Cloudflare abuse (phishing, brand Lidl). Reports to Google Safe Browsing, the registrar at `abuse@hkdns[.]hk`, and PhishTank/URLhaus are pending.

## 10. Using the IOCs

Pull the blocklist:

```powershell
Import-Csv iocs/iocs.csv | Where-Object action -eq 'block' | Select-Object -ExpandProperty value
```

Load `iocs/iocs.stix2.json` into MISP (Import from STIX 2.x) or OpenCTI. Keep the `context_only` rows out of any blocking or alerting list.

Deploy the rules with sigma-cli:

```bash
pip install sigma-cli pysigma-validators-sigmahq pysigma-backend-splunk pysigma-pipeline-sysmon
sigma check detections/sigma/
sigma convert -t splunk -p sysmon -p splunk_windows \
  detections/sigma/dns_query_win_phishing_dfqsn_domain.yml \
  detections/sigma/dns_query_win_phishing_kit_campaign_infra.yml
```

The proxy rule uses raw Sigma field names; map `cs-host` to your proxy's host field.

## 11. Appendix: raw evidence

```text
Domain Name: DFQSN.COM
Creation Date: 2026-09-27T11:23:14Z
Registry Expiry Date: 2027-09-27T11:23:14Z
Registrar: West263 International Limited
Registrar IANA ID: 1915
Registrar Abuse Contact Email: abuse@hkdns.hk
Name Server: CHUCK.NS.CLOUDFLARE.COM
Name Server: LUCY.NS.CLOUDFLARE.COM
DNSSEC: unsigned

$ dig dfqsn.com A +short
188.114.97.8
188.114.96.8
```

## References

- MITRE ATT&CK T1566.003: <https://attack.mitre.org/techniques/T1566/003/>
- MITRE ATT&CK T1036: <https://attack.mitre.org/techniques/T1036/>
- MITRE ATT&CK T1598: <https://attack.mitre.org/techniques/T1598/>
- MITRE ATT&CK T1608.005: <https://attack.mitre.org/techniques/T1608/005/>
- Sigma: <https://github.com/SigmaHQ/sigma>
- CERT-RO / DNSC: <https://www.dnsc.ro/>

## License

[CC BY 4.0](LICENSE)
