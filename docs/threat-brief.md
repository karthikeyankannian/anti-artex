# ARTEX threat brief

Compiled from public reporting as of 31 December 2026. Every claim below is attributed; links are in `sources.md`. Vendor figures are the vendors' own.

## What it is

- An open-source, multi-agent penetration testing framework written in Go (Sophos, Microsoft). Microsoft gives the original name as an "AI autonomous penetration testing system" with a Chinese-language interface.
- It is a framework, not malware. It directs LLM agents that run ordinary recon and exploitation tools and record what they find (Sophos CTU).
- It ships without a model. Any LLM can be plugged in, including uncensored ones, with a pool that fails over between providers and keys (Microsoft).

## How it works

Operator sets a goal → a planner reads a knowledge graph of assets and findings and issues "intents" → worker agents carry them out with a real shell and real tools → results go back into the graph → the plan is adjusted (Microsoft, Sophos).

Tools reported as built in or commonly added: nmap, curl, wget, Playwright with Chromium, sqlmap, hydra, nuclei, nikto, gobuster, ffuf, Metasploit, john, hashcat (Microsoft).

## Timeline

| Date | Event | Source |
|---|---|---|
| Jul 2026 | Released as open source on GitHub | Microsoft, Sophos |
| Aug 2026 | Earliest reported malicious use | FBI FLASH, via UnderDefense |
| Oct 2026 | Original repository removed; forks continue | Microsoft, UnderDefense |
| 13 Nov 2026 | FBI FLASH: some intrusions reach privileged access in under three hours | FBI |
| 24 Nov 2026 | UK NCSC guidance: none of the exploited weaknesses are new | UnderDefense |
| 25 Nov 2026 | Microsoft Threat Intelligence write-up with hunts and mitigations | Microsoft |
| 30 Nov 2026 | CISA alert naming ARTEX, Cairn, PentAGI, HexStrike and CyberStrikeAI | CISA |
| 5 Dec 2026 | FBI PSA with ARTEX fingerprints and about 102 IP addresses | FBI |

## What the attacks look like

**Before access** (FBI PSA): certificate-transparency and subdomain enumeration, DNS and service enumeration, API endpoint discovery, ADFS and authentication endpoint discovery, Playwright-driven login inspection, password spraying through proxy infrastructure.

**Getting in** (UnderDefense, Microsoft): SQL injection, SSRF, directory fuzzing, APIs with missing authentication, hard-coded admin passwords in JavaScript bundles, exposed or unrotated credentials, legacy authentication without phishing-resistant MFA, unpatched internet-facing systems.

**After access** (Microsoft, FBI): web shells with incrementing names, credentials added to OAuth apps, SSH keys, new accounts, Kerberoasting, DCSync, reads of secret files (`.env`, SSH keys, cloud credential files, kubeconfig, `web.config`), exfiltration to rotating webhook URLs. Sophos CTU found a conventional C2 backdoor alongside ARTEX on one operator's server, so expect human follow-up tooling too.

**Tempo** (Microsoft, Vectra): bursts of varied requests, the same technique retried, agents in parallel, two or three attack chains at once, and a fresh attempt down a new path after containment.

## Why string indicators are not enough

Microsoft says plainly that operators vary source IPs and user agents to get past signature blocking. Vectra's wording is that the indicators expire and the behaviour does not. The FBI adds that operators spoof user agents with words like "authorized" or "security-scan". Treat every string match as a lead to corroborate.

## What to collect before you hunt

An empty search result is meaningless without the logs behind it. At minimum:

- Web server, WAF, proxy and gateway access logs, CIM-mapped to the Web data model
- Entra ID sign-in logs **including service principal sign-ins**, audit logs, Graph activity logs
- Endpoint process and file-creation telemetry from web and database servers
- DNS and outbound proxy logs from servers
- Cloud control-plane audit logs

And ship them to a SIEM the compromised admin account cannot wipe.
