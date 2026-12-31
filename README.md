# anti-artex

Hunting, detection, deception and response content for the ARTEX agentic attack framework, built for Splunk Enterprise Security.

ARTEX is an open-source, AI-driven penetration testing framework that attackers picked up within weeks of its release in July 2026. It does not bring new techniques. It chains old ones (recon, web exploitation, credential attacks, lateral movement) faster than a human operator can, and the FBI has reported intrusions going from first targeting to privileged access in under three hours.

This repo is my attempt to put everything a Splunk SOC needs for it in one place.

> **Status: experimental.** The searches were written from public reporting. The regexes are tested against synthetic samples (`tests/`) and `simulator/` lets you check the detections against synthetic events in your own Splunk. Nothing here has been validated against a captured ARTEX intrusion. Test and tune before you enable anything.

## What is in here

| Folder | What it gives you |
|---|---|
| `splunk/DA-ESS-anti-artex/` | Installable ES content app: 4 detections, 1 saved hunt, macros, allowlist lookup |
| `hunts/` | 21 standalone SPL hunts across web, endpoint, identity, cloud and network |
| `deception/` | Decoy paths and honeytoken setup that turn the agent's own enumeration against it |
| `response/` | Pre-approved containment playbooks and an active-incident order of work |
| `ioc/` | Published indicators as a CSV, with confidence and source |
| `docs/` | Threat brief, the 5R framework, sources |
| `sentinel/` | Pointer to the original KQL hunt this started from |
| `simulator/` | Synthetic log generator and a harmless HTTP replay, to prove the detections fire before you enable them |
| `splunk/TA-artex-sim/` | Test-only add-on that maps the simulator's events to CIM |
| `tests/` | Regex equivalence test between the KQL original and the SPL port |

## The 5R framework

Indicators for ARTEX are default strings. Operators change them. So string matching is layer two of five, not the whole defence.

1. **Reduce** what is exposed, so the agent has less to chain.
2. **Recognise** the published strings while they still work.
3. **Reason** about behaviour: tempo, breadth, chaining, retries.
4. **Ruse**: decoys and honeytokens that an enumerating agent will touch and a real user never will.
5. **Respond** at machine speed, with containment decisions made before the incident.

Details in [`docs/framework.md`](docs/framework.md).

## The ES detections

| Detection | Output | Why |
|---|---|---|
| ARTEX Known Indicators in Web Requests | Notable + risk 80 | Signals 1 to 3: reported file names, ARTEX user agents, canary paths and unsigned JWTs |
| ARTEX Low Confidence Web Indicators | Risk 20 only | Signals 4 and 5: callback domains and weak user agents. Mostly Nuclei noise on their own |
| Agentic Scanner Request Burst | Risk 40 only | 100+ distinct URLs and 50+ client errors from one source in a minute |
| Anti-ARTEX Decoy Path Requested | Notable + risk 60 | Any request to a decoy path |

Severity on the first one is set per result: **critical** when a signal 1 file name returned 2xx, **high** for other signal 1 or 2 hits, **medium** for signal 3 alone.

All four ship disabled.

## Install

1. Copy `splunk/DA-ESS-anti-artex` to `$SPLUNK_HOME/etc/apps/` on the ES search head and restart (or deploy through your usual pipeline).
2. Make sure the CIM **Web** data model has your IIS, WAF, proxy and gateway logs. If it is accelerated, set the `artex_summariesonly` macro to `summariesonly=true`.
3. Replace the example row in `lookups/artex_authorized_scanners.csv` with your approved pentest and scanner sources (CIDR supported).
4. Optional but recommended: follow `simulator/README.md` to send synthetic events and confirm the searches return what the table there says.
5. Run the saved search `ARTEX - Hunt - Known Indicators in Web Requests (30d)` and look at what comes back.
6. Enable the detections one at a time from Content Management.

## Three things to keep in mind

- Start with signals 1 to 3. Signal 4 often turns out to be ordinary Nuclei scanning.
- A 200 response does not prove an attack worked. Check what came back.
- User agents are easy to change, so no results does not mean no ARTEX.

## Credit

The web-indicator logic is a Splunk port of [Rajvardhan Patel's Microsoft Sentinel hunt](https://gist.github.com/rajvardhan7744/0c8cfd563ca405dac3c8ceee8e9a8d1f). The indicators come from public research by ThreatDefence, Cyllex and Cypho. Behavioural hunts follow ideas published by Microsoft Threat Intelligence, the FBI, CISA, Sophos, Vectra and UnderDefense. Full list in [`docs/sources.md`](docs/sources.md).

## Licence

MIT. See `LICENSE`.
