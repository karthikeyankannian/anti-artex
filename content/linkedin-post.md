# LinkedIn post

Hunting ARTEX in Splunk 🔎

ARTEX is the agentic attack framework the FBI and CISA warned about in November. No new techniques. The same SQL injection, password spraying and web shells we already know, chained by AI agents fast enough that some intrusions reached privileged access in under three hours.

Rajvardhan Patel shared a KQL hunt for Microsoft Sentinel this week. I ported it to Splunk, then kept going.

What is in the repo:

→ An Enterprise Security detection on the CIM Web data model. Strong signals (reported web shell names, ARTEX user agents, fake canary paths, unsigned JWTs) raise a notable. Weak ones only add risk.
→ 21 hunts across web, endpoint, identity and network that do not depend on ARTEX strings at all
→ Decoy paths and honeytokens, with a detection on any hit
→ Four pre-approved containment playbooks

Three things I would ask you to remember:

1. Callback domains in URLs are usually just Nuclei.
2. A 200 does not mean it worked. Check what came back.
3. User agents are easy to change. A quiet dashboard does not mean no ARTEX.

That last point is why most of the repo is about behaviour, deception and response, not strings.

It is experimental. The regexes are tested against synthetic samples, not a captured intrusion. Everything ships disabled. Please test and tune.

Thank you Rajvardhan Patel for the original hunt, and ThreatDefence, Cyllex and Cypho for publishing the indicators.

Repo: github.com/Karthikeyankannian/anti-artex
Write-up: [Medium link]

#Splunk #EnterpriseSecurity #ThreatHunting #DetectionEngineering #BlueTeam #AgenticAI
