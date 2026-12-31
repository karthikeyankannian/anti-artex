# The 5R framework

A working model for defending against ARTEX and the other agentic offensive frameworks (Cairn, PentAGI, HexStrike, CyberStrikeAI). It assumes the attacker will rename every default string within a release or two, so four of the five layers do not depend on them.

## 1. Reduce

The agent chains whatever it can reach. Give it less.

- Inventory every internet-facing application, including partner portals, mobile backends and legacy services.
- Put cloud admin, backup and hypervisor consoles behind trusted networks or zero-trust access.
- Remove legacy authentication. Phishing-resistant MFA for admins.
- Scan repositories, CI/CD and container images for secrets and rotate what you find. Replace long-lived machine credentials with short-lived, task-scoped tokens.
- WAF in prevention mode, rate limits per account and per token.
- Do not return stack traces, database errors or framework versions to unauthenticated users. The planner reads them.

**In this repo:** nothing to install. This is hygiene. The checklist is in `response/playbooks.md`.

## 2. Recognise

Match the published default strings while they still work.

- Five ranked web signals. Signals 1 to 3 alert, 4 and 5 only add risk.
- Host artefacts, account names, console ports.

**In this repo:** `Threat - ARTEX Known Indicators in Web Requests - Rule`, `Threat - ARTEX Low Confidence Web Indicators - Rule`, `hunts/01`, `hunts/03` (03d), `ioc/`.

**Shelf life:** short. Expect this layer to go quiet without the threat going away.

## 3. Reason

Detect what an agent cannot easily hide: how it behaves.

| Behaviour | What to look for | Hunt |
|---|---|---|
| Breadth | One source, 100+ distinct URLs, many 4xx, in a minute | 02a |
| Flat tempo | A steady request rate for ten minutes | 02b |
| App discovery | Tool user agents reading JS bundles, source maps, API docs | 02c |
| Web shell activity | Web server process spawning shells in bursts; script files written to web folders | 03a, 03b |
| Secret sweep | 3+ kinds of credential file touched in ten minutes | 03c |
| Identity abuse | One IP across 3+ service principals; bad secret then success; credential add plus role assignment | 04a, 04b, 04c |
| MFA relay | Challenge from a scripted client, success minutes later | 04d |
| Chaining | 3+ detections across 3+ tactics on one object in 15 minutes | 05e |

**In this repo:** `Web - Agentic Scanner Request Burst - Rule`, `hunts/02` to `hunts/05`.

The chaining hunt (05e) is the one I would keep if I could keep only one. It runs on the ES risk index, so it gets better as you add any other detection.

## 4. Ruse

An agent enumerates everything. A user does not. Plant things only an enumerator will touch.

- Decoy paths that nothing links to.
- Honeytoken credentials inside decoy files, wired to alert on use.
- A slow response on decoys to burn the agent's time.

Microsoft reports that decoys, tarpits, fake success signals and honeytokens reduced attack traffic reaching real assets.

**In this repo:** `deception/`, `Threat - Anti-ARTEX Decoy Path Requested - Rule`.

## 5. Respond

If the attack takes under three hours, a containment decision that needs a meeting is already too late.

- Four pre-approved containment scenarios (CISA): public-facing exploitation, identity compromise, API authorisation abuse, secret exposure.
- A named primary and backup owner for each critical system, with leadership sign-off to act alone.
- Automate revocation and isolation. Review afterwards.

**In this repo:** `response/playbooks.md`.

## How the layers map to ES

| Layer | ES mechanism |
|---|---|
| Recognise | Notable for high-confidence strings, risk for the rest |
| Reason | Risk events from behavioural rules |
| Ruse | Notable on any decoy hit |
| All | Risk-based alerting plus hunt 05e to promote an object that trips several layers at once |
| Respond | Adaptive response or SOAR playbooks triggered from the notable |
