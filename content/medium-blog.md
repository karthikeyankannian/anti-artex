# The Attacker Is Now an Agent. Here Is What I Built in Splunk to Catch It.

## The problem

For twenty years the SOC has had one quiet advantage: attackers are people, and people are slow. They run a scan, read the output, go for coffee, come back, try the next thing. Our detection windows, our escalation paths and our "let us get everyone on a call" habits were all built around that pace.

ARTEX took that away.

ARTEX is an open-source penetration testing framework released in July 2026. You give it a goal in plain language. A planner agent breaks the goal into tasks, worker agents run real tools like nmap, nuclei and sqlmap, the results go into a knowledge graph, and the planner decides what to try next. No one is reading output or going for coffee.

By August it was being used in real intrusions. In November the FBI reported that some of them went from first targeting to privileged access in under three hours, and CISA followed with an alert naming ARTEX and four similar frameworks.

The part that should worry a SOC lead is this: none of the techniques are new. It is SQL injection, password spraying, Kerberoasting, web shells, leaked secrets. Things we already have detections for. What changed is that they now arrive chained together, in parallel, faster than our process can react.

## Where I started

This week I came across a LinkedIn post by Rajvardhan Patel, who had written a KQL hunt for Microsoft Sentinel that looks for published ARTEX indicators in web server and WAF logs. It ranks hits into five signals, from reported web shell file names down to weak user agents that need corroboration. It is a tidy piece of work, and he was honest about its limits.

I live in Splunk, so the obvious first step was to port it.

That part was quick. Then I kept reading, and the more I read from Microsoft, Sophos, Vectra and the FBI, the clearer it became that a string-matching query, however good, is the first thing that will stop working. Microsoft says outright that operators change source IPs and user agents to get past signatures. Vectra put it in one line that stuck with me: the indicators expire, the behaviour does not.

So the port became a starting point, not the answer.

## What a string match can and cannot tell you

Rajvardhan's post had three tips that I have kept at the top of everything I built:

- Start with the strong signals. Callback domains in URLs very often turn out to be ordinary Nuclei scanning.
- A 200 response does not prove the attack worked. Check what actually came back.
- User agents are easy to change. No results does not mean no ARTEX.

That third one is the important one. If your ARTEX coverage is a list of strings, a quiet dashboard tells you nothing.

## What I built

I ended up with five layers. I call it 5R, mostly so I can remember it.

**Reduce.** The agent chains whatever it can reach, so give it less. Inventory what faces the internet, pull admin consoles behind trusted networks, kill legacy authentication, rotate the secrets sitting in repositories. Nothing to install here. It is hygiene, and it matters more than anything below.

**Recognise.** This is the port. An Enterprise Security detection on the CIM Web data model. Signals 1 to 3 (reported file names, ARTEX user agents, fake canary paths and unsigned JWTs) raise a notable. Signals 4 and 5 only add risk, because on their own they are noise. If a reported web shell file name comes back with a 2xx, the notable goes to critical, since the file may really be on the server.

**Reason.** Hunts for what an agent cannot easily hide. One source asking for a hundred different URLs in a minute. A request rate that stays flat for ten minutes, which no human produces. A web server process spawning ten different shell commands in five minutes. One IP signing in to three service principals in an hour. And the one I would keep if I could keep only one: three or more detections across three or more ATT&CK tactics on the same object inside fifteen minutes. That one runs on the ES risk index, so it improves every time you add any other detection.

**Ruse.** An agent enumerates everything. A user does not. So I planted decoy paths that nothing links to, with a honeytoken inside, and a detection that fires on any request to them. Microsoft has reported that decoys and honeytokens reduced the attack traffic reaching real assets. It is cheap to set up and the signal is high.

**Respond.** If the attack takes under three hours, a containment decision that needs a meeting has already lost. So the repo has four pre-approved scenarios, following CISA: public-facing exploitation, identity compromise, API abuse, secret exposure. Each has a named owner and a first action that can be taken without asking anyone.

## What I have not done

I want to be straight about this. I do not have a captured ARTEX intrusion to test against. The regexes are tested against synthetic samples, and I checked that the Splunk version classifies every sample the same way the original KQL does. The behavioural hunts are written from public reporting and field names from the common add-ons. They will need tuning in your environment, and some of them will be noisy until you do.

Everything ships disabled for that reason.

## How it was solved

Not with a better signature. The answer turned out to be the unglamorous one: accept that the strings will change, and build the layers that do not care. Shrink what is exposed. Catch the defaults while they last. Detect tempo, breadth and chaining. Plant things only an enumerator touches. Decide your containment before you need it.

The attacker became an agent. The defence has to stop depending on the attacker being slow.

The repo is here: github.com/Karthikeyankannian/anti-artex

If you run it and something is wrong, tell me. That is the fastest way it gets better.

*Credit to Rajvardhan Patel for the original Sentinel hunt, and to ThreatDefence, Cyllex and Cypho for publishing the indicators it is built on.*
