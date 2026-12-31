# Deception: make the agent's thoroughness the tell

ARTEX's planner works from what its workers discover. It reads JavaScript bundles, source maps, API docs and anything else that looks like it might hold a path or a secret, then goes and tries what it found. A human visitor never does that. So anything you plant that is only reachable by enumeration is a high-signal tripwire.

Three pieces, in order of effort.

## 1. Decoy paths

Paths that nothing on the site links to and no application uses.

- `nginx-decoys.conf` serves four of them, logs hits to their own file, and answers slowly.
- Mention one or two inside a comment in a JavaScript bundle or a `robots.txt` Disallow line, so that only something reading those files finds them.
- The ES detection `Threat - Anti-ARTEX Decoy Path Requested - Rule` raises a notable on any hit.

**Change the paths.** The ones in this repo are public the moment you clone it. Edit `nginx-decoys.conf` and the `artex_decoy_hit` macro together.

## 2. Honeytokens

The decoy file `decoy-keys.json` holds credentials that look real and work nowhere. To make them useful:

- Replace the placeholder with a real canary credential you control: for example an IAM user with no permissions and a CloudTrail alert on any use of its access key, or an Entra app registration with no roles and an alert on any sign-in.
- Never use a credential with any actual access.
- Alert on *use* of the token, not just on the file being fetched. Use is the proof that what read it was acting on what it read.

## 3. Tarpit

`limit_rate` on the decoys makes each fetch slow. An agent running tasks in parallel still pays for every one. Keep it gentle: the goal is to waste the attacker's time, not to hang your own monitoring.

## What not to do

- Do not put decoys on paths a real integration could plausibly call.
- Do not hide real secrets among fake ones.
- Do not rely on this alone. It is one of five layers.
- Tell your pentesters and your vulnerability scanner owners, and add their sources to `artex_authorized_scanners.csv`.
