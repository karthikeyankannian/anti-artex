# Response playbooks

Reported ARTEX intrusions have reached privileged access in under three hours. The decisions below need to be made, signed off and rehearsed before the alert, not during it.

## Before anything happens

- [ ] Name a primary and a backup owner for every critical system who can isolate it without calling a meeting.
- [ ] Get leadership sign-off, in writing, for the four containment scenarios below.
- [ ] Confirm the SIEM is separate and tamper-protected, so an attacker with admin rights cannot erase the trail.
- [ ] Confirm these logs are arriving: web/WAF, Entra sign-in (including service principals) and audit, endpoint process and file telemetry on web and database servers, server DNS and proxy.
- [ ] Add approved pentest and scanner sources to `artex_authorized_scanners.csv`.

## Scenario A - Public-facing application exploited

**Triggers:** `ARTEX Known Indicators in Web Requests` with signal 1 and 2xx; hunt 03a or 03b on a web server.

1. Block the path at the WAF. If the host is confirmed compromised, take the app offline or isolate the host.
2. Find the file: search the web root for the matched name and for script files created in the same window (hunt 03b).
3. Check what the server sent back for the matched requests. A 200 with the app's normal error page is not a web shell.
4. Review everything the web server process spawned (hunt 03a) and every secret file it could read (hunt 03c). Assume those secrets are gone and go to Scenario D.
5. Preserve the web shell, the access logs and a memory image before cleaning.

## Scenario B - Identity compromised

**Triggers:** hunts 04a to 04e; a password spray followed by a success; an app assigning itself a privileged role.

1. Disable the account or service principal.
2. Revoke sessions and refresh tokens.
3. Remove credentials that were added to OAuth applications. Disable a compromised enterprise app rather than deleting it, so the evidence stays.
4. Review role assignments, consent grants, new owners, new devices and conditional access changes made by that identity.
5. Look for the same source IP and user agent against other identities.

## Scenario C - API authorisation abuse

**Triggers:** sequential record lookups; an API far above its normal volume; hunt 02a against an API host.

1. Revoke the tokens involved.
2. Apply a strict rate limit per account and per token. If that is not enough, disable the endpoint.
3. Work out which records were returned. That is your disclosure scope.
4. Fix the authorisation check on the server side before re-enabling.

## Scenario D - Secret exposed

**Triggers:** hunt 03c; a decoy honeytoken used; a secret found in a repository, CI/CD log or Terraform state.

1. Rotate the key.
2. Revoke anything that was granted using it.
3. Search for where it was used, and from where, since the earliest possible exposure.
4. Find how it leaked and close that.

## Active incident - order of work

1. Call your IR provider, insurer and legal. Start the notification clocks that apply to you.
2. Isolate affected systems using the pre-approved owners. Do not wait for evidence exports.
3. Export identity, cloud audit and SIEM data in parallel with containment.
4. Revoke sessions, tokens and newly added OAuth secrets.
5. Rotate exposed secrets. Hunt for persistence: web shells, new SSH keys, new accounts, added app credentials.
6. Expect a second attempt down a different path. Microsoft reports renewed attempts after containment. Keep hunt 05e running against the affected identities and hosts for at least two weeks.
7. Review activity back to the start of the incident, and earlier for failed attempts.

## Automating it

Wire these to the notable through adaptive response or SOAR. Start each one in "ask an analyst to approve" mode and move to automatic once you trust it.

| Action | Trigger | Reversible |
|---|---|---|
| Add source IP to WAF block list for 24h | Signal 1 or 2 notable; decoy notable | Yes |
| Disable user and revoke sessions | Scenario B confirmed | Yes |
| Isolate host via EDR | Signal 1 with 2xx plus hunt 03a on the same host | Yes |
| Disable enterprise app | Credential add plus role assignment (04c) | Yes |
| Rotate secret | Honeytoken use; secret sweep on a host | No - plan for it |

Source IP blocking is weak on its own. The FBI advises vetting IPs first because cloud addresses get reassigned, and operators rotate them anyway. Use it to buy minutes, not as the fix.

## This week's hardening checklist

1. Inventory internet-facing applications, including partner portals and legacy services.
2. Move cloud admin, backup and hypervisor consoles behind trusted networks.
3. Remove legacy authentication; require phishing-resistant MFA.
4. Review what each service principal and appliance can reach and remove what it does not need.
5. Scan repositories, CI/CD and container images for secrets; rotate what you find.
6. Replace long-lived machine credentials with short-lived tokens.
7. Alert when anything other than the deploy pipeline reads Terraform state or key material.
8. Rate-limit per account and per token; alert on sequential record lookups.
9. Patch internet-facing systems, highest risk first.
10. Stop returning stack traces and version banners to unauthenticated users.
