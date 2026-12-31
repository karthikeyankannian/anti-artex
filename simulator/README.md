# Simulator

Two ways to prove the detections fire before you enable them. Neither one attacks anything.

| Script | What it does | What it tests |
|---|---|---|
| `generate_logs.py` | Writes synthetic web, process, file and sign-in events, and can post them to Splunk HEC | The SPL: detections, macros, hunts |
| `replay_http.py` | Sends harmless GET requests that look like ARTEX to a lab web server you own | The whole chain: real web log, forwarder, CIM mapping, ES notable |

## 1. Synthetic logs

1. Install `splunk/TA-artex-sim` on the search head (and the indexer or heavy forwarder that parses the data). It maps four `artex:sim:*` sourcetypes to the CIM Web, Endpoint and Authentication data models.
2. Create a test index, for example `artex_sim`, and add it to the CIM index macros (`cim_Web_indexes`, `cim_Endpoint_indexes`, `cim_Authentication_indexes`).
3. Create an HEC token that is allowed to write to that index.
4. Run:

```
export ARTEX_SIM_HEC_TOKEN=<your token>
python3 simulator/generate_logs.py --hec-url https://<splunk>:8088 --index artex_sim
```

Add `--insecure` for a lab HEC with a self-signed certificate. Without `--hec-url` the script only writes JSON files to `sim_out/`, which you can upload or monitor instead.

All events are stamped inside the last 25 minutes, so run the saved hunt over "Last 60 minutes" straight after. The scheduled detections look at a 15-minute window, so to see a notable either run the detection search by hand over the last hour or generate the events again just before its next run.

## 2. HTTP replay

```
python3 simulator/replay_http.py http://127.0.0.1:8080
```

The target must be a loopback or private address. Public addresses are refused. Only point it at a server you own or are authorised to test, and make sure that server's access log reaches Splunk and is CIM-mapped.

## What should fire

| Scenario | Source | Expected result |
|---|---|---|
| Reported file names, ARTEX user agents, canary path, unsigned JWT | 198.51.100.23 | Notable from `ARTEX Known Indicators in Web Requests`, severity **critical** (one file name returns 200) |
| Callback domain in URL, `norma/0.4` | 203.0.113.9 | Risk only from `ARTEX Low Confidence Web Indicators`. No notable |
| 150 distinct URLs, about 140 of them 404, in one minute | 198.51.100.23 | Risk from `Agentic Scanner Request Burst`; hunt 02a |
| One request per second for ten minutes | 198.51.100.77 | Hunt 02b |
| Tool user agent reading source maps and API docs | 198.51.100.23 | Hunt 02c |
| Request to `/internal-api/v0/keys.json` | 198.51.100.23 | Notable from `Anti-ARTEX Decoy Path Requested` |
| `w3wp.exe` running 12 different commands in five minutes | web01.lab.example | Hunt 03a |
| Three `.aspx` files created under `inetpub\wwwroot` | web01.lab.example | Hunt 03b |
| Five kinds of secret file read in under a minute | app02.lab.example | Hunt 03c |
| `artex-exec-wrap` process | app02.lab.example | Hunt 03d |
| 40 users failing sign-in from one source in a minute, then one success | 203.0.113.50 | Hunt 04e |
| Several of the above on 198.51.100.23 | - | Hunt 05e, once the detections are enabled and have written risk events |

The HTTP replay covers only the web rows.

Not simulated: the Entra ID hunts (04a to 04d), Kerberoasting (04g) and the network hunts (05a to 05d). Those need real add-on data or an attack lab such as Splunk Attack Range with Atomic Red Team.

## Cleaning up

Delete the test index, or let it age out. Remove `TA-artex-sim` when you are done. Do not leave simulated events in an index your analysts triage from.
