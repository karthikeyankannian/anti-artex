# Microsoft Sentinel

The web-indicator hunt in this repo started as a port of Rajvardhan Patel's KQL query for Microsoft Sentinel. It is his work, so it is linked here and not copied:

https://gist.github.com/rajvardhan7744/0c8cfd563ca405dac3c8ceee8e9a8d1f

It covers `W3CIISLog`, `CommonSecurityLog` and `AzureDiagnostics` (Application Gateway and Front Door, including WAF logs).

`tests/test_signals.py` checks that the Splunk regexes in this repo classify a set of sample requests the same way his KQL regexes do.

Microsoft Threat Intelligence also published Sentinel and Defender hunting queries in its 25 November 2026 write-up. See `docs/sources.md`.
