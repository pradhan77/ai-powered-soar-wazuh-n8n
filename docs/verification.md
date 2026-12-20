# Verification record

## Observed on December 20, 2026

- Kali `docker`, `tailscaled`, `wazuh-agent` and `n8n-soar.service` were active. `n8n-soar.service` was enabled and its boot journal showed a successful startup.
- n8n returned a healthy response and listened on the Kali Tailscale address only.
- Ubuntu Wazuh VM was started manually. The manager's Tailscale peer was online and TCP ports 1514, 1515, 443 and 55000 were reachable from Kali.
- The existing n8n workflow was backed up privately, patched, imported, published and reloaded.
- Execution 65 was a labeled synthetic alert using rule 5763 and Kali's Tailscale IP. The webhook returned HTTP 200, the execution completed successfully, Gemini parsing and Gmail completed, and the Wazuh blocking nodes were skipped.

## Historical evidence (December 4)

The prior project transcript confirms detection of rules 5712 and 5763, delivery of incident emails, and successful Wazuh API-driven firewall enforcement. An earlier Gemini 503 interrupted detection and response. The fallback branch was subsequently configured, and the normal path was retested successfully with execution 64.

## Pending live verification

- Optionally repeat the LAN test from a separate physical lab device; the controlled disposable Docker source tested Kali’s actual LAN destination successfully.
- Google OAuth client secret rotation is deferred at the user’s request because the existing Gmail credential is working.
- Hotspot/network switching test remains deferred at the user's earlier request.

## Automated policy regression tests

Run `python tests/verify_workflow.py` from the workspace. The tests read the published workflow without modifying its database and verify publication, fallback wiring and fields, event policy, IPv4 validation and the protected-address exclusions. The policy expressions are evaluated with Node.js. All five tests passed on December 20.

## Additional live and isolated tests

- The manager, indexer, dashboard, Tailscale and SSH services were active. The manager reported agent 001 as Active, confirmed rule IDs 5712 and 5763 in its integration configuration, and successfully contacted n8n over Tailscale.
- The Ubuntu firewall's broad incoming rules for TCP 1514, 1515 and 55000 were removed and replaced with rules for Kali's Tailscale interface/address. All three ports remained reachable over the tailnet; the same ports were unreachable over LAN. TCP 443 remained reachable on both paths.
- Two separate ephemeral, network-isolated n8n containers successfully exercised a simulated provider failure and an invalid Gemini output. Both reached the actual fallback node, the Wazuh rule policy, and mocked email and response branches.
- Execution 66 was triggered by controlled failed SSH authentication on Kali's own Tailscale address. The Ubuntu manager generated rule 5763 at 09:10:05 UTC; n8n completed at 09:10:12 UTC, succeeded in Gemini analysis and Gmail submission, and correctly skipped firewall response for the protected source.

- Execution 67 unexpectedly ran the previous published workflow version; agent logs showed the stock firewall action used for the reserved test address. Execution 68 ran the intended timed-response version, completed both Gmail notifications, and Kali journal logged `soar-firewall-drop add 203.0.113.253 expiry=10m`. Draft, active and runtime published versions were synchronized and verified afterward.

- Prepared an inactive, sanitized 14-node workflow template and a portable example Wazuh integration for reproducing the lab. No live credential bindings were included.
- All ten automated checks passed, including two mocked tests for the portable manager integration.

- The user verified the kernel nftables `blocked_v4` set contained `203.0.113.253 expires 9m21s844ms` with `timeout 10m`; the two previous stock firewall test rules for `203.0.113.254` were removed without errors.

## Additional security audit

- Kali address was verified as 192.168.1.67 and all SOAR services were active.
- The user confirmed the `blocked_v4` set was empty after expiry of the original reserved test address. No manual removal of that timed entry was necessary.
- Execution 69 returned HTTP 401 for an invalid webhook token and executed only the rejection branch. Execution 70 returned HTTP 202 for an authenticated alert, completed Gemini and Gmail processing, and correctly skipped blocking a Tailscale source.
- A network-isolated n8n test forced Wazuh authentication failure and reached the mocked response failure notification. Both HTTP Request nodes retry transient failures, and a rejected response also routes to a dedicated notification.
- A temporary Docker test network used source 172.30.254.10 and targeted Kali's actual LAN address, 192.168.1.67. TCP 22 was reachable initially. Wazuh generated rule 5763, and execution 71 succeeded with Gemini, the firewall response and both Gmail nodes. Agent logs confirmed the source was blocked for ten minutes, and subsequent SSH connections and a final TCP probe timed out. The temporary network and container were removed.
- A private lab CA and a server certificate with the manager's Tailscale IP and localhost SANs were generated on Ubuntu. The CA private key and backup certificates remain root-only on the manager. n8n trusts the public CA through `NODE_EXTRA_CA_CERTS`; both Wazuh API nodes verify the server certificate. OpenSSL and Node.js verified the chain and identity. Execution 72 completed the strict TLS response and both notifications, and the agent logged the timed block for the reserved documentation address. The manager, indexer, dashboard and agent remained active.

- Approved IPv6 extension preserved the existing IPv4 table and added a separate kernel timeout set. Execution 73 used reserved IPv6 source `2001:db8::253`, succeeded through strict-TLS Wazuh API and both notifications, and agent logs confirmed its ten-minute block. Execution 74 notified on a protected Tailscale IPv6 source without invoking the blocking API. Twenty-three policy fixtures agreed across JavaScript and Python validation.
