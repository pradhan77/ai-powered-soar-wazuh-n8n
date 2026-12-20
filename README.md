# AI-assisted SOAR for SSH brute-force detection

A cybersecurity lab integrating Wazuh, n8n, Google Gemini, Gmail and Tailscale. The Kali Linux host runs the Wazuh agent and n8n; an Ubuntu VirtualBox VM runs the Wazuh manager.

## Architecture

```mermaid
flowchart LR
  SSH[SSH authentication logs] --> A[Wazuh agent on Kali]
  A -->|Tailscale| M[Wazuh manager on Ubuntu]
  M -->|Authenticated JSON webhook| N[n8n]
  N --> G[Gemini threat analysis]
  G -->|Success| P[Parse analysis]
  G -->|Failure| F[Fallback analysis]
  P --> R[Wazuh rule policy]
  F --> R
  R --> E[Gmail incident alert]
  R --> I{Eligible source IPv4}
  I -->|Yes| W[Wazuh API timed active response]
  W --> B[Agent nftables timeout set]
  W --> C[Gmail response confirmation]
```

## Deployment

| Component | Location |
| --- | --- |
| n8n | Kali Docker Compose, port 5678 on the Tailscale address |
| Wazuh agent | Kali, agent ID 001 |
| Wazuh manager | Ubuntu VM, agent traffic TCP 1514, API TCP 55000 |
| Gemini | Existing n8n credential |
| Gmail | Existing n8n OAuth credential |

Start the Wazuh VM and verify that both devices are connected to the tailnet. On Kali, run `docker compose ps` and `systemctl status n8n-soar.service`. The enabled service waits for Kali's Tailscale address before starting the Compose deployment.

The manager integration uses `custom-n8n` and forwards rules 5712 and 5763 to the `/webhook/wazuh-alert` production endpoint. The endpoint checks the configured `X-Wazuh-Token` header and returns HTTP 401 for a rejected token or 202 for an accepted alert. Keep the webhook token, Google credentials, Wazuh credentials and `n8n_data/` private.

## Response policy

- Wazuh rules 5712 and 5763 represent repeated SSH authentication failures. The existing ruleset was observed configured at severity level 10; rule 5763 uses eight failures in 120 seconds.
- Gemini summarizes the event and suggests remediation. If the model or parser fails, the workflow uses fallback analysis.
- The response policy uses the authenticated Wazuh rule ID and level. Gmail notification and eligible-source blocking are independent branches. Transient Wazuh API failures are retried, and the workflow emails a response-failure notification if the request cannot be submitted or accepted.
- The deployed custom Wazuh response adds eligible sources to an nftables set with an automatic 10-minute expiry. Repeated detections refresh the expiry. Automatic firewall response applies to eligible IPv4 and IPv6 addresses on agent 001. Loopback, Tailscale IPv4/IPv6, link-local, unspecified, multicast and IPv4-mapped IPv6 sources are excluded.
- A Wazuh API acceptance email indicates the request was accepted. Verify enforcement and the countdown with `sudo nft list set inet soar_response blocked_v4` or `sudo nft list set inet soar_response blocked_v6` on Kali.

## Verification

See [verification notes](docs/verification.md) for test evidence and pending live checks.

## Local data

`n8n_data/` holds the database, workflow parameters and encrypted credentials. Never publish the directory, a raw workflow export, or OAuth secrets. Raw workflow exports may contain the webhook secret or private endpoint details. Back up the data and encryption configuration securely before an upgrade.

## Reproduce the workflow in another lab

The [sanitized n8n template](workflows/ai-soar.template.json) is inactive on import and contains placeholders instead of live credentials. Import it into your n8n instance and configure the following before publishing:

1. Set the webhook token condition to a new strong secret. Set the same secret in the Wazuh manager integration `<api_key>` field.
2. Choose the Gemini credential and a model available to your Google account. Configure Gmail OAuth in both notification nodes and set the recipient.
3. Replace the Wazuh manager example hostname with your trusted manager address, select the Wazuh basic-auth credential, and adjust the target agent ID and associated response condition if necessary. Provide a CA-signed API certificate with a matching address and configure the public CA in n8n’s trust store. The current deployment uses `NODE_EXTRA_CA_CERTS=/home/node/.n8n/soar-api-ca.pem`; the private CA key remains on the Ubuntu manager.
4. Install the [timed response executable](active-response/soar-firewall-drop) on the Linux agent at `/var/ossec/active-response/bin/soar-firewall-drop`, owned by `root:wazuh`, mode `0750`. It requires Python 3 and nftables.
5. Install the [example integration](integrations/custom-n8n) on the manager at `/var/ossec/integrations/custom-n8n`, owned by `root:wazuh`, mode `0750`. Configure an integration with matching token and your authenticated webhook endpoint. For example:

   ```xml
   <integration>
     <name>custom-n8n</name>
     <hook_url>http://KALI_TAILSCALE_ADDRESS:5678/webhook/wazuh-alert</hook_url>
     <api_key>YOUR_NEW_WEBHOOK_SECRET</api_key>
     <rule_id>5712,5763</rule_id>
     <alert_format>json</alert_format>
   </integration>
   ```

   Restart the manager after validating its configuration. Use the existing integration on the current deployment; the example provides a portable implementation for a new lab.
6. Publish the template and test with an authorized SSH authentication failure or a labeled synthetic alert. Confirm that valid protected addresses are notified without blocking and that the timed firewall set behaves as expected.

Run the checks with `python tests/verify_workflow.py`, `python tests/test_timed_response.py` and `python tests/test_integration.py`. The first command reads the live database on this deployment. The other checks can be run without root and do not alter firewall rules or send webhook traffic.
