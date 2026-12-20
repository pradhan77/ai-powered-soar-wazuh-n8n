# SOAR security audit

## Findings and remediation

| Finding | Resolution and evidence |
| --- | --- |
| LAN destination detection was unverified in the current deployment | Controlled SSH failures to Kali's 192.168.1.67 from a disposable Docker source generated Wazuh rule 5763, triggered an nftables block, and subsequent TCP connections timed out. Execution 71 completed both Gmail nodes. |
| Timed expiry was unobserved | User confirmed the IPv4 set was empty after its 10-minute test lifetime. |
| Unauthorized webhook request appeared successful | HTTP 401 rejection and HTTP 202 authenticated acceptance, tested in executions 69 and 70. |
| API response failures could go unreported | Added API retry settings and a separate failure-notification branch. Tested with a network-isolated simulated connection error. |
| n8n bypassed Wazuh API certificate verification | Replaced manager API certificate with a lab CA-signed certificate containing the Tailscale IP and localhost identities. Installed only the public CA in n8n, enabled verification in both API nodes, and confirmed strict TLS in execution 72. |
| IPv6 sources were excluded from automatic response despite IPv6 SSH listeners | Added dual-stack source eligibility and nftables timeout sets with protected Tailscale IPv6 exclusions. Execution 73 confirmed an IPv6 block and execution 74 skipped blocking a protected source. |

## Residual risks and limitations

- SSH remains password-enabled and listening on IPv4 and IPv6. Wazuh correlation reacts after repeated failures. A successful login before the configured threshold requires additional detection coverage; SSH keys and restricted interfaces are separate preventive controls.
- The current workflow handles SSH brute-force rules 5712 and 5763. Other attack classes, distributed or low-rate authentication attempts, and successful suspicious logins require additional rules and test cases.
- The single Ubuntu VM, Kali Docker host, Tailscale connectivity and Gmail provider are dependencies. In the event of host downtime, manager unavailability or Gmail failure, messages may be delayed or unavailable. Gmail retries are configured; an independent notification channel is absent.
- The webhook secret and Wazuh API credential remain sensitive. The API certificate now verifies transport identity. A dedicated least-privilege Wazuh API service account is a useful additional access-control improvement, subject to confirming the current credential's assigned role.
- The local lab CA's public certificate is stored in `n8n_data/`, and its private key and prior API certificate backup are kept in the manager root-only `/root/soar-api-tls/` directory. The new server certificate expires December 20, 2027. Renew it before expiry; keep a secure backup of the required public CA and private signing key under separate access controls.
- The manager's SSH access was enabled during the project audit and remains reachable over Tailscale. Review password strength and access if remote management will be retained.
- OAuth secret rotation and switching between physical networks remain deferred by the user.

The IPv4 and IPv6 response is source-based. It does not distinguish users sharing one source address, and the ten-minute drop can temporarily disrupt other legitimate connections from that source. The protected address exclusions are applied in both workflow and response script.
