# LinkedIn draft

I built an AI-assisted Security Orchestration, Automation and Response (SOAR) lab integrating Wazuh, n8n, Google Gemini, Gmail and Tailscale.

The system detects repeated SSH authentication failures on my Kali Linux endpoint, forwards Wazuh alerts to n8n, generates an incident summary with Gemini, sends a Gmail notification and triggers a Wazuh active response for eligible source IPs.

I tested both valid-user and invalid-user brute-force rules in an authorized environment. I also tested graceful handling of Gemini service failures and malformed analysis, verified that management traffic over Tailscale is excluded from blocking, and confirmed the Ubuntu manager remains reachable after restricting its LAN-facing service ports.

This project helped me explore SIEM event correlation, workflow automation, incident response, network segmentation and practical testing of failure scenarios.

#Cybersecurity #Wazuh #n8n #SOAR #IncidentResponse #EthicalHacking

## Demo recording plan (60–90 seconds)

1. Show the Kali and Ubuntu topology and Wazuh agent 001 connected.
2. Show the n8n workflow canvas, avoiding the webhook token and credential nodes' secret fields.
3. Demonstrate the authorized SSH authentication test against the protected Kali Tailscale address.
4. Show the Wazuh rule 5763 alert and successful n8n execution, followed by the Gmail incident notification with personal addresses obscured.
5. Show the isolated fallback test or the fallback branch, explaining that the workflow can continue during a model outage.
6. Demonstrate the verified timed IPv4 and IPv6 response using a reserved test IP and show the nftables set countdown.

The draft is ready for review. Record the actual demonstration from the lab and redact personal addresses, credentials and the webhook token before posting.
