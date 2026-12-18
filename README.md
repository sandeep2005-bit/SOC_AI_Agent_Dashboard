# SOC Investigation Agent (Microsoft Sentinel)

A Claude-powered agent that investigates a Sentinel incident: pulls the incident, runs
read-only KQL, checks threat intel, builds a timeline, maps to MITRE ATT&CK and
*proposes* response actions for a human to approve.

## Run (mock mode, no Azure needed)
    pip install -r requirements.txt
    export ANTHROPIC_API_KEY=sk-ant-...
    python agent.py 4821

## Connect to real Sentinel
    export SENTINEL_WORKSPACE_ID=<Log Analytics workspace ID>
    az login          # or set AZURE_CLIENT_ID / AZURE_TENANT_ID / AZURE_CLIENT_SECRET
Grant the identity **Log Analytics Reader** (read-only) on the workspace.

## Safety design
- Read-only: KQL is filtered (no dot-commands, externaldata, http_request) and row-capped.
- No execution of response actions; they are only proposed.
- Prompt-injection defense: log content is treated as untrusted data.
- Every tool call is logged to `audit.jsonl`.

## Next steps
- Replace `lookup_ip_reputation` with VirusTotal/AbuseIPDB or Sentinel TI.
- Add tools: device timeline (Defender XDR), user risk (Entra ID Protection), host lookup.
- Add an approval step that executes approved actions (Logic App / Graph API).
- Build an eval set of past incidents with known verdicts.
