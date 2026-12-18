"""Tools for the SOC investigation agent (Microsoft Sentinel).

All tools are READ-ONLY. Response actions (disable user, isolate host, ...) are
only *proposed* for a human analyst to approve; the agent never executes them.

Set SENTINEL_WORKSPACE_ID to query a real Log Analytics workspace.
Without it, the agent runs against built-in mock data (MOCK mode).
"""
import json
import os
import re
from datetime import timedelta

WORKSPACE_ID = os.getenv("SENTINEL_WORKSPACE_ID")
MOCK = WORKSPACE_ID is None
MAX_ROWS = 50

# --------------------------------------------------------------------------
# KQL guardrails
# --------------------------------------------------------------------------
BLOCKED = re.compile(
    r"(^\s*\.)|\b(externaldata|http_request|http_request_post|evaluate\s+python|"
    r"evaluate\s+sql_request|ingest|\.set|\.append|\.drop|\.alter)\b",
    re.IGNORECASE | re.MULTILINE,
)


def _check_kql(query: str) -> str:
    if BLOCKED.search(query):
        raise ValueError("Query rejected: only read-only KQL is allowed.")
    if not re.search(r"\b(take|limit|summarize|count)\b", query, re.IGNORECASE):
        query += f"\n| take {MAX_ROWS}"
    return query


# --------------------------------------------------------------------------
# Mock data: password spray -> successful login from new IP -> inbox rule
# --------------------------------------------------------------------------
MOCK_INCIDENT = {
    "IncidentNumber": 4821,
    "Title": "Sign-in from anonymous IP followed by suspicious inbox rule",
    "Severity": "High",
    "Status": "New",
    "Entities": {"user": "j.doe@contoso.com", "ip": "185.220.101.47"},
    "Alerts": [
        "Anonymous IP address sign-in (Entra ID Protection)",
        "Suspicious inbox forwarding rule created (Defender for Cloud Apps)",
    ],
}
MOCK_TABLES = {
    "SigninLogs": [
        {"TimeGenerated": "2026-12-01T02:11:04Z", "UserPrincipalName": "j.doe@contoso.com",
         "IPAddress": "185.220.101.47", "ResultType": "50126", "Location": "DE"},
        {"TimeGenerated": "2026-12-01T02:11:19Z", "UserPrincipalName": "j.doe@contoso.com",
         "IPAddress": "185.220.101.47", "ResultType": "50126", "Location": "DE"},
        {"TimeGenerated": "2026-12-01T02:12:40Z", "UserPrincipalName": "j.doe@contoso.com",
         "IPAddress": "185.220.101.47", "ResultType": "0", "Location": "DE",
         "MfaDetail": "none (legacy auth)"},
        {"TimeGenerated": "2026-11-30T09:02:11Z", "UserPrincipalName": "j.doe@contoso.com",
         "IPAddress": "103.21.58.9", "ResultType": "0", "Location": "IN"},
    ],
    "OfficeActivity": [
        {"TimeGenerated": "2026-12-01T02:15:30Z", "UserId": "j.doe@contoso.com",
         "Operation": "New-InboxRule", "ClientIP": "185.220.101.47",
         "Parameters": "ForwardTo=ext.collector@proton.me; DeleteMessage=True"},
    ],
    "AuditLogs": [],
}


def _mock_kql(query: str):
    for table, rows in MOCK_TABLES.items():
        if table.lower() in query.lower():
            return rows
    return []


# --------------------------------------------------------------------------
# Real Sentinel client
# --------------------------------------------------------------------------
def _real_kql(query: str, hours: int):
    from azure.identity import DefaultAzureCredential
    from azure.monitor.query import LogsQueryClient, LogsQueryStatus

    client = LogsQueryClient(DefaultAzureCredential())
    resp = client.query_workspace(WORKSPACE_ID, query, timespan=timedelta(hours=hours))
    if resp.status != LogsQueryStatus.SUCCESS:
        raise RuntimeError(f"Query partially failed: {resp.partial_error}")
    table = resp.tables[0]
    return [dict(zip(table.columns, row)) for row in table.rows[:MAX_ROWS]]


# --------------------------------------------------------------------------
# Tool implementations
# --------------------------------------------------------------------------
def get_incident(incident_number: int):
    if MOCK:
        return MOCK_INCIDENT
    q = (f"SecurityIncident | where IncidentNumber == {int(incident_number)} "
         "| summarize arg_max(TimeGenerated, *) by IncidentNumber")
    return _real_kql(q, hours=24 * 30)


def run_kql(query: str, hours: int = 24):
    query = _check_kql(query)
    hours = max(1, min(int(hours), 24 * 30))
    return _mock_kql(query) if MOCK else _real_kql(query, hours)


def lookup_ip_reputation(ip: str):
    """Stub: wire up VirusTotal / AbuseIPDB / Sentinel TI (ThreatIntelligenceIndicator)."""
    if MOCK:
        known = {"185.220.101.47": {"verdict": "malicious", "tags": ["tor-exit-node"],
                                    "source": "mock-ti"}}
        return known.get(ip, {"verdict": "unknown", "source": "mock-ti"})
    q = (f"ThreatIntelligenceIndicator | where NetworkIP == '{re.sub(r'[^0-9a-fA-F:.]', '', ip)}' "
         "| project TimeGenerated, Description, ConfidenceScore, ThreatType | take 5")
    return _real_kql(q, hours=24 * 30)


_PROPOSALS = []


def propose_response_action(action: str, target: str, justification: str):
    """Record a proposed action. Nothing is executed; a human must approve."""
    p = {"action": action, "target": target, "justification": justification,
         "status": "PENDING_ANALYST_APPROVAL"}
    _PROPOSALS.append(p)
    return p


# --------------------------------------------------------------------------
# Schemas + dispatcher
# --------------------------------------------------------------------------
TOOL_SCHEMAS = [
    {"name": "get_incident",
     "description": "Fetch a Sentinel incident (title, severity, entities, alerts) by number.",
     "input_schema": {"type": "object",
                      "properties": {"incident_number": {"type": "integer"}},
                      "required": ["incident_number"]}},
    {"name": "run_kql",
     "description": ("Run a read-only KQL query against the Sentinel workspace. Useful tables: "
                     "SigninLogs, AuditLogs, OfficeActivity, SecurityAlert, DeviceProcessEvents. "
                     f"Results capped at {MAX_ROWS} rows."),
     "input_schema": {"type": "object",
                      "properties": {"query": {"type": "string"},
                                     "hours": {"type": "integer", "description": "Lookback window, default 24"}},
                      "required": ["query"]}},
    {"name": "lookup_ip_reputation",
     "description": "Check an IP address against threat intelligence.",
     "input_schema": {"type": "object",
                      "properties": {"ip": {"type": "string"}}, "required": ["ip"]}},
    {"name": "propose_response_action",
     "description": ("Propose a containment/remediation step (e.g. revoke sessions, reset password, "
                     "block IP). It is NOT executed; a human analyst must approve."),
     "input_schema": {"type": "object",
                      "properties": {"action": {"type": "string"},
                                     "target": {"type": "string"},
                                     "justification": {"type": "string"}},
                      "required": ["action", "target", "justification"]}},
]

_IMPL = {"get_incident": get_incident, "run_kql": run_kql,
         "lookup_ip_reputation": lookup_ip_reputation,
         "propose_response_action": propose_response_action}


def dispatch(name: str, args: dict) -> str:
    try:
        return json.dumps(_IMPL[name](**args), default=str)[:20000]
    except Exception as e:  # returned to the model so it can self-correct
        return json.dumps({"error": str(e)})
