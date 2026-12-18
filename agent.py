
"""
SOC AI Agent - Offline Mode
No Anthropic API or internet required.
"""

import json
import sys
from datetime import datetime

from tools import (
    MOCK,
    get_incident,
    run_kql,
    lookup_ip_reputation,
    propose_response_action
)


def investigate(incident_number):

    if not MOCK:
        return "Please remove SENTINEL_WORKSPACE_ID to use offline mode."

    print("\n" + "=" * 65)
    print("       SOC AI AGENT - OFFLINE INVESTIGATION")
    print("=" * 65)

    # 1. Fetch incident
    incident = get_incident(incident_number)

    print("\n[1] INCIDENT DETAILS")
    print("-" * 45)
    print("Incident Number:", incident["IncidentNumber"])
    print("Title:", incident["Title"])
    print("Severity:", incident["Severity"])
    print("Status:", incident["Status"])

    entities = incident["Entities"]
    user = entities["user"]
    ip = entities["ip"]

    print("User:", user)
    print("IP Address:", ip)

    # 2. Collect security logs
    print("\n[2] COLLECTING SECURITY EVIDENCE")
    print("-" * 45)

    signins = run_kql("SigninLogs | take 50")
    activities = run_kql("OfficeActivity | take 50")
    audit_logs = run_kql("AuditLogs | take 50")

    print("Sign-in records:", len(signins))
    print("Office activities:", len(activities))
    print("Audit records:", len(audit_logs))

    # 3. Analyze login activity
    print("\n[3] LOGIN ANALYSIS")
    print("-" * 45)

    failed = [
        x for x in signins
        if str(x.get("ResultType")) != "0"
    ]

    successful = [
        x for x in signins
        if str(x.get("ResultType")) == "0"
    ]

    print("Failed login attempts:", len(failed))
    print("Successful logins:", len(successful))

    # 4. IP reputation
    print("\n[4] IP REPUTATION CHECK")
    print("-" * 45)

    reputation = lookup_ip_reputation(ip)

    print("IP:", ip)
    print("Verdict:", reputation.get("verdict", "unknown"))
    print("Tags:", reputation.get("tags", []))

    # 5. Suspicious activities
    print("\n[5] SUSPICIOUS ACTIVITY ANALYSIS")
    print("-" * 45)

    suspicious = [
        x for x in activities
        if x.get("Operation") == "New-InboxRule"
    ]

    for activity in suspicious:
        print("Suspicious operation:", activity["Operation"])
        print("Source IP:", activity.get("ClientIP"))
        print("Parameters:", activity.get("Parameters"))

    # 6. Timeline
    print("\n[6] ATTACK TIMELINE")
    print("-" * 45)

    events = []

    for item in signins:
        events.append((
            item["TimeGenerated"],
            "Sign-in: " + (
                "SUCCESS" if str(item.get("ResultType")) == "0"
                else "FAILED"
            )
        ))

    for item in activities:
        events.append((
            item["TimeGenerated"],
            "Office activity: " + item.get("Operation", "Unknown")
        ))

    for timestamp, description in sorted(events):
        print(timestamp, "|", description)

    # 7. MITRE ATT&CK mapping
    print("\n[7] MITRE ATT&CK MAPPING")
    print("-" * 45)

    if failed:
        print("T1110 - Brute Force")

    if successful:
        print("T1078 - Valid Accounts")

    if suspicious:
        print("T1114.003 - Email Forwarding Rule")

    # 8. Verdict
    print("\n[8] FINAL SECURITY VERDICT")
    print("-" * 45)

    malicious = reputation.get("verdict") == "malicious"

    if malicious and successful and suspicious:
        verdict = "LIKELY TRUE POSITIVE"
    elif failed or suspicious:
        verdict = "SUSPICIOUS - NEEDS REVIEW"
    else:
        verdict = "INSUFFICIENT EVIDENCE"

    print("Verdict:", verdict)
    print("Incident Severity:", incident["Severity"])

    # 9. Recommend actions
    print("\n[9] RECOMMENDED SECURITY ACTIONS")
    print("-" * 45)

    recommendations = [
        ("Reset user password", user,
         "Investigate possible account compromise"),
        ("Revoke active sessions", user,
         "Prevent continued unauthorized access"),
        ("Review inbox forwarding rules", user,
         "Check for unauthorized email forwarding"),
        ("Investigate suspicious IP", ip,
         "Review threat intelligence findings")
    ]

    proposals = []

    for action, target, reason in recommendations:
        proposal = propose_response_action(
            action, target, reason
        )
        proposals.append(proposal)
        print("Action:", action)
        print("Target:", target)
        print("Status: Pending analyst approval\n")

    # 10. Save report
    report = {
        "incident": incident,
        "verdict": verdict,
        "failed_logins": len(failed),
        "successful_logins": len(successful),
        "ip_reputation": reputation,
        "suspicious_activities": suspicious,
        "audit_actions": proposals,
        "generated_at": datetime.now().isoformat()
    }

    with open("offline_report.json", "w") as file:
        json.dump(report, file, indent=4, default=str)

    print("=" * 65)
    print("INVESTIGATION COMPLETED")
    print("Report saved as offline_report.json")
    print("=" * 65)


if __name__ == "__main__":
    number = int(sys.argv[1]) if len(sys.argv) > 1 else 4821
    investigate(number)
