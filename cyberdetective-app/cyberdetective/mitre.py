"""Small MITRE ATT&CK (Enterprise) reference used to name techniques.

This is general ATT&CK knowledge, not scenario knowledge: agents pick a
technique ID from the *rule* that fired, and this table supplies its name and tactic.
"""
TECHNIQUES = {
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", "Execution"),
    "T1106": ("Native API", "Execution"),
    "T1204.002": ("User Execution: Malicious File", "Execution"),
    "T1037.004": ("Boot or Logon Initialization Scripts: RC Scripts", "Persistence"),
    "T1053.003": ("Scheduled Task/Job: Cron", "Persistence"),
    "T1098.004": ("Account Manipulation: SSH Authorized Keys", "Persistence"),
    "T1068": ("Exploitation for Privilege Escalation", "Privilege Escalation"),
    "T1548": ("Abuse Elevation Control Mechanism", "Privilege Escalation"),
    "T1055": ("Process Injection", "Defense Evasion"),
    "T1620": ("Reflective Code Loading", "Defense Evasion"),
    "T1036.005": ("Masquerading: Match Legitimate Name or Location", "Defense Evasion"),
    "T1070.004": ("Indicator Removal: File Deletion", "Defense Evasion"),
    "T1222.002": ("File and Directory Permissions Modification: Linux and Mac", "Defense Evasion"),
    "T1003.008": ("OS Credential Dumping: /etc/passwd and /etc/shadow", "Credential Access"),
    "T1552.004": ("Unsecured Credentials: Private Keys", "Credential Access"),
    "T1057": ("Process Discovery", "Discovery"),
    "T1082": ("System Information Discovery", "Discovery"),
    "T1016": ("System Network Configuration Discovery", "Discovery"),
    "T1049": ("System Network Connections Discovery", "Discovery"),
    "T1033": ("System Owner/User Discovery", "Discovery"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1083": ("File and Directory Discovery", "Discovery"),
    "T1087.001": ("Account Discovery: Local Account", "Discovery"),
    "T1071.001": ("Application Layer Protocol: Web Protocols", "Command and Control"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1571": ("Non-Standard Port", "Command and Control"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1499": ("Endpoint Denial of Service", "Impact"),
}


def technique(tid: str) -> tuple[str, str]:
    return TECHNIQUES.get(tid, (tid, "Unknown"))
