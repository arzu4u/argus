"""
CWE -> MITRE ATT&CK technique mapping — a static crosswalk, not a
classifier. Built from publicly documented CWE/ATT&CK relationships
(the same kind of mapping MITRE's own CAPEC data and community
crosswalks like OWASP's use). Deliberately small and explicit rather
than exhaustive: a CWE with no entry here returns "no mapping known"
instead of guessing, which is the same discipline as everywhere else
in this codebase — don't assert what you don't actually know.
"""
from __future__ import annotations

# Format: CWE-ID -> [(technique_id, technique_name), ...]
# Common weaknesses only — covers what shows up frequently in CVE data.
# Extend this table over time rather than trying to guess unlisted ones.
CWE_TO_ATTACK: dict[str, list[tuple[str, str]]] = {
    "CWE-89": [("T1190", "Exploit Public-Facing Application")],   # SQL Injection
    "CWE-78": [("T1059", "Command and Scripting Interpreter")],   # OS Command Injection
    "CWE-79": [("T1189", "Drive-by Compromise"), ("T1059.007", "JavaScript")],  # XSS
    "CWE-94": [("T1059", "Command and Scripting Interpreter")],   # Code Injection
    "CWE-502": [("T1195.002", "Compromise Software Supply Chain")],  # Deserialization
    "CWE-287": [("T1078", "Valid Accounts")],                     # Improper Authentication
    "CWE-798": [("T1552.001", "Credentials In Files")],           # Hardcoded Credentials
    "CWE-352": [("T1190", "Exploit Public-Facing Application")],  # CSRF
    "CWE-434": [("T1105", "Ingress Tool Transfer")],               # Unrestricted File Upload
    "CWE-22": [("T1083", "File and Directory Discovery")],        # Path Traversal
    "CWE-611": [("T1190", "Exploit Public-Facing Application")],  # XXE
    "CWE-269": [("T1068", "Exploitation for Privilege Escalation")],  # Improper Privilege Mgmt
    "CWE-284": [("T1068", "Exploitation for Privilege Escalation")],  # Improper Access Control
    "CWE-306": [("T1190", "Exploit Public-Facing Application")],  # Missing Authentication
    "CWE-732": [("T1222", "File and Directory Permissions Modification")],
    "CWE-416": [("T1499", "Endpoint Denial of Service")],          # Use After Free
    "CWE-190": [("T1499", "Endpoint Denial of Service")],          # Integer Overflow
    "CWE-918": [("T1190", "Exploit Public-Facing Application")],  # SSRF
    "CWE-77": [("T1059", "Command and Scripting Interpreter")],   # Command Injection
    "CWE-863": [("T1078", "Valid Accounts")],                     # Incorrect Authorization
    "CWE-862": [("T1078", "Valid Accounts")],                     # Missing Authorization
}


def get_attack_techniques(cwe_ids: list[str]) -> list[dict]:
    """
    Returns [{"cwe": "CWE-89", "techniques": [(id, name), ...]}] for
    each CWE, including CWEs with no known mapping (techniques: []) —
    the caller can then honestly show "no mapping known" rather than
    the CWE silently disappearing from the output.
    """
    return [
        {"cwe": cwe, "techniques": CWE_TO_ATTACK.get(cwe, [])}
        for cwe in cwe_ids
    ]
