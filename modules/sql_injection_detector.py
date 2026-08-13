import re
def detect_sql_injection(logs):
    """
    Detect possible SQL Injection attempts
    from web request logs.
    """

    alerts = []

    sql_patterns = [
        r"\bunion\s+select\b",
        r"\bselect\s+.*\bfrom\b",
        r"\bor\s+1\s*=\s*1\b",
        r"\band\s+1\s*=\s*1\b",
        r"\bdrop\s+table\b",
        r"\binsert\s+into\b",
        r"\bdelete\s+from\b",
        r"\bupdate\s+.*\bset\b",
        r"--",
        r"/\*.*\*/",
    ]

    for log in logs:

        # Support either a dictionary or a normal string
        if isinstance(log, dict):
            request = str(
                log.get("request", "")
            )
            ip = log.get("ip", "Unknown")
        else:
            request = str(log)
            ip = "Unknown"

        for pattern in sql_patterns:

            if re.search(pattern, request, re.IGNORECASE):

                alerts.append({
                    "threat": "SQL Injection",
                    "severity": "High",
                    "risk": 8,
                    "source_ip": ip,
                    "description": (
                        f"Possible SQL Injection detected: {request}"
                    )
                })

                break

    return alerts
