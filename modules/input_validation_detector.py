import re


def detect_input_validation(logs):
    """
    Detect suspicious or malformed input
    in web/application requests.
    """

    alerts = []

    suspicious_patterns = [
        r"\.\./",
        r"\.\.\\",
        r"%2e%2e",
        r"%252e%252e",
        r"<[^>]+>",
        r"javascript:",
        r"cmd\.exe",
        r"/bin/sh",
        r"/bin/bash",
        r";\s*(cat|ls|whoami|id)\b",
        r"\|\s*(cat|ls|whoami|id)\b",
        r"`[^`]+`",
        r"\$\([^)]*\)",
    ]

    for log in logs:

        if isinstance(log, dict):
            request = str(log.get("request", ""))
            ip = log.get("ip", "Unknown")
            user = log.get("user", "Unknown")
        else:
            request = str(log)
            ip = "Unknown"
            user = "Unknown"

        for pattern in suspicious_patterns:

            if re.search(pattern, request, re.IGNORECASE):

                alerts.append({
                    "threat": "Suspicious Input Validation",
                    "severity": "Medium",
                    "risk": 6,
                    "source_ip": ip,
                    "user": user,
                    "description": (
                        f"Suspicious input detected: {request}"
                    )
                })

                break

    return alerts