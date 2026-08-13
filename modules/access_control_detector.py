import re


def detect_access_control(logs):
    """
    Detect possible unauthorized access attempts
    in web/application logs.
    """

    alerts = []

    suspicious_patterns = [
        r"/admin",
        r"/administrator",
        r"/dashboard",
        r"/config",
        r"/settings",
        r"/users",
        r"/api/admin",
        r"/private",
        r"/internal",
        r"\.\./",
        r"forbidden",
        r"unauthorized",
        r"access denied",
    ]

    for log in logs:

        if isinstance(log, dict):
            request = str(log.get("request", ""))
            status = str(log.get("status", ""))
            ip = log.get("ip", "Unknown")
            user = log.get("user", "Unknown")
        else:
            request = str(log)
            status = ""
            ip = "Unknown"
            user = "Unknown"

        combined_data = f"{request} {status}"

        for pattern in suspicious_patterns:

            if re.search(pattern, combined_data, re.IGNORECASE):

                alerts.append({
                    "threat": "Unauthorized Access Attempt",
                    "severity": "High",
                    "risk": 7,
                    "source_ip": ip,
                    "user": user,
                    "description": (
                        f"Possible unauthorized access detected: "
                        f"{request}"
                    )
                })

                break

    return alerts