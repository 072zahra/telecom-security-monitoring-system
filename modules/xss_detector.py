import re


def detect_xss(logs):
    """
    Detect possible Cross-Site Scripting (XSS)
    patterns in web request logs.
    """

    alerts = []

    xss_patterns = [
        r"<script\b",
        r"</script>",
        r"javascript\s*:",
        r"onerror\s*=",
        r"onload\s*=",
        r"onclick\s*=",
        r"onmouseover\s*=",
        r"<iframe\b",
        r"<img\b[^>]*onerror",
        r"alert\s*\(",
        r"prompt\s*\(",
        r"confirm\s*\(",
    ]

    for log in logs:

        if isinstance(log, dict):
            request = str(log.get("request", ""))
            ip = log.get("ip", "Unknown")
        else:
            request = str(log)
            ip = "Unknown"

        for pattern in xss_patterns:

            if re.search(pattern, request, re.IGNORECASE):

                alerts.append({
                    "threat": "Cross-Site Scripting (XSS)",
                    "severity": "High",
                    "risk": 8,
                    "source_ip": ip,
                    "description": (
                        f"Possible XSS payload detected: {request}"
                    )
                })

                break

    return alerts