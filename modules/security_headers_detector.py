import ast


def detect_security_headers(logs):
    """
    Detect missing HTTP security headers.
    """

    alerts = []

    required_headers = [
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Strict-Transport-Security"
    ]

    for log in logs:

        if not isinstance(log, dict):
            continue

        ip = log.get("ip", "Unknown")
        url = log.get("url", "Unknown")

        headers = log.get("headers", {})

        # Convert CSV string into dictionary
        if isinstance(headers, str):

            try:
                headers = ast.literal_eval(headers)

            except (ValueError, SyntaxError):
                headers = {}

        if not isinstance(headers, dict):
            headers = {}

        normalized_headers = {
            str(key).lower(): value
            for key, value in headers.items()
        }

        missing_headers = []

        for header in required_headers:

            if header.lower() not in normalized_headers:
                missing_headers.append(header)

        if missing_headers:

            alerts.append({
                "threat": "Missing Security Headers",
                "severity": "Medium",
                "risk": 5,
                "source_ip": ip,
                "url": url,
                "description": (
                    "Missing security headers: "
                    + ", ".join(missing_headers)
                )
            })

    return alerts