
from core.models import Finding
from core.registry import registry


def check_cookies(context):
    response = context["response"]
    findings = []

    try:
        cookies = response.raw.headers.getlist("Set-Cookie")
    except (AttributeError, TypeError):
        cookies = []

    for index, cookie in enumerate(cookies, 1):
        lower = cookie.lower()

        if context["https"] and "; secure" not in lower:
            findings.append(Finding(
                rule_id=f"WANTAM-COOKIE-{index:03}-SECURE",
                title="Cookie Missing Secure Attribute",
                severity="MEDIUM",
                description="A cookie may be sent without HTTPS protection.",
                evidence=f"Cookie number {index} lacks Secure.",
                recommendation="Set Secure where appropriate."
            ))

        if "; httponly" not in lower:
            findings.append(Finding(
                rule_id=f"WANTAM-COOKIE-{index:03}-HTTPONLY",
                title="Cookie Missing HttpOnly",
                severity="LOW",
                description="A cookie may be accessible to JavaScript.",
                evidence=f"Cookie number {index} lacks HttpOnly.",
                recommendation="Set HttpOnly for sensitive session cookies."
            ))

        if "samesite=" not in lower:
            findings.append(Finding(
                rule_id=f"WANTAM-COOKIE-{index:03}-SAMESITE",
                title="Cookie Missing SameSite",
                severity="LOW",
                description="The cookie does not declare SameSite.",
                evidence=f"Cookie number {index} lacks SameSite.",
                recommendation="Choose an appropriate SameSite policy."
            ))

    return findings


registry.register("WANTAM-COOKIE-001", check_cookies)
