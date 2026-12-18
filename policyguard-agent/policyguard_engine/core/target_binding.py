"""Resolve optional upload targets without contacting a network service."""

from urllib.parse import urlparse, urlunparse

from policyguard_engine.models.vuln import Target, VulnRecord


UNBOUND_TARGET = "https://unbound.invalid"


def resolve_target(value: str) -> tuple[str, str]:
    from policyguard_engine.core.code_workflow import normalize_target

    if not value.strip():
        return UNBOUND_TARGET, "placeholder"
    try:
        origin = normalize_target(value)
    except ValueError:
        return UNBOUND_TARGET, "placeholder"
    host = (urlparse(origin).hostname or "").lower()
    reserved = host.endswith((".invalid", ".test", ".example")) or any(
        host == domain or host.endswith("." + domain)
        for domain in ("example.com", "example.net", "example.org")
    )
    return origin, "placeholder" if reserved else "provided"


def bind_vulnerability(vuln: VulnRecord, origin: str) -> VulnRecord:
    parsed = urlparse(origin)
    updated = vuln.model_copy(deep=True)
    updated.target = Target(scheme=parsed.scheme, host=parsed.hostname or "", port=parsed.port)
    request = urlparse(updated.poc.uri)
    updated.poc.uri = urlunparse(request._replace(scheme=parsed.scheme, netloc=parsed.netloc))
    for key in list(updated.poc.headers):
        if key.lower() == "host":
            updated.poc.headers[key] = parsed.netloc
    return updated
