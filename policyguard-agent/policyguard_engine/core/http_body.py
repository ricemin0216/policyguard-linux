"""Interpret form fields only when the request body is form data."""

from urllib.parse import parse_qs


def form_parameters(body: str | None, headers: dict[str, str]) -> dict[str, str]:
    if not body:
        return {}
    content_type = next((value.split(";", 1)[0].strip().lower() for name, value in headers.items()
                         if name.lower() == "content-type"), "")
    if content_type and content_type != "application/x-www-form-urlencoded":
        return {}
    if not content_type and body.lstrip().startswith(("{", "[", "<", "--")):
        return {}
    return {key: values[0] for key, values in parse_qs(body, keep_blank_values=True).items() if values}
