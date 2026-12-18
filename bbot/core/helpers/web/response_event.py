"""Build HTTP_RESPONSE event data dicts from blasthttp.Response objects.

Materializes hash and cert_info eagerly, so only call when about to emit an
HTTP_RESPONSE event (otherwise blasthttp.Response stays lazy).
"""

import re
from urllib.parse import urlparse


_TITLE_OPEN_REGEX = re.compile(r"<title", re.IGNORECASE)
_TITLE_CLOSE_REGEX = re.compile(r"</title>", re.IGNORECASE)


def _extract_title(body):
    """Return the text of the first <title> element in body, or "".

    Same result as searching for ``<title[^>]*>(.*?)</title>``, but in linear
    time. That regex retries from every ``<title`` and scans to the end of the
    body each time, which is quadratic on many unclosed tags. Only the first
    ``<title`` can match: if it has no ``>`` and ``</title>`` after it, no
    later one does either.
    """
    open_match = _TITLE_OPEN_REGEX.search(body)
    if not open_match:
        return ""
    open_end = body.find(">", open_match.end())
    if open_end == -1:
        return ""
    close_match = _TITLE_CLOSE_REGEX.search(body, open_end + 1)
    if not close_match:
        return ""
    return body[open_end + 1 : close_match.start()].strip()


_DIGITS_REGEX = re.compile(r"[0-9]{1,19}")


def _parse_content_length(value, default):
    """Parse a (possibly repeated) Content-Length header value.

    Repeated identical values are valid (RFC 9110, section 8.6). Anything else that is not a
    plain number of at most 19 digits, such as conflicting values, falls back to ``default``.
    """
    values = {v.strip() for v in value.split(",")}
    if len(values) == 1:
        (only,) = values
        if _DIGITS_REGEX.fullmatch(only):
            return int(only)
    return default


def extract_title(body):
    """The page's <title>, or "" if it has none."""
    return _extract_title(body or "")


def response_to_event_dict(response, url_input, method="GET"):
    """Convert a blasthttp.Response into the dict format HTTP_RESPONSE events expect.

    Args:
        response: a blasthttp.Response (native 0.5+ object with .hash, .cert_info)
        url_input: the original scan-target identifier (host:port or full URL)
        method: HTTP method used to fetch the response

    Returns:
        dict with keys url, input, status_code, method, path, host, raw_header,
        header, content_type, content_length, title, body, location, hash. Adds
        cert_info when the response carried a TLS certificate, and decode_error
        when the body did not decode (in which case body and title are empty).
    """
    parsed = urlparse(response.url)
    path = parsed.path or "/"

    status_line = f"HTTP/1.1 {response.status} \r\n"
    raw_header = f"{status_line}{response.raw_headers}\r\n\r\n"

    header_dict = {}
    for k, v in response.headers.items():
        key = k.lower().replace("-", "_")
        if key in header_dict:
            header_dict[key] += f", {v}"
        else:
            header_dict[key] = v

    content_type = header_dict.get("content_type", "")
    content_length = _parse_content_length(header_dict.get("content_length", ""), len(response.body_bytes))
    location = header_dict.get("location", "")

    # A body that didn't decode isn't content, so don't present it as text or
    # title it. blasthttp says why it failed; carry that reason instead.
    decode_error = response.decode_error
    body = ""
    title = ""
    if not decode_error:
        body = response.body
        title = _extract_title(body)

    j = {
        "url": response.url,
        "input": url_input,
        "status_code": response.status,
        "method": method,
        "path": path,
        "host": parsed.hostname or "",
        "raw_header": raw_header,
        "header": header_dict,
        "content_type": content_type,
        "content_length": content_length,
        "title": title,
        "body": body,
        "location": location,
        "hash": {
            "body_md5": response.hash.body_md5,
            "body_mmh3": response.hash.body_mmh3,
            "body_sha256": response.hash.body_sha256,
            "header_md5": response.hash.header_md5,
            "header_mmh3": response.hash.header_mmh3,
            "header_sha256": response.hash.header_sha256,
        },
    }

    if decode_error:
        j["decode_error"] = decode_error

    ci = response.cert_info
    if ci is not None:
        j["cert_info"] = {
            "common_name": ci.common_name,
            "sans": ci.sans,
            "emails": ci.emails,
            "issuer": ci.issuer,
            "not_before": ci.not_before,
            "not_after": ci.not_after,
            "fingerprint_sha256": ci.fingerprint_sha256,
        }

    return j
