"""Parse saved email and evaluate three local, explainable heuristics."""

import ipaddress
import re
from email import policy
from email.parser import BytesParser
from urllib.parse import urlsplit

MAX_BYTES = 5 * 1024 * 1024
MAX_URLS = 250
MAX_URL_LENGTH = 4096
MIN_MEDIUM = 25
MIN_HIGH = 50
HEADERS = ("From", "Reply-To", "Subject", "Date")
URL_PATTERN = re.compile(r"""https?://[^\s<>"'\x00-\x1f\x7f]+""", re.IGNORECASE)

RULES = (
    {
        "id": "reply_to_mismatch",
        "title": "Reply-To domain mismatch",
        "points": 30,
        "reason": "Replies go to a different domain from the one in the From header.",
        "action": "Confirm the reply address through an established contact channel.",
    },
    {
        "id": "ip_host",
        "title": "IP address in URL",
        "points": 25,
        "reason": "A URL uses a literal IP address as its destination host.",
        "action": "Compare the destination with approved infrastructure records.",
    },
    {
        "id": "url_userinfo",
        "title": "User info in URL",
        "points": 25,
        "reason": "Text before the @ in the URL authority is user info. The destination host comes after it.",
        "action": "Compare the actual host with the domain you expect for this service.",
    },
)
MAX_SCORE = sum(rule["points"] for rule in RULES)
ACTIONS = {
    "low": "Check the sender and context before acting on an unexpected request.",
    "medium": "Pause and verify the request through a known channel before responding.",
    "high": "Preserve the original message and escalate it through your security reporting process.",
}


def read_headers(message, notes):
    headers = {}
    domains = {}
    for name in HEADERS:
        key = name.lower().replace("-", "_")
        try:
            values = message.get_all(name, [])
        except (ValueError, IndexError, TypeError):
            headers[key] = " | ".join(
                value for field, value in message.raw_items() if field.lower() == name.lower()
            )
            notes.append(f"Could not parse the {name} header.")
            continue
        headers[key] = " | ".join(map(str, values)) if values else None
        if not values:
            if name != "Reply-To":
                notes.append(f"Missing {name} header.")
            continue
        if len(values) > 1:
            notes.append(f"Multiple {name} headers.")
        if any(value.defects for value in values):
            notes.append(f"Malformed {name} header.")
        if name in ("From", "Reply-To") and len(values) == 1 and not values[0].defects:
            addresses = values[0].addresses
            if len(addresses) == 1 and addresses[0].username and addresses[0].domain:
                domains[key] = addresses[0].domain.rstrip(".").casefold()
            else:
                notes.append(f"{name} lacks a single unambiguous mailbox domain.")
    return headers, domains


def read_parts(message, notes):
    bodies = []
    attachments = []
    pending = [message]
    while pending:
        part = pending.pop()
        content_type = part.get_content_type()
        filename = part.get_filename()
        if part.get_content_disposition() == "attachment" or filename or (
            part is not message and content_type == "message/rfc822"
        ):
            attachments.append({"name": filename, "content_type": content_type})
        elif part.is_multipart():
            pending.extend(reversed(list(part.iter_parts())))
        elif content_type == "text/plain":
            try:
                bodies.append(part.get_content(errors="replace"))
            except LookupError:
                notes.append("A text/plain part uses an unknown character encoding.")
        notes.extend(f"MIME parser reported {type(defect).__name__}." for defect in part.defects)
    if not any(body.strip() for body in bodies):
        notes.append("No non-empty plain-text body was available for URL inspection.")
    return bodies, attachments


def trim_url(candidate):
    # Strip sentence punctuation and unmatched closing delimiters around links.
    candidate = candidate.rstrip(".,;:!?")
    for opening, closing in (("(", ")"), ("[", "]"), ("{", "}")):
        excess = candidate.count(closing) - candidate.count(opening)
        while excess > 0 and candidate.endswith(closing):
            candidate = candidate[:-1].rstrip(".,;:!?")
            excess -= 1
    return candidate


def inspect_urls(bodies, notes):
    seen = set()
    for body in bodies:
        for match in URL_PATTERN.finditer(body):
            if match.end() - match.start() > MAX_URL_LENGTH:
                note = f"URL candidates longer than {MAX_URL_LENGTH} characters were skipped."
                if note not in notes:
                    notes.append(note)
                continue
            url = trim_url(match.group())
            if url in seen:
                continue
            if len(seen) == MAX_URLS:
                notes.append(f"URL inspection stopped after {MAX_URLS} unique candidates.")
                return
            seen.add(url)
            record = {"url": url, "host": None, "indicators": [], "error": None}
            try:
                if "\\" in url:
                    raise ValueError("Backslash in URL")
                parsed = urlsplit(url)
                host = parsed.hostname
                port = parsed.port
                if not host or (port is None and parsed.netloc.endswith(":")):
                    raise ValueError("Invalid host or port")
            except ValueError:
                record["error"] = "Could not parse the URL authority."
                yield record
                continue
            record["host"] = host
            try:
                ipaddress.ip_address(host.rstrip("."))
            except ValueError:
                pass
            else:
                record["indicators"].append("ip_host")
            if parsed.username is not None:
                record["indicators"].append("url_userinfo")
            yield record


def analyze(data, filename):
    """Return a JSON-serializable report for one in-memory EML file."""
    if not data:
        raise ValueError("The email file is empty.")
    if len(data) > MAX_BYTES:
        raise ValueError("The email file exceeds the 5 MiB limit.")
    try:
        message = BytesParser(policy=policy.default).parsebytes(data)
        notes = []
        headers, domains = read_headers(message, notes)
        bodies, attachments = read_parts(message, notes)
    except (RecursionError, ValueError, IndexError, TypeError) as error:
        raise ValueError("The email is too deeply nested or malformed to parse.") from error

    urls = list(inspect_urls(bodies, notes))
    malformed_count = sum(entry["error"] is not None for entry in urls)
    if malformed_count:
        notes.append(f"Malformed URL candidates: {malformed_count}. See the URL list for details.")
    evidence = {rule["id"]: [] for rule in RULES}
    sender, reply = domains.get("from"), domains.get("reply_to")
    if sender and reply and sender != reply:
        evidence["reply_to_mismatch"].append(f"From: {sender} → Reply-To: {reply}")
    for entry in urls:
        for indicator in entry["indicators"]:
            evidence[indicator].append(f'{entry["url"]} (host: {entry["host"]})')
    findings = [
        {**rule, "evidence": evidence[rule["id"]]}
        for rule in RULES
        if evidence[rule["id"]]
    ]
    score = sum(finding["points"] for finding in findings)
    level = "high" if score >= MIN_HIGH else "medium" if score >= MIN_MEDIUM else "low"
    return {
        "schema_version": 1,
        "filename": filename,
        "headers": headers,
        "domains": domains,
        "score": score,
        "level": level,
        "max_score": MAX_SCORE,
        "thresholds": {"medium": MIN_MEDIUM, "high": MIN_HIGH},
        "rules": [dict(rule) for rule in RULES],
        "findings": findings,
        "urls": urls,
        "attachments": attachments,
        "notes": list(dict.fromkeys(notes)),
        "recommended_actions": [
            ACTIONS[level],
            *(finding["action"] for finding in findings),
            *(["Review parsing notes and inspect the original in an approved environment."] if notes else []),
        ],
    }
