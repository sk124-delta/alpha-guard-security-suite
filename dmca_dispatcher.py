from dataclasses import asdict, dataclass
from html import escape
import hashlib
import ipaddress
import os
import re
import socket
from urllib.parse import urlsplit

import requests
import whois


RESEND_API_URL = "https://api.resend.com/emails"

LEGAL_TEMPLATE_SOURCE = (
    '<div style="font-family: Arial, sans-serif; color: #111; max-width: 600px;">'
    '<h2 style="color: #b91c1c; border-bottom: 2px solid #b91c1c; padding-bottom: 10px;">'
    "DMCA TAKEDOWN NOTICE</h2>"
    "<p><strong>To the Site Administrator / Host Abuse Department:</strong></p>"
    "<p>This is a notice under the Digital Millennium Copyright Act, 17 U.S.C. &sect; 512(c)(3).</p>"
    "<p>I am the owner of the copyrighted images described below, or I am "
    "authorized to act for "
    "<strong>__OWNER_NAME__</strong>. Material on <strong>__INFRINGING_HOST__</strong> "
    "appears to use those images without authorization.</p>"
    '<div style="background-color: #f8fafc; padding: 15px; '
    'border-left: 4px solid #b91c1c; margin: 20px 0;">'
    "<p><strong>Infringing material (location):</strong><br>"
    "__INFRINGING_URL__</p>"
    "<p><strong>Original copyrighted work:</strong><br>"
    "__ORIGINAL_URL__</p></div>"
    "<p>The match was identified by automated image comparison.</p>"
    "<h3>Requested action</h3>"
    "<p>Please remove or disable access to the infringing material. We ask "
    "that you confirm by replying to __SENDER_ADDRESS__ within "
    "<strong>7 calendar days</strong> of this notice.</p>"
    "<p>I have a good faith belief that use of the material in the manner "
    "complained of is not authorized by the copyright owner, its agent, or "
    "the law. The information in this notice is accurate, and under penalty "
    "of perjury, I am authorized to act on behalf of the owner of the "
    "exclusive rights allegedly infringed.</p>"
    "<p>Signed: [rights holder full name]<br>"
    "Title: [title]<br>"
    "Contact: [email]</p>"
    "</div>"
)
LEGAL_TEMPLATE_HASH = hashlib.sha256(LEGAL_TEMPLATE_SOURCE.encode("utf-8")).hexdigest()


class DmcaDeliveryError(RuntimeError):
    pass


class DmcaDeliveryUnknownError(DmcaDeliveryError):
    pass


class DmcaProviderRejectedError(DmcaDeliveryError):
    pass


class WhoisLookupError(RuntimeError):
    pass


def lookup_whois_contact(domain: str) -> str | None:
    hostname = domain.strip().rstrip(".").encode("idna").decode("ascii").lower()
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise ValueError("WHOIS contact lookup requires a domain name, not an IP address.")

    labels = hostname.split(".")
    if (
        len(labels) < 2
        or len(hostname) > 253
        or any(
            not label
            or len(label) > 63
            or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
            for label in labels
        )
    ):
        raise ValueError("A valid domain name is required for WHOIS contact lookup.")

    try:
        record = whois.whois(hostname, inc_raw=True, quiet=True)
    except (OSError, socket.timeout, TimeoutError, whois.parser.PywhoisError) as exc:
        raise WhoisLookupError("WHOIS contact lookup failed.") from exc

    raw_record = record.get("raw") if hasattr(record, "get") else None
    if isinstance(raw_record, str) and raw_record.startswith("Socket not responding:"):
        raise WhoisLookupError("WHOIS contact lookup failed.")

    for field in ("abuse_email", "abuse_contact_email", "emails", "email"):
        value = record.get(field) if hasattr(record, "get") else getattr(record, field, None)
        candidates = value if isinstance(value, (list, tuple, set)) else [value]
        for candidate in candidates:
            if not isinstance(candidate, str):
                continue
            try:
                return _validate_email_address(candidate)
            except ValueError:
                continue
    return None


def get_resend_settings() -> tuple[str, str]:
    api_key = os.getenv("RESEND_API_KEY", "").strip()
    sender_email = (
        os.getenv("SENDER_LEGAL_EMAIL") or os.getenv("RESEND_FROM_EMAIL", "")
    ).strip()
    if not api_key or not sender_email:
        raise RuntimeError("Email dispatch is not configured.")
    return api_key, _validate_email_address(sender_email)


# Do not call this directly: main.send_notice_guarded is the only permitted caller; it enforces
# confirmation and audit logging.
# TODO(legal): the automated DMCA workflow must be reviewed by a qualified lawyer before launch.
def send_dmca_notice(
    *,
    api_key: str,
    sender_email: str,
    recipient: str,
    subject: str,
    html: str,
) -> str | None:
    try:
        response = requests.post(
            RESEND_API_URL,
            json={
                "from": f"Rights holder notice <{sender_email}>",
                "to": [recipient],
                "reply_to": sender_email,
                "subject": subject,
                "html": html,
            },
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            timeout=(3, 15),
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        raise DmcaDeliveryUnknownError(
            "Email provider outcome is unknown; check provider logs before retrying."
        ) from exc

    if 500 <= response.status_code:
        raise DmcaDeliveryUnknownError(
            f"Email provider returned HTTP {response.status_code}; check provider logs before retrying."
        )
    if not 200 <= response.status_code < 300:
        raise DmcaProviderRejectedError(
            f"Email provider rejected the notice (HTTP {response.status_code})."
        )

    try:
        response_body = response.json()
    except ValueError:
        return None
    message_id = response_body.get("id") if isinstance(response_body, dict) else None
    return message_id if isinstance(message_id, str) else None


@dataclass(frozen=True)
class DmcaNoticeDraft:
    recipient: str
    sender: str
    subject: str
    html: str


def _validate_email_address(email: str) -> str:
    address = email.strip()
    if (
        not address
        or len(address) > 254
        or address.count("@") != 1
        or any(character.isspace() for character in address)
    ):
        raise ValueError("A valid recipient email address is required.")

    local_part, domain = address.rsplit("@", 1)
    if not local_part or not domain or "." not in domain:
        raise ValueError("A valid recipient email address is required.")

    return address


def _validate_http_url(value: str, field_name: str) -> str:
    url = value.strip()
    parsed_url = urlsplit(url)
    if (
        any(ord(character) < 32 or ord(character) == 127 for character in url)
        or parsed_url.scheme not in {"http", "https"}
        or not parsed_url.hostname
        or parsed_url.username
        or parsed_url.password
    ):
        raise ValueError(f"{field_name} must be an absolute HTTP or HTTPS URL.")

    return url


def create_dmca_notice_draft(
    host_abuse_email: str,
    target_infringing_url: str,
    original_asset_url: str,
    sender_email: str | None = None,
    store_domain: str | None = None,
    recipient_source: str = "provided",
) -> dict[str, str]:
    if recipient_source not in {"provided", "whois"}:
        raise ValueError("recipient_source must be 'provided' or 'whois'.")
    recipient = _validate_email_address(host_abuse_email)
    sender = _validate_email_address(
        sender_email
        or os.getenv("SENDER_LEGAL_EMAIL")
        or os.getenv("RESEND_FROM_EMAIL", "legal@alphaguardsuite.com")
    )
    infringing_url = _validate_http_url(target_infringing_url, "Infringing URL")
    asset_url = _validate_http_url(original_asset_url, "Original asset URL")

    infringing_host = urlsplit(infringing_url).hostname or ""
    safe_infringing_url = escape(infringing_url, quote=True)
    safe_asset_url = escape(asset_url, quote=True)
    safe_infringing_host = escape(infringing_host, quote=True)
    safe_owner = escape(store_domain or "the copyright owner", quote=True)
    safe_sender = escape(sender, quote=True)
    recipient_note = (
        "<p><strong>Recipient note:</strong> This address was suggested "
        "from WHOIS registration data and is not verified as an abuse contact. "
        "Confirm the recipient before dispatch.</p>"
        if recipient_source == "whois"
        else ""
    )

    notice_html = LEGAL_TEMPLATE_SOURCE
    for placeholder, value in (
        ("__OWNER_NAME__", safe_owner),
        ("__INFRINGING_HOST__", safe_infringing_host),
        ("__INFRINGING_URL__", safe_infringing_url),
        ("__ORIGINAL_URL__", safe_asset_url),
        ("__SENDER_ADDRESS__", safe_sender),
    ):
        notice_html = notice_html.replace(placeholder, value)
    notice_html, _ = notice_html.rsplit("</div>", 1)
    notice_html += recipient_note + "</div>"

    draft = DmcaNoticeDraft(
        recipient=recipient,
        sender=sender,
        subject=(
            "Notice of Copyright Infringement & Takedown Request - "
            f"{infringing_host}"
        ),
        html=notice_html,
    )
    result = asdict(draft)
    result["recipient_source"] = recipient_source
    result["template_hash"] = LEGAL_TEMPLATE_HASH
    return result


def preview_sample_notice() -> dict[str, str]:
    """Build a sample notice from dummy data and print it. Never sends email."""
    draft = create_dmca_notice_draft(
        host_abuse_email="abuse@example-host.test",
        target_infringing_url="https://example-pirate-site.test/stolen-product-image.jpg",
        original_asset_url="https://mock-merchant-store.test/products/original-image.jpg",
        sender_email="legal@example.test",
        store_domain="mock-merchant-store.test",
        recipient_source="whois",
    )
    print("PREVIEW ONLY - no email is sent.")
    print(f"To:      {draft['recipient']} (source: {draft['recipient_source']})")
    print(f"From:    {draft['sender']}")
    print(f"Subject: {draft['subject']}")
    print("-" * 60)
    print(draft["html"])
    return draft


if __name__ == "__main__":
    preview_sample_notice()
