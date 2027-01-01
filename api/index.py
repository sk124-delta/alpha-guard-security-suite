"""AlphaGuard API: the Vercel serverless entry point.

  GET  /api/health                              public: liveness check
  POST /api/v1/inspect-domain                   public: free-trial store check (read-only, SSRF-protected)
  POST /api/v1/auth/check-availability          public: input check before sign-up
  POST /api/v1/auth/register                    public: welcome email, saves the store for a verified session
  GET  /api/v1/me/stores                        authenticated: the caller's stores
  POST /api/v1/me/stores                        authenticated: adds a store for the caller
  GET  /api/v1/me/partners                      authenticated: the caller's authorized partners
  POST /api/v1/me/partners                      authenticated: adds a partner for the caller's store
  DELETE /api/v1/me/partners/{id}                authenticated: removes the caller's partner
  POST /api/v1/me/messages                      authenticated: saves and emails a support message
  GET  /api/v1/me/results                       authenticated: reviewed results for the caller
  GET  /api/v1/me/copies.csv                    authenticated: caller's copies as CSV
  POST /api/v1/me/notices/{id}/recheck          authenticated: manually rechecks a sent notice
  GET  /api/v1/me/report.pdf                    authenticated: caller's store report
  GET  /api/v1/me/notices/{id}/report.pdf       authenticated: caller's approved notice report
  POST /api/v1/me/notices/{id}/draft            authenticated: generates the caller's notice draft
  PATCH /api/v1/me/notices/{id}/body            authenticated: edits the caller's notice draft
  POST /api/v1/me/results/share                 authenticated: creates a time-limited results link
  GET  /api/v1/shared/{token}                   public: reads results through a time-limited share link
  POST /api/v1/webhooks/gumroad/{secret}        Gumroad purchase pings (verified with Gumroad)
  POST /api/send-reset                          public: password reset email (same reply for any address)
  GET  /api/v1/cron/scan                        read-only cron status
  POST /api/v1/cron/scan                        CRON_SECRET only: scans stores and sends copy alerts
  GET  /api/v1/cron/reports                     read-only cron status
  POST /api/v1/cron/reports                     CRON_SECRET only: emails weekly PDF reports
  GET  /api/v1/admin/notices                    admin only: notice review queue
  GET  /api/v1/admin/legal-template              admin only: legal template approval status
  POST /api/v1/admin/legal-template/approve      admin only: records lawyer approval of the template
  GET  /api/v1/admin/support-messages           admin only: newest support messages
  GET  /api/v1/admin/notices/{id}/review        admin only: review page data; GET never changes a notice
  GET  /api/v1/admin/notices/{id}/evidence.pdf  admin only: one-page notice evidence PDF
  POST /api/v1/admin/notices/{id}/contact       admin only: sets the abuse contact for a notice that lacks one
  POST /api/v1/scan/execute-takedown            admin only: saves a manual draft to the queue, never sends
  POST /api/v1/admin/notices/{id}/send          admin only: sends an APPROVED notice, once, with an audit trail
  GET  /api/health                              public: liveness check (listed again for clarity)

Notice dispatch requires owner authorization and admin approval. Notice decisions and sends are audited.
"""

import base64
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import re
import secrets
import sys
import time
from datetime import date, datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
from typing import Literal
from urllib.parse import urljoin, urlsplit

import requests
import resend
from cryptography.fernet import Fernet
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, EmailStr, Field, field_validator
from reportlab.lib import colors
from reportlab.lib.pagesizes import landscape, letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas as pdf_canvas
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

# Vercel runs this file from api/, so make the project root importable.
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from billing import BillingError, process_ping, secret_matches  # noqa: E402
from dmca_dispatcher import (  # noqa: E402
    DmcaDeliveryUnknownError,
    DmcaProviderRejectedError,
    LEGAL_TEMPLATE_HASH,
    create_dmca_notice_draft,
    lookup_whois_contact,
    send_dmca_notice,
)
from scanner import (  # noqa: E402
    _validate_public_url,
    compare_hashes,
    compute_image_hash,
    public_only_session,
    search_web_for_matches,
)

logger = logging.getLogger("alphaguard.api")
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

SUPABASE_URL = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_ANON_KEY = os.environ.get("SUPABASE_ANON_KEY", "").strip()
SUPABASE_SECRET_KEY = (
    os.environ.get("SUPABASE_SECRET_KEY") or os.environ.get("SUPABASE_SERVICE_ROLE_KEY") or ""
).strip()
RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "").strip()
MAIL_SENDER = (os.environ.get("AUTH_EMAIL_FROM") or os.environ.get("RESEND_FROM_EMAIL") or "").strip()
SUPPORT_EMAIL = (os.environ.get("SUPPORT_EMAIL") or "contact@alphaguardsuite.com").strip()
LEGAL_SENDER = (os.environ.get("SENDER_LEGAL_EMAIL") or "").strip()
RESET_PAGE_URL = os.environ.get(
    "PASSWORD_RESET_REDIRECT_URL", "https://www.alphaguardsuite.com/update-password"
).strip()
CRON_SECRET = os.environ.get("CRON_SECRET", "").strip()
SERPAPI_KEY = os.environ.get("SERPAPI_KEY", "").strip()
NOTICE_SENDING_ENABLED = os.environ.get("NOTICE_SENDING_ENABLED", "").strip() == "true"

ADMIN_ROLES = {"admin", "legal"}
MAX_BODY_BYTES = 4_000_000
MAX_REDIRECTS = 3
DISCLAIMER = "Similarity is not a legal determination. Review all evidence before sending."
NOTICE_TEXT_VERSION = "2026-12-01-v1"
# TODO: align these bands with the confirmed prices in src/site-config.js before launch.
TIER_BANDS = ((500, "Growth Tier"), (2000, "Pro Tier"))
ENTERPRISE_TIER = "Enterprise Tier"

# Scan limits. These cap SerpApi spend and keep each cron run inside the 60-second function limit.
MATCH_THRESHOLD = 90.0
MAX_STORES_PER_RUN = 5
MAX_IMAGES_PER_STORE = 3
MAX_IMAGES_PER_TRIAL_STORE = 3
MAX_IMAGES_PER_RUN = 15
SCAN_BUDGET_SECONDS = 40

IMAGE_SRC = re.compile(r"""<img\b[^>]*?\bsrc=["']([^"']+)["']""", re.IGNORECASE)
IMAGE_EXT = (".jpg", ".jpeg", ".png", ".webp")
DOMAIN_PATTERN = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)+")
UUID_PATTERN = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
UNKNOWN_USER_PHRASES = ("user not found", "no user found", "unable to find user", "user with this email")
GENERIC_RESET = {
    "status": "success",
    "success": True,
    "message": "If an account exists for that email, a reset link has been sent.",
}


class InspectRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


class AvailabilityRequest(BaseModel):
    email: EmailStr
    store_url: str = Field(default="", max_length=2048)


class RegisterRequest(BaseModel):
    email: EmailStr
    name: str = Field(default="User", max_length=120)
    store_url: str = Field(default="", max_length=2048)
    consent_ownership: bool = False
    consent_review: bool = False
    consent_terms: bool = False


class StoreRequest(BaseModel):
    store_url: str = Field(min_length=1, max_length=2048)


class SerpApiKeyRequest(BaseModel):
    api_key: str


class ShareRequest(BaseModel):
    store_id: str

    @field_validator("store_id")
    @classmethod
    def validate_store_id(cls, value: str) -> str:
        if not re.fullmatch(
            r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
            value,
            re.IGNORECASE,
        ):
            raise ValueError("store_id must be a UUID")
        return value


class ResetRequest(BaseModel):
    email: EmailStr


class ContactRequest(BaseModel):
    email: EmailStr


class PartnerRequest(BaseModel):
    partner_name: str = Field(min_length=1, max_length=120)
    partner_website: str = Field(min_length=1, max_length=2048)
    relationship: str = Field(default="", max_length=200)
    store_id: str


class SupportMessageRequest(BaseModel):
    topic: Literal["Copy alert", "Notice help", "Partner list", "Billing", "Other"]
    message: str = Field(min_length=1, max_length=2000)


class NoticeBodyRequest(BaseModel):
    body_text: str = Field(min_length=1, max_length=8000)


class LawyerReviewRequest(BaseModel):
    status: Literal["approved", "changes_requested"]
    reviewer_name: str = Field(min_length=1, max_length=120)
    template_hash: str = Field(min_length=64, max_length=64)


class LegalTemplateApprovalRequest(BaseModel):
    lawyer_name: str = Field(min_length=1, max_length=120)
    letter_reference: str = Field(min_length=1, max_length=200)
    approved_on: date
    template_hash: str

    @field_validator("lawyer_name", "letter_reference")
    @classmethod
    def validate_nonblank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("This field must not be blank.")
        return value


class ManualSendRequest(BaseModel):
    recipient_domain: str = Field(min_length=1, max_length=253)
    note: str = Field(default="", max_length=500)


class TakedownRequest(BaseModel):
    store_id: int = Field(ge=1)
    host_abuse_email: EmailStr
    target_infringing_url: str = Field(min_length=8, max_length=2048)
    infringing_image_url: str = Field(min_length=8, max_length=2048)
    original_image_url: str = Field(min_length=8, max_length=2048)
    platform: Literal["standard", "other"] = "standard"


# ---------- store inspection (free trial)

def normalize_domain(raw: str) -> str:
    value = (raw or "").strip().lower()
    if not value:
        raise ValueError("Enter a store URL, e.g. https://yourstore.com")
    if "://" not in value:
        value = "https://" + value
    host = (urlsplit(value).hostname or "").removeprefix("www.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("Enter a website domain, not an IP address.")
    if not DOMAIN_PATTERN.fullmatch(host):
        raise ValueError("Enter a valid store URL, e.g. https://yourstore.com")
    return host


def _normalize_partner_domain(raw: str) -> str:
    value = raw.strip()
    if "://" in value:
        parsed = urlsplit(value)
        if parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Enter a domain or HTTPS website URL.")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("Enter a domain or HTTPS website URL.") from exc
        if port not in (None, 443):
            raise ValueError("Enter a domain or HTTPS website URL.")
        host = parsed.hostname
    else:
        host = value
        if any(character in host for character in "/?#@:\\"):
            raise ValueError("Enter a domain or HTTPS website URL.")
    try:
        host = host.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Enter a valid website domain.") from exc
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("Enter a website domain, not an IP address.")
    if host.startswith("www."):
        host = host[4:]
    labels = host.split(".")
    if (
        len(host) > 253
        or len(labels) < 2
        or any(
            not label
            or len(label) > 63
            or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
            for label in labels
        )
    ):
        raise ValueError("Enter a valid website domain.")
    return host


def _partner_domains_for_store(store_id: str) -> set[str]:
    partners = _sb_request(
        "GET",
        "/rest/v1/authorized_partners",
        params={
            "store_id": f"eq.{store_id}",
            "deleted_at": "is.null",
            "select": "partner_website",
            "limit": "1000",
        },
    ) or []
    return {
        _normalize_partner_domain(str(partner.get("partner_website") or ""))
        for partner in partners
    }


def _notice_partner_match(
    store_id: str,
    target_url: str,
    partner_domains: set[str] | None = None,
) -> bool:
    host = urlsplit(target_url).hostname
    if not host:
        raise ValueError("Notice target URL has no domain.")
    domain = _normalize_partner_domain(host)
    if partner_domains is None:
        partner_domains = _partner_domains_for_store(store_id)
    return domain in partner_domains


def _notice_body_html(body_text: str) -> str:
    return "<p>" + html.escape(body_text).replace("\n", "<br>") + "</p>"


def _redact_message_for_admin(value: object) -> str:
    text = str(value or "")
    text = re.sub(
        r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
        "[redacted]",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(r"\bBearer\s+\S+", "Bearer [redacted]", text, flags=re.IGNORECASE)
    text = re.sub(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b", "[redacted]", text)
    for secret in (SUPABASE_SECRET_KEY, CRON_SECRET, SERPAPI_KEY, os.environ.get("KEY_ENCRYPTION_KEY", "")):
        if secret:
            text = text.replace(secret, "[redacted]")
    return text


def _same_site(url: str, domain: str) -> bool:
    host = (urlsplit(url).hostname or "").removeprefix("www.")
    return host == domain or host.endswith("." + domain)


def _get_text(session, url: str, domain: str) -> tuple[int, str, str]:
    """Fetch a page through the public-only session. Redirects are checked on every hop."""
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        _validate_public_url(current)
        response = session.get(current, timeout=(3, 10), allow_redirects=False, stream=True)
        if response.status_code in (301, 302, 303, 307, 308):
            location = response.headers.get("Location", "")
            response.close()
            current = urljoin(current, location)
            if not location or not _same_site(current, domain):
                raise ValueError("The store redirects to another website, which is not checked.")
            continue
        try:
            ctype = response.headers.get("Content-Type", "").lower()
            body = bytearray()
            for chunk in response.iter_content(chunk_size=64 * 1024):
                body.extend(chunk)
                if len(body) > MAX_BODY_BYTES:
                    break
            text = bytes(body[:MAX_BODY_BYTES]).decode("utf-8", errors="replace")
            return response.status_code, ctype, text
        finally:
            response.close()
    raise ValueError("The store redirects too many times.")


def _shopify_product_count(session, domain: str) -> int | None:
    try:
        status, ctype, text = _get_text(session, f"https://{domain}/products.json?limit=250", domain)
    except ValueError:
        return None
    if status != 200 or "json" not in ctype:
        return None
    try:
        products = json.loads(text).get("products")
    except (ValueError, AttributeError):
        return None
    if not isinstance(products, list):
        return None
    return sum(1 for p in products if isinstance(p, dict) and p.get("images"))


def _tier_for(count: int) -> str:
    for limit, name in TIER_BANDS:
        if count < limit:
            return name
    return ENTERPRISE_TIER


def inspect_store(domain: str) -> dict:
    base = f"https://{domain}/"
    with public_only_session() as session:
        shop_count = _shopify_product_count(session, domain)
        if shop_count:
            count, platform = shop_count, "Shopify store"
            note = "Counted products with images in the store's public catalog (first 250 products)."
        else:
            status, _, text = _get_text(session, base, domain)
            if status >= 400:
                return {"valid": False, "message": f"We could not read {domain} (HTTP {status})."}
            images = set()
            for src in IMAGE_SRC.findall(text):
                clean = src.split("?")[0]
                if clean.lower().endswith(IMAGE_EXT):
                    images.add(urljoin(base, clean))
            count, platform = len(images), None
            note = "Estimated from images on the homepage. The full catalog may be larger."

    if count < 1:
        return {"valid": False, "message": "No product images were found on this page."}
    return {
        "valid": True,
        "detected_category": platform,
        "catalog_images_indexed": count,
        "recommended_tier": _tier_for(count),
        "inspection_note": note,
    }


@app.post("/api/v1/inspect-domain")
def inspect_domain(body: InspectRequest):
    try:
        domain = normalize_domain(body.url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    try:
        return inspect_store(domain)
    except ValueError as exc:
        return {"valid": False, "message": str(exc)}
    except requests.RequestException:
        return {"valid": False, "message": f"We could not reach {domain}. Check the URL and try again."}


# ---------- sign-up helpers

@app.post("/api/v1/auth/check-availability")
def check_availability(body: AvailabilityRequest):
    if body.store_url.strip():
        try:
            normalize_domain(body.store_url)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {
        "status": "success",
        "available": True,
        "message": "Duplicate email addresses are rejected at sign-up.",
    }


# ---------- Supabase session checks

def _bearer_token(request: Request) -> str:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


def _supabase_user(token: str) -> dict | None:
    """Return the Supabase user for a valid access token, else None."""
    if not token or not SUPABASE_URL or not SUPABASE_ANON_KEY:
        return None
    try:
        response = requests.get(
            f"{SUPABASE_URL}/auth/v1/user",
            headers={"apikey": SUPABASE_ANON_KEY, "Authorization": f"Bearer {token}"},
            timeout=(3, 10),
        )
        if response.status_code != 200:
            return None
        user = response.json()
    except (requests.RequestException, ValueError):
        return None
    return user if isinstance(user, dict) and user.get("email") else None


def _require_admin(request: Request) -> dict:
    user = _supabase_user(_bearer_token(request))
    if user is None:
        raise HTTPException(status_code=401, detail="Sign in again to continue.")
    role = (user.get("app_metadata") or {}).get("role")
    if role not in ADMIN_ROLES:
        raise HTTPException(status_code=403, detail="Admin access required.")
    return user


def _send_mail(
    to: str,
    subject: str,
    html_body: str,
    attachments: list[dict[str, str]] | None = None,
    reply_to: str | None = None,
) -> object:
    if not RESEND_API_KEY or not MAIL_SENDER:
        raise RuntimeError("Email is not configured.")
    resend.api_key = RESEND_API_KEY
    message: dict[str, object] = {
        "from": f"AlphaGuard Security <{MAIL_SENDER}>",
        "to": [to],
        "subject": subject,
        "html": html_body,
    }
    if attachments:
        message["attachments"] = attachments
    if reply_to:
        message["reply_to"] = reply_to
    return resend.Emails.send(message)


# ---------- sign-up welcome and store registration

@app.post("/api/v1/auth/register")
def register(body: RegisterRequest, request: Request):
    if not body.consent_ownership or not body.consent_review or not body.consent_terms:
        raise HTTPException(status_code=422, detail="All three consent confirmations are required.")
    email = str(body.email).strip().lower()
    session_user = _supabase_user(_bearer_token(request))
    if not session_user or not session_user.get("id"):
        raise HTTPException(status_code=401, detail="Sign in to complete registration.")
    verified = str(session_user.get("email", "")).strip().lower()
    if verified != email:
        raise HTTPException(status_code=403, detail="The signed-in account does not match this registration.")
    sent = False
    _sb_request(
        "POST",
        "/rest/v1/consents",
        params={"on_conflict": "user_id,terms_version"},
        json={
            "user_id": session_user["id"],
            "email": email,
            "terms_version": "2026-12-01",
            "consent_ownership": body.consent_ownership,
            "consent_review": body.consent_review,
            "consent_terms": body.consent_terms,
            "accepted_at": datetime.now(timezone.utc).isoformat(),
            "ip_hint": "",
        },
        prefer="resolution=ignore-duplicates,return=minimal",
    )
    try:
        _send_mail(
            email,
            "Welcome to AlphaGuard Security Suite",
            f"<h2>Welcome {html.escape(body.name)}!</h2>"
            "<p>Your trial account has been created.</p>",
        )
        sent = True
    except Exception:
        logger.warning("Welcome email failed")
    if body.store_url.strip():
        try:
            domain = normalize_domain(body.store_url)
            existing_stores = _sb_request(
                "GET",
                "/rest/v1/stores",
                params={
                    "user_id": f"eq.{session_user['id']}",
                    "select": "id,store_url",
                    "limit": "6",
                },
            ) or []
            if any(store.get("store_url") == domain for store in existing_stores):
                logger.info("Sign-up store already exists; duplicate insert skipped")
            elif len(existing_stores) >= 5:
                logger.warning("Store limit reached during sign-up")
            else:
                _sb_request(
                    "POST",
                    "/rest/v1/stores",
                    json={
                        "user_id": session_user["id"],
                        "store_url": domain,
                        "trial_ends_at": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(),
                    },
                    prefer="return=minimal",
                )
        except (ValueError, HTTPException):
            logger.warning("Store was not saved at sign-up")
    return {
        "status": "success",
        "success": True,
        "message": "Account recorded.",
        "email_dispatched": sent,
        "role": "customer",
    }


# ---------- payments (Gumroad)

@app.post("/api/v1/webhooks/gumroad/{secret}")
async def gumroad_webhook(secret: str, request: Request):
    # Gumroad sends form-encoded pings.
    if not secret_matches(secret):
        raise HTTPException(status_code=404, detail="Not found.")
    form = dict((await request.form()).items())
    try:
        return process_ping(form)
    except BillingError as exc:
        logger.warning("Gumroad ping not applied: %s", exc)
        # 503 makes Gumroad retry, so a temporary Supabase or Gumroad outage doesn't lose the sale.
        raise HTTPException(status_code=503, detail="Could not apply the purchase yet.")


# ---------- password reset

def _recovery_link(email: str) -> str | None:
    if not SUPABASE_URL or not SUPABASE_SECRET_KEY:
        raise RuntimeError("Password reset is not configured.")
    response = requests.post(
        f"{SUPABASE_URL}/auth/v1/admin/generate_link",
        headers={
            "apikey": SUPABASE_SECRET_KEY,
            "Authorization": f"Bearer {SUPABASE_SECRET_KEY}",
            "Content-Type": "application/json",
        },
        json={"type": "recovery", "email": email, "redirect_to": RESET_PAGE_URL},
        timeout=(3, 10),
    )
    text = (response.text or "").lower()
    if response.status_code in (400, 404, 422) and any(p in text for p in UNKNOWN_USER_PHRASES):
        return None  # unknown address: the caller still gets the generic reply
    response.raise_for_status()
    body = response.json()
    if not isinstance(body, dict):
        raise RuntimeError("Unexpected response from the auth service.")
    link = body.get("action_link") or (body.get("properties") or {}).get("action_link")
    if not isinstance(link, str) or not link:
        raise RuntimeError("No recovery link returned.")
    return link


@app.post("/api/send-reset")
def send_reset(body: ResetRequest):
    email = str(body.email).strip().lower()
    try:
        link = _recovery_link(email)
        if link is None:
            return GENERIC_RESET
        _send_mail(
            email,
            "Reset your AlphaGuard password",
            '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
            'style="width:100%;background-color:#111111;padding:32px 16px;">'
            '<tr><td align="center">'
            '<table role="presentation" width="560" cellpadding="0" cellspacing="0" '
            'style="max-width:560px;width:100%;background-color:#1c1b18;border:1px solid #2a2823;padding:32px;">'
            '<tr><td>'
            '<h1 style="margin:0 0 16px;font-size:22px;font-weight:bold;color:#f4efe6;">'
            'Reset your password</h1>'
            '<p style="margin:0 0 24px;color:#f4efe6;font-size:15px;line-height:1.5;">'
            'We received a request to reset your password. Follow the link below to choose a new one.</p>'
            f'<a href="{html.escape(link, quote=True)}" '
            'style="display:inline-block;background-color:#b3261e;color:#ffffff;'
            'font-weight:bold;padding:12px 24px;border-radius:6px;text-decoration:none;">'
            'Reset Password</a>'
            '<p style="margin:24px 0 0;color:#a8a296;font-size:12px;">'
            'If you did not request this, you can ignore this email.</p>'
            '</td></tr></table>'
            '</td></tr></table>',
        )
        return GENERIC_RESET
    except Exception:
        logger.exception("send-reset failed")
        raise HTTPException(
            status_code=503,
            detail="Could not send a password reset email. Please try again later.",
        )


# ---------- database access (Supabase REST, server side only; the secret key never reaches the browser)

def _sb_request(method: str, path: str, *, json=None, params=None, prefer: str | None = None):
    if not SUPABASE_URL or not SUPABASE_SECRET_KEY:
        raise HTTPException(status_code=503, detail="Database is not configured.")
    headers = {
        "apikey": SUPABASE_SECRET_KEY,
        "Authorization": f"Bearer {SUPABASE_SECRET_KEY}",
        "Content-Type": "application/json",
    }
    if prefer:
        headers["Prefer"] = prefer
    try:
        response = requests.request(
            method,
            f"{SUPABASE_URL}{path}",
            headers=headers,
            json=json,
            params=params,
            timeout=(3, 10),
        )
    except requests.RequestException as exc:
        raise HTTPException(status_code=503, detail="Database is unreachable.") from exc
    if response.status_code >= 400:
        logger.error("Database %s %s returned HTTP %s", method, path, response.status_code)
        raise HTTPException(status_code=502, detail="Database request failed.")
    return response.json() if response.content else None


def _fernet() -> Fernet:
    key = os.environ.get("KEY_ENCRYPTION_KEY", "")
    if not key:
        raise RuntimeError("Key storage is not configured.")
    return Fernet(key.encode("ascii"))


def _encrypt_key(plain: str) -> str:
    return _fernet().encrypt(plain.encode("utf-8")).decode("ascii")


def _decrypt_key(token: str) -> str:
    return _fernet().decrypt(token.encode("ascii")).decode("utf-8")


def _key_last4(plain: str) -> str:
    return plain[-4:]


def _audit(actor: str, action: str, target_id: str) -> None:
    _sb_request(
        "POST",
        "/rest/v1/admin_audit_log",
        json={"actor": actor or "unknown", "action": action, "target_id": str(target_id)},
        prefer="return=minimal",
    )


def _latest_legal_template_approval(template_hash: str) -> dict | None:
    rows = _sb_request(
        "GET",
        "/rest/v1/legal_template_approvals",
        params={
            "template_hash": f"eq.{template_hash}",
            "select": "id,template_hash,lawyer_name,letter_reference,approved_on,recorded_by,recorded_at",
            "order": "recorded_at.desc",
            "limit": "1",
        },
    ) or []
    return rows[0] if rows else None


def _require_signed_in_user(request: Request) -> dict:
    user = _supabase_user(_bearer_token(request))
    if user is None or not user.get("id"):
        raise HTTPException(status_code=401, detail="Sign in again to continue.")
    return user


@app.get("/api/v1/me/stores")
def my_stores(request: Request):
    user = _supabase_user(_bearer_token(request))
    if user is None or not user.get("id"):
        return []
    rows = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={
            "user_id": f"eq.{user['id']}",
            "select": "id,store_url,trial_ends_at,active",
            "order": "id.asc",
            "limit": "100",
        },
    )
    return rows or []


@app.post("/api/v1/me/stores")
def add_my_store(body: StoreRequest, request: Request):
    user = _require_signed_in_user(request)
    try:
        domain = normalize_domain(body.store_url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    stores = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={
            "user_id": f"eq.{user['id']}",
            "select": "id,store_url",
            "limit": "6",
        },
    ) or []
    if any(store.get("store_url") == domain for store in stores):
        raise HTTPException(status_code=409, detail="That domain is already on your account.")
    if len(stores) >= 5:
        raise HTTPException(status_code=409, detail="An account can have up to 5 stores.")

    created = _sb_request(
        "POST",
        "/rest/v1/stores",
        json={
            "user_id": user["id"],
            "store_url": domain,
            "trial_ends_at": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(),
            "active": True,
        },
        prefer="return=representation",
    )
    if not created:
        raise HTTPException(status_code=502, detail="Could not add the store.")
    store = created[0]
    return {
        "id": store.get("id"),
        "store_url": store.get("store_url"),
        "trial_ends_at": store.get("trial_ends_at"),
        "active": store.get("active"),
    }


def _owned_store(store_id: str, user_id: str) -> dict:
    stores = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={
            "id": f"eq.{store_id}",
            "user_id": f"eq.{user_id}",
            "select": "id,serpapi_key_ciphertext,serpapi_key_last4,serpapi_key_source",
            "limit": "1",
        },
    ) or []
    if not stores:
        raise HTTPException(status_code=404, detail="Store not found.")
    return stores[0]


@app.get("/api/v1/me/partners")
def my_partners(request: Request):
    user = _require_signed_in_user(request)
    rows = _sb_request(
        "GET",
        "/rest/v1/authorized_partners",
        params={
            "user_id": f"eq.{user['id']}",
            "deleted_at": "is.null",
            "select": "id,partner_name,partner_website,relationship,verified,created_at",
            "order": "created_at.desc",
            "limit": "1000",
        },
    ) or []
    return rows


@app.post("/api/v1/me/partners")
def add_my_partner(body: PartnerRequest, request: Request):
    user = _require_signed_in_user(request)
    if not UUID_PATTERN.fullmatch(body.store_id):
        raise HTTPException(status_code=404, detail="Store not found.")
    partner_name = body.partner_name.strip()
    relationship = body.relationship.strip()
    if not partner_name or len(partner_name) > 120 or len(relationship) > 200:
        raise HTTPException(status_code=422, detail="Partner details are invalid.")
    try:
        partner_domain = _normalize_partner_domain(body.partner_website)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    stores = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={
            "id": f"eq.{body.store_id}",
            "user_id": f"eq.{user['id']}",
            "select": "id",
            "limit": "1",
        },
    ) or []
    if not stores:
        raise HTTPException(status_code=404, detail="Store not found.")

    existing = _sb_request(
        "GET",
        "/rest/v1/authorized_partners",
        params={
            "store_id": f"eq.{body.store_id}",
            "user_id": f"eq.{user['id']}",
            "deleted_at": "is.null",
            "select": "partner_website",
            "limit": "21",
        },
    ) or []
    if len(existing) >= 20:
        raise HTTPException(status_code=409, detail="A store can have up to 20 authorized partners.")
    if any(
        _normalize_partner_domain(str(row.get("partner_website") or "")) == partner_domain
        for row in existing
    ):
        raise HTTPException(status_code=409, detail="That partner domain is already listed for this store.")

    created = _sb_request(
        "POST",
        "/rest/v1/authorized_partners",
        json={
            "user_id": user["id"],
            "store_id": body.store_id,
            "partner_name": partner_name,
            "partner_website": partner_domain,
            "relationship": relationship or None,
            "verified": False,
        },
        prefer="return=representation",
    )
    if not created:
        raise HTTPException(status_code=502, detail="Could not add the partner.")
    partner = created[0]
    return {
        "id": partner.get("id"),
        "partner_name": partner.get("partner_name"),
        "partner_website": partner.get("partner_website"),
        "relationship": partner.get("relationship"),
        "verified": partner.get("verified"),
        "created_at": partner.get("created_at"),
    }


@app.delete("/api/v1/me/partners/{partner_id}")
def delete_my_partner(partner_id: str, request: Request):
    user = _require_signed_in_user(request)
    if not UUID_PATTERN.fullmatch(partner_id):
        raise HTTPException(status_code=404, detail="Partner not found.")
    deleted = _sb_request(
        "PATCH",
        "/rest/v1/authorized_partners",
        params={
            "id": f"eq.{partner_id}",
            "user_id": f"eq.{user['id']}",
            "deleted_at": "is.null",
        },
        json={"deleted_at": datetime.now(timezone.utc).isoformat()},
        prefer="return=representation",
    )
    if not deleted:
        raise HTTPException(status_code=404, detail="Partner not found.")
    return {"status": "removed"}


@app.post("/api/v1/me/messages")
def send_my_message(body: SupportMessageRequest, request: Request):
    user = _require_signed_in_user(request)
    message_text = body.message.strip()
    if not message_text or len(message_text) > 2000:
        raise HTTPException(status_code=422, detail="message must contain 1 to 2000 characters.")
    sender_email = str(user.get("email") or "").strip()
    if not sender_email:
        raise HTTPException(status_code=401, detail="Sign in again to continue.")

    hour_ago = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    recent = _sb_request(
        "GET",
        "/rest/v1/support_messages",
        params={
            "user_id": f"eq.{user['id']}",
            "created_at": f"gte.{hour_ago}",
            "select": "id",
            "limit": "3",
        },
    ) or []
    if len(recent) >= 3:
        raise HTTPException(status_code=429, detail="You have sent several messages this hour. Please wait before sending another.")

    stores = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={
            "user_id": f"eq.{user['id']}",
            "select": "store_url",
            "order": "id.asc",
            "limit": "1",
        },
    ) or []
    store_url = stores[0].get("store_url") if stores else None
    inserted = _sb_request(
        "POST",
        "/rest/v1/support_messages",
        json={
            "user_id": user["id"],
            "sender_email": sender_email,
            "store_url": store_url,
            "topic": body.topic,
            "message": message_text,
        },
        prefer="return=representation",
    )
    if not inserted:
        raise HTTPException(status_code=502, detail="Could not save your message.")

    subject_store = str(store_url or "no store").replace("\r", " ").replace("\n", " ")
    email_body = (
        "<p>New support message</p>"
        f"<p><strong>Topic:</strong> {html.escape(body.topic)}</p>"
        f"<p><strong>Sender:</strong> {html.escape(sender_email)}</p>"
        f"<p><strong>Store:</strong> {html.escape(str(store_url or 'no store'))}</p>"
        f"<p><strong>Message:</strong><br>{html.escape(message_text).replace(chr(10), '<br>')}</p>"
    )
    try:
        response = _send_mail(
            SUPPORT_EMAIL,
            f"[AlphaGuard] {body.topic}: {subject_store}",
            email_body,
            reply_to=sender_email,
        )
        if not (isinstance(response, dict) and response.get("id")):
            raise RuntimeError("Resend returned no message id.")
    except Exception as exc:
        logger.warning("Support message email delivery failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=502,
            detail="Message saved, but the email could not be sent. We will follow up.",
        ) from None
    return {"status": "sent"}


def _verify_serpapi_key(api_key: str) -> None:
    try:
        response = requests.get(
            "https://serpapi.com/search",
            params={
                "engine": "google",
                "q": "AlphaGuard API key validation",
                "num": "1",
                "api_key": api_key,
            },
            timeout=(5, 10),
            allow_redirects=False,
        )
    except requests.RequestException:
        raise HTTPException(status_code=503, detail="Could not verify this SerpApi key right now.") from None

    if response.status_code in {400, 401, 403, 422}:
        raise HTTPException(status_code=422, detail="This SerpApi key was not accepted.")
    if response.status_code != 200:
        raise HTTPException(status_code=503, detail="Could not verify this SerpApi key right now.")
    try:
        result = response.json()
    except ValueError:
        raise HTTPException(status_code=503, detail="Could not verify this SerpApi key right now.") from None
    if not isinstance(result, dict):
        raise HTTPException(status_code=503, detail="Could not verify this SerpApi key right now.")
    search_metadata = result.get("search_metadata")
    if result.get("error") or (
        isinstance(search_metadata, dict) and search_metadata.get("status") == "Error"
    ):
        raise HTTPException(status_code=422, detail="This SerpApi key was not accepted.")
    if not isinstance(search_metadata, dict) or search_metadata.get("status") != "Success":
        raise HTTPException(status_code=503, detail="Could not verify this SerpApi key right now.")


@app.post("/api/v1/me/stores/{store_id}/serpapi-key")
def save_store_serpapi_key(store_id: str, body: SerpApiKeyRequest, request: Request):
    user = _require_signed_in_user(request)
    _owned_store(store_id, user["id"])
    api_key = body.api_key.strip()
    if not 20 <= len(api_key) <= 128:
        raise HTTPException(status_code=422, detail="SerpApi keys must be 20 to 128 characters.")

    try:
        _fernet()
    except (RuntimeError, ValueError, UnicodeEncodeError):
        raise HTTPException(status_code=503, detail="Key storage is not configured.") from None
    _verify_serpapi_key(api_key)
    try:
        ciphertext = _encrypt_key(api_key)
    except (RuntimeError, ValueError, UnicodeEncodeError):
        raise HTTPException(status_code=503, detail="Key storage is not configured.") from None

    updated = _sb_request(
        "PATCH",
        "/rest/v1/stores",
        params={"id": f"eq.{store_id}", "user_id": f"eq.{user['id']}"},
        json={
            "serpapi_key_ciphertext": ciphertext,
            "serpapi_key_last4": _key_last4(api_key),
            "serpapi_key_source": "customer",
        },
        prefer="return=representation",
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Store not found.")
    _audit(user["id"], "serpapi_key:saved", store_id)
    return {"status": "saved", "last4": _key_last4(api_key)}


@app.delete("/api/v1/me/stores/{store_id}/serpapi-key")
def remove_store_serpapi_key(store_id: str, request: Request):
    user = _require_signed_in_user(request)
    _owned_store(store_id, user["id"])
    updated = _sb_request(
        "PATCH",
        "/rest/v1/stores",
        params={"id": f"eq.{store_id}", "user_id": f"eq.{user['id']}"},
        json={
            "serpapi_key_ciphertext": None,
            "serpapi_key_last4": None,
            "serpapi_key_source": "platform",
        },
        prefer="return=representation",
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Store not found.")
    _audit(user["id"], "serpapi_key:removed", store_id)
    return {"status": "removed"}


@app.get("/api/v1/me/stores/{store_id}/serpapi-key-status")
def store_serpapi_key_status(store_id: str, request: Request):
    user = _require_signed_in_user(request)
    store = _owned_store(store_id, user["id"])
    source = store.get("serpapi_key_source") or "platform"
    if source == "customer":
        if not store.get("serpapi_key_ciphertext") or not store.get("serpapi_key_last4"):
            raise HTTPException(status_code=503, detail="Stored key status is unavailable.")
        return {"source": "customer", "last4": store["serpapi_key_last4"]}
    if source != "platform":
        raise HTTPException(status_code=503, detail="Stored key status is unavailable.")
    return {"source": source, "last4": None}


def _all_notice_rows(params: dict) -> list:
    rows = []
    offset = 0
    while True:
        page = _sb_request(
            "GET",
            "/rest/v1/notice_reviews",
            params={**params, "limit": "1000", "offset": str(offset)},
        ) or []
        rows.extend(page)
        if len(page) < 1000:
            return rows
        offset += len(page)


def _owner_result_notices(user_id: str) -> list:
    stores = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={"user_id": f"eq.{user_id}", "select": "id", "limit": "1000"},
    ) or []
    store_ids = [str(store["id"]) for store in stores if store.get("id") is not None]
    if not store_ids:
        return []

    return _all_notice_rows({
        "store_id": f"in.({','.join(store_ids)})",
        "status": "in.(ready,draft,client_authorized,approved,rejected,sending,sent,send_failed,needs_contact)",
        "select": (
            "id,store_id,target_url,original_url,score,status,created_at,sent_at,body_text,"
            "body_hash,client_authorized_at,admin_approved_at,recheck_status,recheck_at,"
            "lawyer_review_status,lawyer_review_name,manual_sent_at"
        ),
        "order": "created_at.desc,id.desc",
    })


@app.get("/api/v1/me/results")
def my_results(request: Request):
    user = _require_signed_in_user(request)
    notices = _owner_result_notices(user["id"])
    if not notices:
        return []

    notice_ids = [str(notice["id"]) for notice in notices if notice.get("id") is not None]
    audit_by_notice = {}
    if notice_ids:
        allowed_actions = [
            "draft_created",
            "notice:approved",
            "send_authorized",
            "sent",
            "send_failed",
            "send_unknown",
        ]
        for offset in range(0, len(notice_ids), 100):
            batch_ids = notice_ids[offset:offset + 100]
            audit_rows = _sb_request(
                "GET",
                "/rest/v1/admin_audit_log",
                params={
                    "target_id": f"in.({','.join(batch_ids)})",
                    "action": f"in.({','.join(allowed_actions)})",
                    "select": "target_id,action,created_at",
                    "order": "created_at.asc",
                    "limit": "1000",
                },
            ) or []
            for entry in audit_rows:
                target_id = str(entry.get("target_id", ""))
                action = entry.get("action")
                if action not in allowed_actions or target_id not in batch_ids:
                    continue
                audit_by_notice.setdefault(target_id, []).append({
                    "action": action,
                    "created_at": entry.get("created_at"),
                })

    return [
        {
            "id": notice.get("id"),
            "target_url": notice.get("target_url"),
            "original_url": notice.get("original_url"),
            "score": notice.get("score"),
            "status": notice.get("status"),
            "created_at": notice.get("created_at"),
            "sent_at": notice.get("sent_at"),
            "has_body": bool(notice.get("body_text")),
            "body_text": notice.get("body_text"),
            "body_hash": notice.get("body_hash"),
            "client_authorized_at": notice.get("client_authorized_at"),
            "admin_approved_at": notice.get("admin_approved_at"),
            "recheck_status": notice.get("recheck_status"),
            "recheck_at": notice.get("recheck_at"),
            "lawyer_review_status": notice.get("lawyer_review_status"),
            "lawyer_review_name": notice.get("lawyer_review_name"),
            "manual_sent_at": notice.get("manual_sent_at"),
            "history": audit_by_notice.get(str(notice.get("id")), []),
        }
        for notice in notices
    ]


@app.get("/api/v1/me/copies.csv")
def my_copies_csv(request: Request):
    user = _require_signed_in_user(request)
    notices = _owner_result_notices(user["id"])
    fields = (
        "target_url",
        "original_url",
        "score",
        "status",
        "created_at",
        "sent_at",
        "recheck_status",
    )
    rows = [fields]
    rows.extend(
        tuple(notice.get(field) for field in fields)
        for notice in notices
    )
    content = "\r\n".join(
        ",".join(
            '"' + ("" if value is None else str(value)).replace('"', '""') + '"'
            for value in row
        )
        for row in rows
    ) + "\r\n"
    return Response(
        content=content,
        media_type="text/csv",
        headers={
            "Content-Disposition": 'attachment; filename="alphaguard-copies.csv"',
            "Cache-Control": "no-store",
        },
    )


@app.get("/api/v1/me/notices/pending-approval")
def my_notices_pending_approval(request: Request):
    user = _require_signed_in_user(request)
    stores = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={"user_id": f"eq.{user['id']}", "select": "id", "limit": "1000"},
    ) or []
    store_ids = [str(store["id"]) for store in stores if store.get("id") is not None]
    if not store_ids:
        return []

    notices = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={
            "store_id": f"in.({','.join(store_ids)})",
            "status": "eq.approved",
            "client_approved_at": "is.null",
            "select": "id,target_url,original_url,score,created_at",
            "order": "created_at.desc",
            "limit": "1000",
        },
    ) or []
    return JSONResponse(content=notices, headers={"Cache-Control": "no-store"})


@app.post("/api/v1/me/notices/{notice_id}/recheck")
def recheck_my_notice(notice_id: str, request: Request):
    user = _require_signed_in_user(request)
    if not UUID_PATTERN.fullmatch(notice_id):
        raise HTTPException(status_code=404, detail="Notice not found.")

    notices = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "select": "id,store_id,target_url,status",
            "limit": "1",
        },
    ) or []
    if not notices:
        raise HTTPException(status_code=404, detail="Notice not found.")
    notice = notices[0]

    stores = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={
            "id": f"eq.{notice.get('store_id')}",
            "select": "id,user_id",
            "limit": "1",
        },
    ) or []
    if not stores or stores[0].get("user_id") != user["id"]:
        raise HTTPException(status_code=404, detail="Notice not found.")
    if notice.get("status") != "sent":
        raise HTTPException(status_code=409, detail="Only sent notices can be rechecked.")

    recheck_status = "unreachable"
    try:
        target_url = notice.get("target_url")
        if not isinstance(target_url, str):
            raise ValueError("Target URL is unavailable.")
        _validate_public_url(target_url)
        with public_only_session() as session:
            with session.get(
                target_url,
                timeout=10,
                allow_redirects=False,
                stream=True,
            ) as response:
                if response.status_code == 200:
                    recheck_status = "still live"
                elif response.status_code in {404, 410}:
                    recheck_status = "removed"
    except (requests.RequestException, ValueError):
        recheck_status = "unreachable"

    recheck_at = datetime.now(timezone.utc).isoformat()
    updated = _sb_request(
        "PATCH",
        "/rest/v1/notice_reviews",
        params={"id": f"eq.{notice_id}", "status": "eq.sent"},
        json={"recheck_status": recheck_status, "recheck_at": recheck_at},
        prefer="return=representation",
    )
    if not updated:
        raise HTTPException(status_code=409, detail="The sent notice could not be rechecked.")
    _audit(user["id"], "recheck:manual", notice_id)
    return {"status": recheck_status, "recheck_at": recheck_at}


@app.post("/api/v1/me/notices/{notice_id}/approve")
def approve_my_notice(notice_id: str, request: Request):
    user = _require_signed_in_user(request)
    if not UUID_PATTERN.fullmatch(notice_id):
        raise HTTPException(status_code=404, detail="Notice not found.")

    notices = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "select": "id,store_id,status,client_approved_at",
            "limit": "1",
        },
    ) or []
    if not notices:
        raise HTTPException(status_code=404, detail="Notice not found.")
    notice = notices[0]

    stores = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={
            "id": f"eq.{notice.get('store_id')}",
            "user_id": f"eq.{user['id']}",
            "select": "id",
            "limit": "1",
        },
    ) or []
    if not stores:
        raise HTTPException(status_code=404, detail="Notice not found.")
    if notice.get("status") != "approved":
        raise HTTPException(status_code=409, detail="AlphaGuard has not approved this notice yet.")
    if notice.get("client_approved_at"):
        return {"status": "approved_by_client"}

    updated = _sb_request(
        "PATCH",
        "/rest/v1/notice_reviews",
        params={"id": f"eq.{notice_id}", "client_approved_at": "is.null"},
        json={
            "client_approved_at": datetime.now(timezone.utc).isoformat(),
            "client_approved_by": user["id"],
            "approval_version": NOTICE_TEXT_VERSION,
        },
        prefer="return=representation",
    )
    if not updated:
        raise HTTPException(status_code=409, detail="This notice has already been approved.")
    _audit(user["id"], "client:approved", notice_id)
    return {"status": "approved_by_client"}


@app.post("/api/v1/me/notices/{notice_id}/authorize")
def authorize_my_notice(notice_id: str, request: Request):
    user = _require_signed_in_user(request)
    if not UUID_PATTERN.fullmatch(notice_id):
        raise HTTPException(status_code=404, detail="Notice not found.")

    notices = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "select": "id,store_id,body_text,body_hash,sent_at,client_authorized_at,authorized_body_hash",
            "limit": "1",
        },
    ) or []
    if not notices:
        raise HTTPException(status_code=404, detail="Notice not found.")
    notice = notices[0]

    stores = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={
            "id": f"eq.{notice.get('store_id')}",
            "select": "id,user_id",
            "limit": "1",
        },
    ) or []
    if not stores or stores[0].get("user_id") != user["id"]:
        raise HTTPException(status_code=404, detail="Notice not found.")
    if notice.get("sent_at") is not None:
        raise HTTPException(status_code=409, detail="A sent notice cannot be authorized.")
    if not isinstance(notice.get("body_text"), str) or not notice["body_text"].strip():
        raise HTTPException(status_code=409, detail="The notice draft must be reviewed before authorization.")

    body_hash = notice.get("body_hash")
    if not isinstance(body_hash, str) or not body_hash or body_hash != hashlib.sha256(
        notice["body_text"].encode("utf-8")
    ).hexdigest():
        raise HTTPException(
            status_code=409,
            detail="The notice text has changed since it was prepared. Prepare the notice again before authorizing.",
        )
    if notice.get("client_authorized_at") is not None:
        if notice.get("authorized_body_hash") != body_hash:
            raise HTTPException(
                status_code=409,
                detail="The notice text has changed since it was prepared. Prepare the notice again before authorizing.",
            )
        return {"status": "authorized", "body_hash": body_hash}
    updated = _sb_request(
        "PATCH",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "client_authorized_at": "is.null",
            "sent_at": "is.null",
        },
        json={
            "client_authorized_at": datetime.now(timezone.utc).isoformat(),
            "client_authorized_by": user["id"],
            "authorized_body_hash": body_hash,
        },
        prefer="return=representation",
    )
    if not updated:
        raise HTTPException(status_code=409, detail="This notice has already been authorized or sent.")
    _audit(user["id"], "client:authorized", notice_id)
    return {"status": "authorized", "body_hash": body_hash}


@app.post("/api/v1/me/results/share")
def create_result_share(body: ShareRequest, request: Request):
    user = _require_signed_in_user(request)
    stores = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={
            "id": f"eq.{body.store_id}",
            "user_id": f"eq.{user['id']}",
            "select": "id",
            "limit": "1",
        },
    ) or []
    if not stores:
        raise HTTPException(status_code=404, detail="Store not found.")

    token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(days=14)
    _sb_request(
        "POST",
        "/rest/v1/result_shares",
        json={
            "token_hash": hashlib.sha256(token.encode("utf-8")).hexdigest(),
            "user_id": user["id"],
            "store_id": body.store_id,
            "expires_at": expires_at.isoformat(),
            "revoked": False,
        },
        prefer="return=minimal",
    )
    return JSONResponse(
        content={"token": token, "expires_at": expires_at.isoformat()},
        headers={"Cache-Control": "no-store"},
    )


@app.get("/api/v1/shared/{token}")
def shared_results(token: str, request: Request):
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    shares = _sb_request(
        "GET",
        "/rest/v1/result_shares",
        params={
            "token_hash": f"eq.{token_hash}",
            "revoked": "eq.false",
            "expires_at": f"gt.{datetime.now(timezone.utc).isoformat()}",
            "select": "store_id,expires_at,revoked",
            "limit": "1",
        },
    ) or []
    if not shares:
        raise HTTPException(status_code=404, detail="Share link not found.")

    share = shares[0]
    expires_at = share.get("expires_at")
    if not isinstance(expires_at, str):
        raise HTTPException(status_code=404, detail="Share link not found.")
    try:
        expiry = datetime.fromisoformat(
            expires_at[:-1] + "+00:00" if expires_at.endswith("Z") else expires_at
        )
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
    except ValueError:
        raise HTTPException(status_code=404, detail="Share link not found.") from None
    if share.get("revoked") is not False or expiry <= datetime.now(timezone.utc):
        raise HTTPException(status_code=404, detail="Share link not found.")
    if share.get("store_id") is None:
        raise HTTPException(status_code=404, detail="Share link not found.")

    notices = _all_notice_rows({
        "store_id": f"eq.{share['store_id']}",
        "status": "in.(ready,draft,client_authorized,approved,rejected,sending,sent,send_failed,needs_contact)",
        "select": "id,target_url,original_url,score,status,created_at,sent_at,body_hash,recheck_status",
        "order": "created_at.desc,id.desc",
    })
    copy_statuses = {
        "ready", "draft", "client_authorized", "approved", "rejected",
        "sending", "sent", "send_failed", "needs_contact",
    }
    copies = []
    sent = []
    for notice in notices:
        if notice.get("status") not in copy_statuses:
            continue
        copies.append({
            "id": notice.get("id"),
            "target_url": notice.get("target_url"),
            "original_url": notice.get("original_url"),
            "score": notice.get("score"),
            "status": notice.get("status"),
            "created_at": notice.get("created_at"),
            "sent_at": notice.get("sent_at"),
            "has_body": bool(notice.get("body_hash")),
        })
        if notice.get("status") == "sent":
            sent.append({
                "id": notice.get("id"),
                "target_url": notice.get("target_url"),
                "original_url": notice.get("original_url"),
                "score": notice.get("score"),
                "status": "sent",
                "sent_at": notice.get("sent_at"),
                "recheck_status": notice.get("recheck_status"),
            })
    if "text/html" in request.headers.get("accept", "").lower():
        def escaped(value):
            return html.escape("" if value is None else str(value), quote=True)

        def linked_url(value):
            raw = "" if value is None else str(value)
            label = escaped(raw or "—")
            try:
                parsed = urlsplit(raw)
            except ValueError:
                return label
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
                return label
            return f'<a href="{escaped(raw)}">{label}</a>'

        rows = copies if copies else sent
        table_rows = "".join(
            "<tr>"
            f"<td>{linked_url(copy.get('target_url'))}</td>"
            f"<td>{linked_url(copy.get('original_url'))}</td>"
            f"<td>{escaped(copy.get('score')) if copy.get('score') is not None else '—'}</td>"
            f"<td>{escaped(copy.get('status')) if copy.get('status') is not None else '—'}</td>"
            "</tr>"
            for copy in rows
        )
        empty_message = (
            "<p>No copies have been recorded for this store yet.</p>"
            if not copies and not sent
            else ""
        )
        content = (
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            "<title>Copies found for this store</title></head><body>"
            "<h1>Copies found for this store</h1>"
            "<table><thead><tr><th>Copy</th><th>Original</th>"
            "<th>Similarity</th><th>Status</th></tr></thead>"
            f"<tbody>{table_rows}</tbody></table>{empty_message}"
            "</body></html>"
        )
        return Response(content=content, media_type="text/html", headers={"Cache-Control": "no-store"})
    return JSONResponse(content={"copies": copies, "sent": sent}, headers={"Cache-Control": "no-store"})


def _set_notice_status(notice_id: str, status: str, extra: dict | None = None) -> None:
    _sb_request(
        "PATCH",
        "/rest/v1/notice_reviews",
        params={"id": f"eq.{notice_id}"},
        json={"status": status, **(extra or {})},
        prefer="return=minimal",
    )


@app.get("/api/v1/admin/notices")
def admin_notices(request: Request):
    _require_admin(request)
    rows = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={
            "select": (
                "id,target_url,original_url,score,status,decided_by,created_at,sent_at,"
                "client_authorized_at,admin_approved_at,body_hash,authorized_body_hash,partner_match,"
                "lawyer_review_status,lawyer_review_name,lawyer_reviewed_at,"
                "lawyer_approved_template_hash,manual_sent_at,recipient,recipient_source"
            ),
            "order": "created_at.desc",
            "limit": "100",
        },
    )
    return rows or []


@app.get("/api/v1/admin/legal-template")
def admin_legal_template(request: Request):
    _require_admin(request)
    approval = _latest_legal_template_approval(LEGAL_TEMPLATE_HASH)
    return {
        "template_hash": LEGAL_TEMPLATE_HASH,
        "approved": approval is not None,
        "approval": approval,
    }


@app.post("/api/v1/admin/legal-template/approve")
def approve_legal_template(body: LegalTemplateApprovalRequest, request: Request):
    admin = _require_admin(request)
    if body.template_hash != LEGAL_TEMPLATE_HASH:
        raise HTTPException(status_code=409, detail="The template has changed; reload before recording approval.")
    rows = _sb_request(
        "POST",
        "/rest/v1/legal_template_approvals",
        json={
            "template_hash": body.template_hash,
            "lawyer_name": body.lawyer_name,
            "letter_reference": body.letter_reference,
            "approved_on": body.approved_on.isoformat(),
            "recorded_by": admin["email"],
        },
        prefer="return=representation",
    ) or []
    if not rows:
        raise HTTPException(status_code=502, detail="The legal template approval could not be recorded.")
    approval = rows[0]
    _audit(admin["email"], "legal_template:approved", str(approval["id"]))
    return approval


@app.get("/api/v1/admin/support-messages")
def admin_support_messages(request: Request):
    _require_admin(request)
    rows = _sb_request(
        "GET",
        "/rest/v1/support_messages",
        params={
            "select": "id,created_at,topic,sender_email,store_url,message",
            "order": "created_at.desc",
            "limit": "50",
        },
    ) or []
    return [
        {
            "id": row.get("id"),
            "created_at": row.get("created_at"),
            "topic": row.get("topic"),
            "sender_email": row.get("sender_email"),
            "store_url": _redact_message_for_admin(row.get("store_url")),
            "message": _redact_message_for_admin(row.get("message")),
        }
        for row in rows
    ]


@app.get("/api/v1/admin/messages")
def admin_messages(request: Request):
    _require_admin(request)
    return _sb_request(
        "GET",
        "/rest/v1/support_messages",
        params={
            "select": "created_at,topic,sender_email,store_url,message",
            "order": "created_at.desc",
            "limit": "50",
        },
    ) or []


def build_notice_body(notice: dict, rights_holder: str) -> str:
    _ = rights_holder
    return "\n\n".join([
        "Notice of copyright infringement.",
        "This is a notice under the Digital Millennium Copyright Act, 17 U.S.C. &sect; 512(c)(3).",
        f"I am the owner of the copyright in the photographs of the work at: {notice['original_url']}",
        f"The following page reproduces these photographs without my authorisation: {notice['target_url']}",
        f"The images are visually matching, with a similarity score of {notice['score']}% (perceptual hash, 64-bit comparison), captured at {notice['capture_time_text']} UTC.",
        "I respectfully request that you remove or disable access to the material listed above. I would be grateful for a reply within 7 days.",
        "If the material is not removed within 7 days, I may pursue further options available to me, including a formal complaint through your hosting or platform process.",
        "I make this notice in good faith. The information in it is accurate to the best of my knowledge, and I make the statements above under penalty of perjury.",
        "Signed: [rights holder full name]\nTitle: [title]\nContact: [email]",
    ])


def _fixed_signature_lines_unchanged(stored_body: str, new_body: str) -> bool:
    labels = ("Signed:", "Title:", "Contact:")
    stored_lines = [line for line in stored_body.splitlines() if line.startswith(labels)]
    if len(stored_lines) != len(labels):
        return False
    new_signature_lines = [
        line for line in new_body.splitlines() if line.startswith(labels)
    ]
    return new_signature_lines == stored_lines and tuple(
        line.split(":", 1)[0] + ":" for line in new_signature_lines
    ) == labels


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@app.post("/api/v1/me/notices/{notice_id}/draft")
def generate_my_notice_draft(notice_id: str, request: Request):
    user = _require_signed_in_user(request)
    if not UUID_PATTERN.fullmatch(notice_id):
        raise HTTPException(status_code=404, detail="Notice not found.")
    notices = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "select": "id,store_id,target_url,original_url,score,status,evidence_captured_at,created_at,sent_at,client_authorized_at",
            "limit": "1",
        },
    ) or []
    if not notices:
        raise HTTPException(status_code=404, detail="Notice not found.")
    notice = notices[0]
    stores = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={
            "id": f"eq.{notice.get('store_id')}",
            "user_id": f"eq.{user['id']}",
            "select": "id,store_url",
            "limit": "1",
        },
    ) or []
    if not stores:
        raise HTTPException(status_code=404, detail="Notice not found.")
    if notice.get("sent_at") is not None or notice.get("client_authorized_at") is not None:
        raise HTTPException(status_code=409, detail="An authorized or sent notice cannot be edited.")

    capture_raw = notice.get("evidence_captured_at") or notice.get("created_at")
    if (
        not isinstance(notice.get("original_url"), str)
        or not notice["original_url"]
        or not isinstance(notice.get("target_url"), str)
        or not notice["target_url"]
        or notice.get("score") is None
        or not isinstance(capture_raw, str)
        or not capture_raw
    ):
        raise HTTPException(status_code=409, detail="Notice data is incomplete.")
    try:
        capture_time = datetime.fromisoformat(
            capture_raw[:-1] + "+00:00" if capture_raw.endswith("Z") else capture_raw
        )
        if capture_time.tzinfo is None:
            capture_time = capture_time.replace(tzinfo=timezone.utc)
        capture_time_text = capture_time.astimezone(timezone.utc).replace(tzinfo=None).isoformat()
    except ValueError:
        raise HTTPException(status_code=409, detail="Notice capture time is invalid.") from None

    body_text = build_notice_body(
        {
            **notice,
            "capture_time_text": capture_time_text,
        },
        str(stores[0].get("store_url") or ""),
    )
    body_hash = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
    update = {
        "body_text": body_text,
        "body_html": _notice_body_html(body_text),
        "body_hash": body_hash,
        "template_hash": LEGAL_TEMPLATE_HASH,
        "body_edited_at": datetime.now(timezone.utc).isoformat(),
        "authorized_body_hash": None,
        "lawyer_review_status": "pending",
        "lawyer_approved_template_hash": None,
        "admin_approved_at": None,
        "admin_approved_by": None,
    }
    if notice.get("status") == "ready":
        update["status"] = "draft"
    updated = _sb_request(
        "PATCH",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "sent_at": "is.null",
            "client_authorized_at": "is.null",
            "status": f"eq.{notice.get('status')}",
        },
        json=update,
        prefer="return=representation",
    )
    if not updated:
        raise HTTPException(status_code=409, detail="The notice could not be updated.")
    return {"status": "draft", "body_hash": body_hash}


@app.patch("/api/v1/me/notices/{notice_id}/body")
def edit_my_notice_body(notice_id: str, body: NoticeBodyRequest, request: Request):
    user = _require_signed_in_user(request)
    if not UUID_PATTERN.fullmatch(notice_id):
        raise HTTPException(status_code=404, detail="Notice not found.")
    body_text = body.body_text
    if not body_text.strip():
        raise HTTPException(status_code=422, detail="body_text must contain 1 to 8000 characters.")
    if "alphaguard" in body_text.casefold():
        raise HTTPException(status_code=422, detail="The notice body must be signed by the rights holder.")
    notices = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "select": "id,store_id,body_text,sent_at,client_authorized_at",
            "limit": "1",
        },
    ) or []
    if not notices:
        raise HTTPException(status_code=404, detail="Notice not found.")
    notice = notices[0]
    stores = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={
            "id": f"eq.{notice.get('store_id')}",
            "user_id": f"eq.{user['id']}",
            "select": "id",
            "limit": "1",
        },
    ) or []
    if not stores:
        raise HTTPException(status_code=404, detail="Notice not found.")
    if notice.get("sent_at") is not None or notice.get("client_authorized_at") is not None:
        raise HTTPException(status_code=409, detail="An authorized or sent notice cannot be edited.")
    stored_body = notice.get("body_text")
    if not isinstance(stored_body, str) or not _fixed_signature_lines_unchanged(stored_body, body_text):
        raise HTTPException(status_code=422, detail="The signature lines are fixed.")

    body_hash = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
    updated = _sb_request(
        "PATCH",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "sent_at": "is.null",
            "client_authorized_at": "is.null",
        },
        json={
            "body_text": body_text,
            "body_html": _notice_body_html(body_text),
            "body_hash": body_hash,
            "template_hash": None,
            "body_edited_at": datetime.now(timezone.utc).isoformat(),
            "authorized_body_hash": None,
            "admin_approved_at": None,
            "admin_approved_by": None,
            "lawyer_review_status": "pending",
            "lawyer_approved_template_hash": None,
        },
        prefer="return=representation",
    )
    if not updated:
        raise HTTPException(status_code=409, detail="The notice could not be updated.")
    return {"status": "edited", "body_hash": body_hash}


@app.post("/api/v1/admin/notices/{notice_id}/draft")
def generate_notice_draft(notice_id: str, request: Request):
    admin = _require_admin(request)
    if not UUID_PATTERN.fullmatch(notice_id):
        raise HTTPException(status_code=404, detail="Notice not found.")
    notices = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "select": (
                "id,target_url,original_url,score,status,evidence_captured_at,created_at,"
                "sent_at,client_authorized_at"
            ),
            "limit": "1",
        },
    ) or []
    if not notices:
        raise HTTPException(status_code=404, detail="Notice not found.")
    notice = notices[0]
    if notice.get("sent_at") is not None or notice.get("client_authorized_at") is not None:
        raise HTTPException(status_code=409, detail="An authorized or sent notice cannot be edited.")

    original_url = notice.get("original_url")
    target_url = notice.get("target_url")
    score = notice.get("score")
    capture_raw = notice.get("evidence_captured_at") or notice.get("created_at")
    if not isinstance(original_url, str) or not original_url or not isinstance(target_url, str) or not target_url or score is None:
        raise HTTPException(status_code=409, detail="Notice data is incomplete.")
    if not isinstance(capture_raw, str) or not capture_raw:
        raise HTTPException(status_code=409, detail="Notice capture time is unavailable.")
    try:
        capture_time = datetime.fromisoformat(
            capture_raw[:-1] + "+00:00" if capture_raw.endswith("Z") else capture_raw
        )
        if capture_time.tzinfo is None:
            capture_time = capture_time.replace(tzinfo=timezone.utc)
        capture_time_text = capture_time.astimezone(timezone.utc).replace(tzinfo=None).isoformat()
    except ValueError:
        raise HTTPException(status_code=409, detail="Notice capture time is invalid.") from None

    body_text = build_notice_body(
        {
            "original_url": original_url,
            "target_url": target_url,
            "score": score,
            "capture_time_text": capture_time_text,
        },
        "",
    )
    body_hash = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
    update = {
        "body_text": body_text,
        "body_html": _notice_body_html(body_text),
        "body_hash": body_hash,
        "template_hash": LEGAL_TEMPLATE_HASH,
        "body_edited_at": datetime.now(timezone.utc).isoformat(),
        "authorized_body_hash": None,
        "lawyer_review_status": "pending",
        "lawyer_approved_template_hash": None,
    }
    update_params = {"id": f"eq.{notice_id}", "sent_at": "is.null"}
    if notice.get("status") == "ready":
        update["status"] = "draft"
    update_params["status"] = f"eq.{notice.get('status')}"
    updated = _sb_request(
        "PATCH",
        "/rest/v1/notice_reviews",
        params=update_params,
        json=update,
        prefer="return=representation",
    )
    if not updated:
        raise HTTPException(status_code=409, detail="The notice could not be updated.")
    _audit(admin["email"], "draft:generated", notice_id)
    return {"status": "draft", "body_hash": body_hash}


@app.patch("/api/v1/admin/notices/{notice_id}/body")
def edit_notice_body(notice_id: str, body: dict, request: Request):
    admin = _require_admin(request)
    if not UUID_PATTERN.fullmatch(notice_id):
        raise HTTPException(status_code=404, detail="Notice not found.")
    body_text = body.get("body_text")
    if not isinstance(body_text, str) or not body_text.strip() or len(body_text) > 8000:
        raise HTTPException(status_code=422, detail="body_text must contain 1 to 8000 characters.")
    if "alphaguard" in body_text.casefold():
        raise HTTPException(status_code=422, detail="The notice body must be signed by the rights holder.")

    notices = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "select": "id,body_text,sent_at,client_authorized_at",
            "limit": "1",
        },
    ) or []
    if not notices:
        raise HTTPException(status_code=404, detail="Notice not found.")
    current = notices[0]
    if current.get("sent_at") is not None or current.get("client_authorized_at") is not None:
        raise HTTPException(status_code=409, detail="An authorized or sent notice cannot be edited.")
    if not isinstance(current.get("body_text"), str) or not _fixed_signature_lines_unchanged(
        current["body_text"], body_text
    ):
        raise HTTPException(status_code=422, detail="The signature lines are fixed.")

    body_hash = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
    updated = _sb_request(
        "PATCH",
        "/rest/v1/notice_reviews",
        params={"id": f"eq.{notice_id}", "sent_at": "is.null"},
        json={
            "body_text": body_text,
            "body_html": _notice_body_html(body_text),
            "body_hash": body_hash,
            "template_hash": None,
            "body_edited_at": datetime.now(timezone.utc).isoformat(),
            "client_authorized_at": None,
            "client_authorized_by": None,
            "admin_approved_at": None,
            "admin_approved_by": None,
            "authorized_body_hash": None,
            "lawyer_review_status": "pending",
            "lawyer_approved_template_hash": None,
        },
        prefer="return=representation",
    )
    if not updated:
        raise HTTPException(status_code=409, detail="The notice could not be updated.")
    _audit(admin["email"], "draft:edited", notice_id)
    return {"status": "edited", "body_hash": body_hash}


# ---------- automated scan worker. It queues matches and sends store-owner copy alerts.

def _product_image_urls(store_url: str) -> list[str]:
    domain = normalize_domain(store_url)
    with public_only_session() as session:
        status, ctype, text = _get_text(session, f"https://{domain}/products.json?limit=50", domain)
    if status != 200 or "json" not in ctype:
        return []
    try:
        products = json.loads(text).get("products") or []
    except (ValueError, AttributeError):
        return []
    urls = []
    for product in products:
        images = product.get("images") or []
        src = images[0].get("src") if images and isinstance(images[0], dict) else None
        if src:
            urls.append("https:" + src if src.startswith("//") else src)
    return urls


def _match_row(
    store: dict,
    original: str,
    target: str,
    similarity: float,
    host: str,
    partner_domains: set[str] | None = None,
) -> dict:
    partner_match = _notice_partner_match(str(store["id"]), target, partner_domains)
    base = {
        "target_url": target,
        "original_url": original,
        "score": round(similarity, 2),
        "store_id": store["id"],
        "template_hash": LEGAL_TEMPLATE_HASH,
        "decided_by": None,
        "partner_match": partner_match,
    }
    try:
        contact = lookup_whois_contact(host)
    except Exception:
        contact = None
    if not contact:
        return {**base, "status": "needs_contact", "recipient": None,
                "recipient_source": "whois", "sender": LEGAL_SENDER or None,
                "subject": None, "body_html": None}
    draft = create_dmca_notice_draft(
        host_abuse_email=contact,
        target_infringing_url=target,
        original_asset_url=original,
        sender_email=LEGAL_SENDER or None,
        store_domain=normalize_domain(store["store_url"]),
        recipient_source="whois",
    )
    return {
        **base,
        "status": "ready",
        "recipient": draft["recipient"],
        "recipient_source": draft["recipient_source"],
        "sender": draft["sender"],
        "subject": draft["subject"],
        "body_html": None,
    }


def _owner_access(user_id, trial_ends_at) -> str:
    if not user_id or not SUPABASE_URL or not SUPABASE_SECRET_KEY:
        return "blocked"
    try:
        response = requests.get(
            f"{SUPABASE_URL}/auth/v1/admin/users/{user_id}",
            headers={
                "apikey": SUPABASE_SECRET_KEY,
                "Authorization": f"Bearer {SUPABASE_SECRET_KEY}",
            },
            timeout=(3, 10),
        )
        if response.status_code != 200:
            return "blocked"
        user = response.json()
    except Exception:
        return "blocked"
    if not isinstance(user, dict):
        return "blocked"
    app_metadata = user.get("app_metadata")
    if isinstance(app_metadata, dict) and app_metadata.get("subscription_status") == "active":
        return "paid"
    if not trial_ends_at:
        return "blocked"
    try:
        trial_end = datetime.fromisoformat(
            trial_ends_at[:-1] + "+00:00" if trial_ends_at.endswith("Z") else trial_ends_at
        )
        if trial_end.tzinfo is None:
            trial_end = trial_end.replace(tzinfo=timezone.utc)
    except (AttributeError, TypeError, ValueError):
        return "blocked"
    return "trial" if trial_end > datetime.now(timezone.utc) else "blocked"


def _owner_account_email(user_id: str) -> str:
    if not SUPABASE_URL or not SUPABASE_SECRET_KEY or not user_id:
        raise RuntimeError("Store owner is unavailable.")
    response = requests.get(
        f"{SUPABASE_URL}/auth/v1/admin/users/{user_id}",
        headers={
            "apikey": SUPABASE_SECRET_KEY,
            "Authorization": f"Bearer {SUPABASE_SECRET_KEY}",
        },
        timeout=(3, 10),
    )
    if response.status_code != 200:
        raise RuntimeError("Store owner is unavailable.")
    owner = response.json()
    owner_email = owner.get("email") if isinstance(owner, dict) else None
    if not isinstance(owner_email, str) or not owner_email.strip():
        raise RuntimeError("Store owner is unavailable.")
    return owner_email.strip()


def run_scan_cycle() -> dict:
    summary = {
        "status": "ok",
        "stores": 0,
        "images": 0,
        "matches_saved": 0,
        "needs_contact": 0,
        "errors": 0,
        "stores_selected": 0,
        "stores_scanned": 0,
        "stores_skipped": 0,
    }
    if not SERPAPI_KEY:
        summary["status"] = "skipped"
        summary["reason"] = "SERPAPI_KEY is not set"
        return summary
    started = time.monotonic()

    def out_of_time() -> bool:
        return time.monotonic() - started > SCAN_BUDGET_SECONDS

    stores = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={
            "active": "eq.true",
            "select": "id,store_url,user_id,trial_ends_at,active",
            "order": "last_scanned_at.asc.nullsfirst",
            "limit": str(MAX_STORES_PER_RUN),
        },
    ) or []
    summary["stores_selected"] = len(stores)

    for store in stores:
        store_id = store.get("id")
        process_store = False
        processed_without_error = False
        try:
            if out_of_time():
                summary["stores_skipped"] += 1
                logger.info("Store %s: skipped: scan budget exhausted", store_id)
                continue
            if summary["images"] >= MAX_IMAGES_PER_RUN:
                summary["stores_skipped"] += 1
                logger.info("Store %s: skipped: image limit reached", store_id)
                continue
            if store.get("active") is False:
                summary["stores_skipped"] += 1
                logger.info("Store %s: skipped: inactive", store_id)
                continue
            if not store.get("user_id"):
                summary["stores_skipped"] += 1
                logger.info("Store %s: skipped: no owner", store_id)
                continue

            access = _owner_access(store.get("user_id"), store.get("trial_ends_at"))
            if access == "blocked":
                summary["stores_skipped"] += 1
                trial_ends_at = store.get("trial_ends_at")
                trial_ended = not trial_ends_at
                if trial_ends_at:
                    try:
                        trial_end = datetime.fromisoformat(
                            trial_ends_at[:-1] + "+00:00"
                            if trial_ends_at.endswith("Z")
                            else trial_ends_at
                        )
                        if trial_end.tzinfo is None:
                            trial_end = trial_end.replace(tzinfo=timezone.utc)
                        trial_ended = trial_end <= datetime.now(timezone.utc)
                    except (AttributeError, TypeError, ValueError):
                        trial_ended = True
                reason = "trial ended" if trial_ended else "no active subscription or trial"
                logger.info("Store %s: skipped: %s", store_id, reason)
                continue

            image_cap = MAX_IMAGES_PER_TRIAL_STORE if access == "trial" else MAX_IMAGES_PER_STORE
            process_store = True
            summary["stores"] += 1
            alert_ids = []
            new_copy_count = 0
            processing_setup_failed = False
            try:
                own_host = normalize_domain(store["store_url"])
                partner_domains = _partner_domains_for_store(str(store_id))
                originals = _product_image_urls(store["store_url"])[:image_cap]
            except Exception:
                summary["errors"] += 1
                processing_setup_failed = True
                logger.exception("Store %s processing failed", store_id)
            else:
                for original in originals:
                    if out_of_time() or summary["images"] >= MAX_IMAGES_PER_RUN:
                        break
                    summary["images"] += 1
                    try:
                        original_hash = compute_image_hash(original)
                        matches = search_web_for_matches(original, SERPAPI_KEY, max_results=10)
                    except Exception as exc:
                        summary["errors"] += 1
                        logger.error(
                            "Store %s search failed: %s",
                            store_id,
                            exc.__class__.__name__,
                        )
                        continue

                    for match in matches:
                        if out_of_time():
                            break
                        host = urlsplit(match["url"]).hostname or ""
                        if not host or host == own_host or host.endswith("." + own_host):
                            continue
                        # Compare pictures, not pages: the scanner returns the match's image link as well.
                        image_url = match.get("image")
                        if not image_url:
                            continue
                        try:
                            similarity = compare_hashes(original_hash, compute_image_hash(image_url))
                        except Exception:
                            continue
                        if similarity < MATCH_THRESHOLD:
                            continue
                        try:
                            if access == "trial":
                                created_after = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
                                recent_drafts = _sb_request(
                                    "GET",
                                    "/rest/v1/notice_reviews",
                                    params={
                                        "store_id": f"eq.{store_id}",
                                        "created_at": f"gte.{created_after}",
                                        "select": "id",
                                    },
                                ) or []
                                if len(recent_drafts) >= 1:
                                    logger.info("Store %s: skipped: trial daily limit", store_id)
                                    continue
                            row = _match_row(
                                store,
                                original,
                                match["url"],
                                similarity,
                                host,
                                partner_domains,
                            )
                            created_notices = _sb_request(
                                "POST",
                                "/rest/v1/notice_reviews",
                                params={"on_conflict": "target_url,original_url"},
                                json=row,
                                prefer="resolution=ignore-duplicates,return=representation",
                            )
                        except Exception:
                            summary["errors"] += 1
                            continue
                        if not created_notices:
                            continue
                        summary["matches_saved"] += 1
                        new_copy_count += 1
                        if row["status"] == "needs_contact":
                            summary["needs_contact"] += 1
                        try:
                            alerts = _sb_request(
                                "POST",
                                "/rest/v1/copy_alerts",
                                json={
                                    "user_id": store["user_id"],
                                    "store_id": store_id,
                                    "notice_id": created_notices[0].get("id"),
                                    "target_url": match["url"],
                                },
                                prefer="return=representation",
                            ) or []
                            if alerts and alerts[0].get("id"):
                                alert_ids.append(str(alerts[0]["id"]))
                        except Exception:
                            summary["errors"] += 1
                            logger.warning("Could not save a copy alert for store %s", store_id)

                if new_copy_count:
                    try:
                        owner_email = _owner_account_email(str(store.get("user_id") or ""))
                        store_url = str(store.get("store_url") or "")
                        _send_mail(
                            owner_email,
                            "Possible copies found for your store",
                            "<p>A possible copy was detected by automated matching and is awaiting human review.</p>"
                            f"<p>Store: {html.escape(store_url)}</p>"
                            f"<p>New possible copies: {new_copy_count}</p>",
                        )
                        if alert_ids:
                            _sb_request(
                                "PATCH",
                                "/rest/v1/copy_alerts",
                                params={
                                    "id": f"in.({','.join(alert_ids)})",
                                    "store_id": f"eq.{store_id}",
                                    "emailed_at": "is.null",
                                },
                                json={"emailed_at": datetime.now(timezone.utc).isoformat()},
                                prefer="return=minimal",
                            )
                    except Exception:
                        summary["errors"] += 1
                        logger.warning("Copy alert email delivery failed for store %s", store_id)
            if not processing_setup_failed:
                processed_without_error = True
        except Exception:
            summary["errors"] += 1
            logger.exception("Store %s processing failed", store_id)
        finally:
            if process_store and processed_without_error:
                try:
                    _sb_request(
                        "PATCH",
                        "/rest/v1/stores",
                        params={"id": f"eq.{store_id}"},
                        json={"last_scanned_at": datetime.now(timezone.utc).isoformat()},
                        prefer="return=minimal",
                    )
                    summary["stores_scanned"] += 1
                except Exception:
                    summary["errors"] += 1
                    logger.exception("Could not update last_scanned_at for store %s", store_id)

    try:
        _audit("cron", "scan_run", f"stores={summary['stores']} matches={summary['matches_saved']}")
    except Exception:
        logger.exception("Could not write the scan audit entry")
    return {"status": "ok", **summary}


def _require_cron(request: Request) -> None:
    # Vercel Cron sends "Authorization: Bearer <CRON_SECRET>". Anyone else gets 401.
    supplied = request.headers.get("authorization", "").encode()
    expected = f"Bearer {CRON_SECRET}".encode()
    if not CRON_SECRET or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Unauthorized")


@app.get("/api/v1/cron/scan")
def cron_scan_status(request: Request):
    _require_cron(request)
    return {"status": "ready", "method": "POST"}


@app.post("/api/v1/cron/scan")
def cron_scan(request: Request):
    _require_cron(request)
    return run_scan_cycle()


def _weekly_report_pdf(store_url: str, notices: list[dict], period_start: datetime, period_end: datetime) -> bytes:
    output = BytesIO()
    page_size = landscape(letter)
    document = SimpleDocTemplate(
        output,
        pagesize=page_size,
        leftMargin=0.45 * inch,
        rightMargin=0.45 * inch,
        topMargin=0.5 * inch,
        bottomMargin=0.65 * inch,
    )
    styles = getSampleStyleSheet()
    cell_style = ParagraphStyle(
        "ReportCell",
        parent=styles["BodyText"],
        fontSize=7,
        leading=9,
        wordWrap="CJK",
    )
    header_style = ParagraphStyle(
        "ReportHeader",
        parent=cell_style,
        textColor=colors.white,
        fontName="Helvetica-Bold",
    )
    story = [
        Paragraph("AlphaGuard Weekly Report", styles["Title"]),
        Spacer(1, 0.15 * inch),
        Paragraph(f"Store: {html.escape(store_url)}", styles["Normal"]),
        Paragraph(
            f"Report period: {period_start.strftime('%Y-%m-%d %H:%M UTC')} to "
            f"{period_end.strftime('%Y-%m-%d %H:%M UTC')}",
            styles["Normal"],
        ),
        Spacer(1, 0.2 * inch),
    ]
    rows = [[
        Paragraph("Target URL", header_style),
        Paragraph("Original URL", header_style),
        Paragraph("Status", header_style),
        Paragraph("Sent date", header_style),
    ]]
    for notice in notices:
        rows.append([
            Paragraph(html.escape(str(notice.get("target_url") or "")), cell_style),
            Paragraph(html.escape(str(notice.get("original_url") or "")), cell_style),
            Paragraph(html.escape(str(notice.get("status") or "")), cell_style),
            Paragraph(html.escape(str(notice.get("sent_at") or "—")), cell_style),
        ])
    table = Table(rows, colWidths=[3.35 * inch, 3.35 * inch, 1.15 * inch, 1.55 * inch], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#19334d")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(table)

    def draw_footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.drawCentredString(
            doc.pagesize[0] / 2,
            0.3 * inch,
            "Confidential. Prepared for review. Not a legal determination.",
        )
        canvas.restoreState()

    document.build(story, onFirstPage=draw_footer, onLaterPages=draw_footer)
    return output.getvalue()


def _report_url(value: object) -> str:
    text = str(value or "")
    return re.sub(
        r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
        "[redacted]",
        text,
        flags=re.IGNORECASE,
    )


def _owner_store_report_pdf(stores: list[dict], notices: list[dict]) -> bytes:
    output = BytesIO()
    document = SimpleDocTemplate(
        output,
        pagesize=landscape(letter),
        leftMargin=0.4 * inch,
        rightMargin=0.4 * inch,
        topMargin=0.45 * inch,
        bottomMargin=0.6 * inch,
    )
    styles = getSampleStyleSheet()
    cell_style = ParagraphStyle(
        "OwnerReportCell",
        parent=styles["BodyText"],
        fontSize=6,
        leading=7,
        wordWrap="CJK",
    )
    header_style = ParagraphStyle(
        "OwnerReportHeader",
        parent=cell_style,
        textColor=colors.white,
        fontName="Helvetica-Bold",
    )
    story = [
        Paragraph("Store report", styles["Title"]),
        Paragraph(
            "Generated (UTC): " + html.escape(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")),
            styles["Normal"],
        ),
        Spacer(1, 0.12 * inch),
    ]
    for store in stores:
        store_id = str(store.get("id") or "")
        store_notices = [notice for notice in notices if str(notice.get("store_id")) == store_id]
        story.append(Paragraph(f"Store: {html.escape(_report_url(store.get('store_url')))}", styles["Heading2"]))
        rows = [[
            Paragraph("Target URL", header_style),
            Paragraph("Original URL", header_style),
            Paragraph("Score", header_style),
            Paragraph("Status", header_style),
            Paragraph("Created", header_style),
            Paragraph("Sent date", header_style),
            Paragraph("Recheck status", header_style),
        ]]
        for notice in store_notices:
            rows.append([
                Paragraph(html.escape(_report_url(notice.get("target_url"))), cell_style),
                Paragraph(html.escape(_report_url(notice.get("original_url"))), cell_style),
                Paragraph(html.escape(str(notice.get("score") if notice.get("score") is not None else "—")), cell_style),
                Paragraph(html.escape(str(notice.get("status") or "—")), cell_style),
                Paragraph(html.escape(str(notice.get("created_at") or "—")), cell_style),
                Paragraph(html.escape(str(notice.get("sent_at") or "—")), cell_style),
                Paragraph(html.escape(str(notice.get("recheck_status") or "—")), cell_style),
            ])
        table = Table(
            rows,
            colWidths=[2.45 * inch, 2.45 * inch, 0.65 * inch, 0.85 * inch, 1.15 * inch, 1.15 * inch, 1.05 * inch],
            repeatRows=1,
        )
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#19334d")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.extend([table, Spacer(1, 0.12 * inch)])
    if not stores:
        story.append(Paragraph("No stores are connected to this account.", styles["Normal"]))

    def draw_footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.drawCentredString(
            doc.pagesize[0] / 2,
            0.3 * inch,
            "Confidential. Prepared for review. Not a legal determination.",
        )
        canvas.restoreState()

    document.build(story, onFirstPage=draw_footer, onLaterPages=draw_footer)
    return output.getvalue()


def _owner_notice_report_pdf(notice: dict, history: list[dict], recipient_domain: str) -> bytes:
    output = BytesIO()
    page_size = letter
    pdf = pdf_canvas.Canvas(output, pagesize=page_size)
    page_width, page_height = page_size
    title_style = ParagraphStyle("OwnerEvidenceTitle", fontName="Helvetica-Bold", fontSize=12, leading=14)
    body_style = ParagraphStyle(
        "OwnerEvidenceBody",
        fontName="Helvetica",
        fontSize=5,
        leading=5.8,
        wordWrap="CJK",
    )
    lines = [
        f"<b>Target URL:</b> {html.escape(_report_url(notice.get('target_url')))}",
        f"<b>Original URL:</b> {html.escape(_report_url(notice.get('original_url')))}",
        f"<b>Score:</b> {html.escape(str(notice.get('score') if notice.get('score') is not None else '—'))}",
        f"<b>Body hash:</b> {html.escape(str(notice.get('body_hash') or '—'))}",
        f"<b>Authorized body hash:</b> {html.escape(str(notice.get('authorized_body_hash') or '—'))}",
        "<b>Method:</b> Perceptual hash, 64-bit comparison",
        f"<b>Lawyer review status:</b> {html.escape(str(notice.get('lawyer_review_status') or '—'))}",
        f"<b>Reviewer name:</b> {html.escape(str(notice.get('lawyer_review_name') or '—'))}",
        f"<b>Manual sent date:</b> {html.escape(str(notice.get('manual_sent_at') or '—'))}",
        f"<b>Sent date:</b> {html.escape(str(notice.get('sent_at') or '—'))}",
        f"<b>Recipient domain:</b> {html.escape(recipient_domain)}",
        f"<b>Recheck status:</b> {html.escape(str(notice.get('recheck_status') or '—'))}",
        f"<b>Recheck time:</b> {html.escape(str(notice.get('recheck_at') or '—'))}",
        "<b>Body as sent:</b><br>" + html.escape(str(notice.get("body_text") or "")).replace("\n", "<br/>"),
        "<b>History:</b><br>" + "<br/>".join(
            f"{html.escape(str(entry.get('created_at') or '—'))} · "
            f"{html.escape(str(entry.get('action') or ''))}"
            for entry in history
        ),
    ]
    content = "<br/>".join(lines)
    y = page_height - 32
    heading = Paragraph("Notice evidence summary", title_style)
    _, heading_height = heading.wrap(page_width - 64, page_height)
    heading.drawOn(pdf, 32, y - heading_height)
    y -= heading_height + 8
    available_height = y - 30
    for font_size in (5, 4.5, 4, 3.5, 3):
        body_style.fontSize = font_size
        body_style.leading = font_size + 0.8
        paragraph = Paragraph(content, body_style)
        _, content_height = paragraph.wrap(page_width - 64, available_height)
        if content_height <= available_height:
            break
    else:
        raise HTTPException(status_code=409, detail="The notice history cannot fit on one page.")
    paragraph.drawOn(pdf, 32, y - content_height)
    pdf.setFont("Helvetica", 7)
    pdf.drawCentredString(
        page_width / 2,
        16,
        "Confidential. Prepared for review. Not a legal determination.",
    )
    pdf.showPage()
    pdf.save()
    return output.getvalue()


@app.get("/api/v1/me/report.pdf")
def my_store_report_pdf(request: Request):
    user = _require_signed_in_user(request)
    stores = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={
            "user_id": f"eq.{user['id']}",
            "select": "id,store_url",
            "order": "id.asc",
            "limit": "1000",
        },
    ) or []
    store_ids = [str(store.get("id")) for store in stores if store.get("id") is not None]
    notices = []
    if store_ids:
        notices = _all_notice_rows({
            "store_id": f"in.({','.join(store_ids)})",
            "select": "store_id,target_url,original_url,score,status,created_at,sent_at,recheck_status",
            "order": "created_at.desc",
        })
    return Response(
        content=_owner_store_report_pdf(stores, notices),
        media_type="application/pdf",
        headers={
            "Content-Disposition": 'attachment; filename="store-report.pdf"',
            "Cache-Control": "no-store",
        },
    )


@app.get("/api/v1/me/notices/{notice_id}/report.pdf")
def my_notice_report_pdf(notice_id: str, request: Request):
    user = _require_signed_in_user(request)
    if not UUID_PATTERN.fullmatch(notice_id):
        raise HTTPException(status_code=404, detail="Notice not found.")
    notices = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "select": (
                "id,store_id,target_url,original_url,score,status,body_hash,authorized_body_hash,"
                "body_text,sent_at,sent_to_domain,manual_sent_at,recipient,recheck_status,recheck_at,"
                "lawyer_review_status,lawyer_review_name"
            ),
            "limit": "1",
        },
    ) or []
    if not notices:
        raise HTTPException(status_code=404, detail="Notice not found.")
    notice = notices[0]
    owned = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={
            "id": f"eq.{notice.get('store_id')}",
            "user_id": f"eq.{user['id']}",
            "select": "id",
            "limit": "1",
        },
    ) or []
    if not owned:
        raise HTTPException(status_code=404, detail="Notice not found.")
    if notice.get("status") not in {"approved", "sent"}:
        raise HTTPException(status_code=409, detail="Notice reports are available after approval.")
    if not isinstance(notice.get("body_text"), str) or not notice["body_text"].strip():
        raise HTTPException(status_code=409, detail="The notice body is unavailable.")
    recipient_domain = str(notice.get("sent_to_domain") or "").strip().lower()
    if not recipient_domain:
        recipient = notice.get("recipient")
        if not isinstance(recipient, str) or recipient.count("@") != 1:
            recipient_domain = "—"
        else:
            recipient_domain = recipient.rsplit("@", 1)[1].strip().lower()
    if not DOMAIN_PATTERN.fullmatch(recipient_domain):
        raise HTTPException(status_code=409, detail="The notice recipient domain is unavailable.")
    history = _sb_request(
        "GET",
        "/rest/v1/admin_audit_log",
        params={
            "target_id": f"eq.{notice_id}",
            "select": "action,created_at",
            "order": "created_at.asc",
            "limit": "1000",
        },
    ) or []
    content = _owner_notice_report_pdf(notice, history, recipient_domain)
    return Response(
        content=content,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="notice-{notice_id}-report.pdf"',
            "Cache-Control": "no-store",
        },
    )


@app.get("/api/v1/cron/reports")
def cron_reports_status(request: Request):
    _require_cron(request)
    return {"status": "ready", "method": "POST"}


@app.post("/api/v1/cron/reports")
def cron_reports(request: Request):
    _require_cron(request)

    period_end = datetime.now(timezone.utc)
    period_start = period_end - timedelta(days=7)
    stores = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={
            "active": "eq.true",
            "select": "id,store_url,user_id",
            "order": "id.asc",
            "limit": "50",
        },
    ) or []
    reports_sent = 0
    errors = 0
    for store in stores:
        store_id = str(store.get("id", ""))
        try:
            notices = _sb_request(
                "GET",
                "/rest/v1/notice_reviews",
                params={
                    "store_id": f"eq.{store_id}",
                    "select": "target_url,original_url,status,sent_at,decided_at",
                    "or": (
                        f"(and(status.eq.approved,decided_at.gte.{period_start.isoformat()},"
                        f"decided_at.lte.{period_end.isoformat()}),"
                        f"and(status.eq.sent,sent_at.gte.{period_start.isoformat()},"
                        f"sent_at.lte.{period_end.isoformat()}))"
                    ),
                    "order": "created_at.asc",
                    "limit": "1000",
                },
            ) or []
            if not notices:
                continue
            user_id = store.get("user_id")
            if not user_id or not SUPABASE_URL or not SUPABASE_SECRET_KEY:
                raise RuntimeError("Store owner is unavailable.")
            owner_response = requests.get(
                f"{SUPABASE_URL}/auth/v1/admin/users/{user_id}",
                headers={
                    "apikey": SUPABASE_SECRET_KEY,
                    "Authorization": f"Bearer {SUPABASE_SECRET_KEY}",
                },
                timeout=(3, 10),
            )
            if owner_response.status_code != 200:
                raise RuntimeError("Store owner is unavailable.")
            owner = owner_response.json()
            owner_email = owner.get("email") if isinstance(owner, dict) else None
            if not isinstance(owner_email, str) or not owner_email.strip():
                raise RuntimeError("Store owner is unavailable.")

            pdf = _weekly_report_pdf(str(store.get("store_url") or ""), notices, period_start, period_end)
            _send_mail(
                owner_email,
                "Your AlphaGuard weekly report",
                f"<p>Your weekly report for {html.escape(str(store.get('store_url') or ''))} is attached.</p>",
                attachments=[{
                    "filename": "alphaguard-weekly-report.pdf",
                    "content": base64.b64encode(pdf).decode("ascii"),
                }],
            )
            reports_sent += 1
            try:
                _audit("cron", "weekly_report_sent", store_id)
            except Exception:
                errors += 1
                logger.error("Could not audit weekly report for store %s", store_id)
        except Exception:
            errors += 1
            logger.error("Weekly report failed for store %s", store_id)
    return {"status": "ok", "reports_sent": reports_sent, "errors": errors}


@app.get("/api/v1/admin/notices/{notice_id}/review")
def notice_review_page(notice_id: str, request: Request):
    _require_admin(request)
    if not UUID_PATTERN.fullmatch(notice_id):
        raise HTTPException(status_code=404, detail="Notice not found.")
    rows = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "status": "eq.ready",
            "select": (
                "id,target_url,original_url,score,status,created_at,decided_at,template_hash,"
                "client_authorized_at,body_text,body_hash,authorized_body_hash,"
                "lawyer_review_status,lawyer_review_name,lawyer_reviewed_at,"
                "lawyer_approved_template_hash,manual_sent_at,sent_at"
            ),
            "limit": "1",
        },
    ) or []
    if not rows:
        raise HTTPException(status_code=404, detail="Notice is unavailable for review.")
    return JSONResponse(content=rows[0], headers={"Cache-Control": "no-store"})


def _notice_evidence_pdf(notice: dict) -> bytes:
    output = BytesIO()
    page_size = landscape(letter)
    pdf = pdf_canvas.Canvas(output, pagesize=page_size)
    page_width, page_height = page_size
    title = ParagraphStyle("EvidenceTitle", fontName="Helvetica-Bold", fontSize=15, leading=19)
    detail = ParagraphStyle(
        "EvidenceDetail",
        fontName="Helvetica",
        fontSize=8,
        leading=10,
        wordWrap="CJK",
    )
    y = page_height - 42
    heading = Paragraph("AlphaGuard Notice Evidence", title)
    _, height = heading.wrap(page_width - 84, page_height)
    heading.drawOn(pdf, 42, y - height)
    y -= height + 18

    score = "—" if notice.get("score") is None else f"{notice['score']}%"
    fields = [
        ("Notice ID", notice.get("id")),
        ("Target URL", notice.get("target_url")),
        ("Original URL", notice.get("original_url")),
        ("Score", score),
        ("Status", notice.get("status")),
        ("Created", notice.get("created_at")),
        ("Decided", notice.get("decided_at")),
    ]
    for label, value in fields:
        text = f"<b>{html.escape(label)}:</b> {html.escape(str(value or '—'))}"
        paragraph = Paragraph(text, detail)
        _, height = paragraph.wrap(page_width - 84, page_height)
        paragraph.drawOn(pdf, 42, y - height)
        y -= height + 8

    pdf.setFont("Helvetica", 8)
    pdf.drawCentredString(
        page_width / 2,
        22,
        "Confidential. Prepared for review. Not a legal determination.",
    )
    pdf.showPage()
    pdf.save()
    return output.getvalue()


@app.get("/api/v1/admin/notices/{notice_id}/evidence.pdf")
def notice_evidence_pdf(notice_id: str, request: Request):
    _require_admin(request)
    if not UUID_PATTERN.fullmatch(notice_id):
        raise HTTPException(status_code=404, detail="Notice not found.")
    rows = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "select": "id,target_url,original_url,score,status,created_at,decided_at",
            "limit": "1",
        },
    ) or []
    if not rows:
        raise HTTPException(status_code=404, detail="Notice not found.")
    return Response(
        content=_notice_evidence_pdf(rows[0]),
        media_type="application/pdf",
        headers={
            "Content-Disposition": 'attachment; filename="notice-evidence.pdf"',
            "Cache-Control": "no-store",
        },
    )


@app.post("/api/v1/admin/notices/{notice_id}/contact")
def set_contact(notice_id: str, body: ContactRequest, request: Request):
    admin = _require_admin(request)
    if not UUID_PATTERN.fullmatch(notice_id):
        raise HTTPException(status_code=422, detail="Invalid notice id.")
    rows = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={"id": f"eq.{notice_id}", "select": "target_url,original_url,status"},
    )
    if not rows or rows[0]["status"] != "needs_contact":
        raise HTTPException(status_code=409, detail="This notice does not need a contact.")
    draft = create_dmca_notice_draft(
        host_abuse_email=str(body.email),
        target_infringing_url=rows[0]["target_url"],
        original_asset_url=rows[0]["original_url"],
        sender_email=LEGAL_SENDER or None,
        recipient_source="provided",
    )
    _sb_request(
        "PATCH",
        "/rest/v1/notice_reviews",
        params={"id": f"eq.{notice_id}", "status": "eq.needs_contact"},
        json={
            "status": "ready",
            "recipient": draft["recipient"],
            "recipient_source": draft["recipient_source"],
            "sender": draft["sender"],
            "subject": draft["subject"],
            "body_html": None,
            "template_hash": LEGAL_TEMPLATE_HASH,
        },
        prefer="return=minimal",
    )
    _audit(admin.get("email") or "unknown", "contact_set", notice_id)
    return {"status": "ready"}


@app.post("/api/v1/admin/notices/{notice_id}/lawyer-review")
def lawyer_review_notice(notice_id: str, body: LawyerReviewRequest, request: Request):
    admin = _require_admin(request)
    if not UUID_PATTERN.fullmatch(notice_id):
        raise HTTPException(status_code=404, detail="Notice not found.")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", body.template_hash):
        raise HTTPException(status_code=422, detail="template_hash must be 64 hexadecimal characters.")

    rows = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "select": "id,body_text,body_hash,sent_at,manual_sent_at",
            "limit": "1",
        },
    ) or []
    if not rows:
        raise HTTPException(status_code=404, detail="Notice not found.")
    notice = rows[0]
    if notice.get("sent_at") is not None or notice.get("manual_sent_at") is not None:
        raise HTTPException(status_code=409, detail="A sent notice cannot be reviewed.")
    if not isinstance(notice.get("body_text"), str) or not notice["body_text"]:
        raise HTTPException(status_code=422, detail="The notice text is unavailable.")
    body_hash = _sha256_text(notice["body_text"])
    if body.template_hash.lower() != body_hash:
        raise HTTPException(status_code=422, detail="template_hash does not match the current notice text.")

    reviewer_name = body.reviewer_name.strip()
    if not reviewer_name:
        raise HTTPException(status_code=422, detail="reviewer_name must contain 1 to 120 characters.")
    now = datetime.now(timezone.utc).isoformat()
    if body.status == "approved":
        update = {
            "lawyer_review_status": "approved",
            "lawyer_review_name": reviewer_name,
            "lawyer_reviewed_at": now,
            "lawyer_approved_template_hash": body_hash,
        }
    else:
        update = {
            "lawyer_review_status": "changes_requested",
            "lawyer_review_name": reviewer_name,
            "lawyer_reviewed_at": now,
            "lawyer_approved_template_hash": None,
        }
    updated = _sb_request(
        "PATCH",
        "/rest/v1/notice_reviews",
        params={"id": f"eq.{notice_id}", "sent_at": "is.null"},
        json=update,
        prefer="return=representation",
    )
    if not updated:
        raise HTTPException(status_code=409, detail="The notice could not be reviewed.")
    _audit(admin["email"], "lawyer:reviewed", notice_id)
    return {"status": body.status}


@app.post("/api/v1/admin/notices/{notice_id}/record-manual-send")
def record_manual_send(notice_id: str, body: ManualSendRequest, request: Request):
    admin = _require_admin(request)
    if not UUID_PATTERN.fullmatch(notice_id):
        raise HTTPException(status_code=404, detail="Notice not found.")
    try:
        recipient_domain = _normalize_partner_domain(body.recipient_domain)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    rows = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "select": (
                "id,body_text,body_hash,client_authorized_at,authorized_body_hash,"
                "admin_approved_at,sent_at,manual_sent_at,lawyer_review_status,"
                "lawyer_approved_template_hash,template_hash"
            ),
            "limit": "1",
        },
    ) or []
    if not rows:
        raise HTTPException(status_code=404, detail="Notice not found.")
    notice = rows[0]
    if notice.get("sent_at") is not None or notice.get("manual_sent_at") is not None:
        raise HTTPException(status_code=409, detail="This notice has already been sent.")
    body_hash = _sha256_text(str(notice.get("body_text") or ""))
    lawyer_approved_exact = (
        notice.get("lawyer_review_status") == "approved"
        and notice.get("lawyer_approved_template_hash") == body_hash
    )
    template_approved = (
        notice.get("template_hash") == LEGAL_TEMPLATE_HASH
        and _latest_legal_template_approval(LEGAL_TEMPLATE_HASH) is not None
    )
    if (
        not notice.get("admin_approved_at")
        or not notice.get("client_authorized_at")
        or notice.get("authorized_body_hash") != body_hash
        or notice.get("body_hash") != body_hash
        or not (lawyer_approved_exact or template_approved)
    ):
        raise HTTPException(status_code=409, detail="The notice requires both approvals and lawyer approval of this exact text.")

    now = datetime.now(timezone.utc).isoformat()
    updated = _sb_request(
        "PATCH",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "sent_at": "is.null",
            "manual_sent_at": "is.null",
            "admin_approved_at": "not.is.null",
            "client_authorized_at": "not.is.null",
            "body_hash": f"eq.{body_hash}",
            "authorized_body_hash": f"eq.{body_hash}",
            "or": (
                f"(and(lawyer_review_status.eq.approved,"
                f"lawyer_approved_template_hash.eq.{body_hash}),"
                f"template_hash.eq.{LEGAL_TEMPLATE_HASH})"
            ),
        },
        json={
            "manual_sent_at": now,
            "manual_sent_by": admin["email"],
            "manual_sent_note": body.note.strip(),
            "sent_at": now,
            "sent_to_domain": recipient_domain,
            "status": "sent",
        },
        prefer="return=representation",
    )
    if not updated:
        raise HTTPException(status_code=409, detail="The manual send could not be recorded.")
    _audit(admin["email"], "sent:manual", notice_id)
    return {"status": "sent"}


@app.post("/api/v1/admin/notices/{notice_id}/decide")
def decide_notice(notice_id: str, body: dict, request: Request):
    admin = _require_admin(request)
    if not UUID_PATTERN.fullmatch(notice_id):
        raise HTTPException(status_code=404, detail="Notice not found.")
    decision = body.get("decision")
    if decision not in ("approved", "rejected"):
        raise HTTPException(status_code=422, detail="Decision must be approved or rejected.")

    notices = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "select": (
                "id,sent_at,client_authorized_at,authorized_body_hash,body_hash,body_text,"
                "lawyer_review_status,lawyer_approved_template_hash,template_hash"
            ),
            "limit": "1",
        },
    ) or []
    if not notices:
        raise HTTPException(status_code=404, detail="Notice not found.")
    notice = notices[0]
    if notice.get("sent_at") is not None:
        raise HTTPException(status_code=409, detail="A sent notice cannot be decided.")

    now = datetime.now(timezone.utc).isoformat()
    actor = admin["email"]
    if decision == "approved":
        body_hash = hashlib.sha256(notice["body_text"].encode("utf-8")).hexdigest() if isinstance(notice.get("body_text"), str) else ""
        lawyer_approved_exact = (
            notice.get("lawyer_review_status") == "approved"
            and notice.get("lawyer_approved_template_hash") == body_hash
        )
        template_approved = (
            notice.get("template_hash") == LEGAL_TEMPLATE_HASH
            and _latest_legal_template_approval(LEGAL_TEMPLATE_HASH) is not None
        )
        if not template_approved and notice.get("lawyer_review_status") == "not_required":
            raise HTTPException(status_code=409, detail="The lawyer must approve this exact text first.")
        if not (lawyer_approved_exact or template_approved):
            raise HTTPException(status_code=409, detail="The lawyer must approve this exact text first.")
        if (
            not notice.get("client_authorized_at")
            or notice.get("authorized_body_hash") != notice.get("body_hash")
            or not isinstance(notice.get("body_text"), str)
            or not notice["body_text"].strip()
            or notice.get("body_hash") != hashlib.sha256(notice["body_text"].encode("utf-8")).hexdigest()
        ):
            raise HTTPException(
                status_code=409,
                detail="The owner must authorize this exact text first.",
            )
        update = {
            "status": "approved",
            "admin_approved_at": now,
            "admin_approved_by": actor,
        }
        update_params = {
            "id": f"eq.{notice_id}",
            "sent_at": "is.null",
            "client_authorized_at": "not.is.null",
            "authorized_body_hash": f"eq.{notice.get('body_hash')}",
            "body_hash": f"eq.{notice.get('body_hash')}",
        }
        action = "notice:approved"
    else:
        update = {
            "status": "rejected",
            "decided_at": now,
            "decided_by": actor,
        }
        update_params = {"id": f"eq.{notice_id}", "sent_at": "is.null"}
        action = "notice:rejected"

    updated = _sb_request(
        "PATCH",
        "/rest/v1/notice_reviews",
        params=update_params,
        json=update,
        prefer="return=representation",
    )
    if not updated:
        raise HTTPException(status_code=409, detail="The notice could not be decided.")
    _audit(actor, action, notice_id)
    return {"status": decision}


# ---------- manual drafting (saves to the review queue; never sends)

@app.post("/api/v1/scan/execute-takedown")
def execute_takedown(body: TakedownRequest, request: Request):
    admin = _require_admin(request)
    actor = admin.get("email") or "unknown"
    stores = _sb_request(
        "GET",
        "/rest/v1/stores",
        params={
            "id": f"eq.{body.store_id}",
            "select": "id,user_id,trial_ends_at",
            "limit": "1",
        },
    ) or []
    if not stores:
        raise HTTPException(status_code=404, detail="Store not found.")
    store = stores[0]
    access = _owner_access(store.get("user_id"), store.get("trial_ends_at"))
    if access == "blocked":
        raise HTTPException(
            status_code=403,
            detail="Trial ended. Choose a plan to create new checks.",
        )
    if access == "trial":
        created_after = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
        recent_drafts = _sb_request(
            "GET",
            "/rest/v1/notice_reviews",
            params={
                "store_id": f"eq.{body.store_id}",
                "created_at": f"gte.{created_after}",
                "select": "id",
            },
        ) or []
        if len(recent_drafts) >= 1:
            raise HTTPException(status_code=429, detail="Trial stores can create one draft every 24 hours.")

    try:
        draft = create_dmca_notice_draft(
            host_abuse_email=str(body.host_abuse_email),
            target_infringing_url=body.target_infringing_url,
            original_asset_url=body.original_image_url,
            sender_email=LEGAL_SENDER or None,
            recipient_source="provided",
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    _sb_request(
        "POST",
        "/rest/v1/notice_reviews",
        json={
            "store_id": body.store_id,
            "target_url": body.target_infringing_url,
            "original_url": body.original_image_url,
            "status": "ready",
            "partner_match": _notice_partner_match(str(body.store_id), body.target_infringing_url),
            "recipient": draft["recipient"],
            "recipient_source": draft["recipient_source"],
            "sender": draft["sender"],
            "subject": draft["subject"],
            "body_html": None,
            "template_hash": LEGAL_TEMPLATE_HASH,
        },
        prefer="return=minimal",
    )
    _audit(actor, "draft_created", body.target_infringing_url)
    return {
        "message": "Draft saved to the review queue. It has not been sent.",
        "disclaimer": DISCLAIMER,
    }


# ---------- sending (only for approved notices, once, with an audit trail)

@app.post("/api/v1/admin/notices/{notice_id}/send")
def send_notice(notice_id: str, request: Request):
    admin = _require_admin(request)
    actor = admin.get("email") or "unknown"
    if not NOTICE_SENDING_ENABLED:
        raise HTTPException(status_code=503, detail="Automatic sending is switched off.")
    if not UUID_PATTERN.fullmatch(notice_id):
        raise HTTPException(status_code=422, detail="Invalid notice id.")

    notices = _sb_request(
        "GET",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "select": (
                "admin_approved_at,client_authorized_at,authorized_body_hash,body_hash,"
                "body_text,sent_at,lawyer_review_status,lawyer_approved_template_hash,template_hash"
            ),
            "limit": "1",
        },
    ) or []
    if not notices:
        raise HTTPException(status_code=409, detail="This notice is not authorized for sending.")
    notice = notices[0]
    lawyer_approved_exact = (
        notice.get("lawyer_review_status") == "approved"
        and notice.get("lawyer_approved_template_hash") == notice.get("body_hash")
    )
    template_approved = (
        notice.get("template_hash") == LEGAL_TEMPLATE_HASH
        and _latest_legal_template_approval(LEGAL_TEMPLATE_HASH) is not None
    )
    if (
        not notice.get("admin_approved_at")
        or not notice.get("client_authorized_at")
        or notice.get("authorized_body_hash") != notice.get("body_hash")
        or not isinstance(notice.get("body_text"), str)
        or not notice["body_text"].strip()
        or notice.get("body_hash") != hashlib.sha256(notice["body_text"].encode("utf-8")).hexdigest()
        or "alphaguard" in notice["body_text"].casefold()
        or notice.get("sent_at") is not None
        or not (lawyer_approved_exact or template_approved)
    ):
        raise HTTPException(
            status_code=409,
            detail="The notice must be approved and authorized for its current draft before it can be sent.",
        )
    if not RESEND_API_KEY or not LEGAL_SENDER:
        raise HTTPException(status_code=503, detail="Email sending is not configured.")

    # Atomic claim: only an APPROVED notice can move to 'sending', so a double click cannot send twice.
    claimed = _sb_request(
        "PATCH",
        "/rest/v1/notice_reviews",
        params={
            "id": f"eq.{notice_id}",
            "status": "eq.approved",
            "admin_approved_at": "not.is.null",
            "client_authorized_at": "not.is.null",
            "body_hash": f"eq.{notice.get('body_hash')}",
            "authorized_body_hash": f"eq.{notice.get('body_hash')}",
            "sent_at": "is.null",
        },
        json={"status": "sending"},
        prefer="return=representation",
    )
    if not claimed:
        raise HTTPException(status_code=409, detail="This notice is not approved, or it was already sent.")
    notice = claimed[0]

    _audit(actor, "send_authorized", notice_id)

    try:
        message_id = send_dmca_notice(
            api_key=RESEND_API_KEY,
            sender_email=LEGAL_SENDER,
            recipient=notice["recipient"],
            subject=notice["subject"],
            html=_notice_body_html(notice["body_text"]),
        )
    except DmcaProviderRejectedError as exc:
        _set_notice_status(notice_id, "send_failed")
        _audit(actor, "send_failed", notice_id)
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except DmcaDeliveryUnknownError as exc:
        _set_notice_status(notice_id, "send_unknown")
        _audit(actor, "send_unknown", notice_id)
        raise HTTPException(
            status_code=502,
            detail="The email provider did not confirm the result. Check its logs before doing anything else.",
        ) from exc

    _set_notice_status(notice_id, "sent", {"sent_at": datetime.now(timezone.utc).isoformat()})
    _audit(actor, "sent", notice_id)
    return {"success": True, "notice_id": notice_id, "status": "sent", "provider_message_id": message_id}


@app.get("/api/health")
def health():
    return {"status": "ok"}