"""Transactional email for SentinelAI.

Messages are delivered through Resend's HTTP API when RESEND_API_KEY is set, or
through SMTP when SMTP_HOST is set. Delivery runs on a small background pool
with retries, so web requests never wait on a mail server, and callers queue a
message only after the database transaction that created its token commits.
"""
from __future__ import annotations

import html
import logging
import os
import smtplib
import ssl
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from email.message import EmailMessage
from urllib.parse import urlencode, urlparse

import httpx

log = logging.getLogger('sentinel.mail')
RESEND_URL = 'https://api.resend.com/emails'
RETRY_DELAYS = (0, 2, 8)  # seconds before attempts 1, 2 and 3
_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix='sentinel-mail')


@dataclass
class Mail:
    to: str
    subject: str
    text: str
    html: str
    idempotency_key: str = field(default_factory=lambda: uuid.uuid4().hex)


class MailError(Exception):
    """Delivery failed; `retry` says whether another attempt could succeed."""

    def __init__(self, message: str, retry: bool = True):
        super().__init__(message)
        self.retry = retry


def sender() -> str | None:
    return os.getenv('MAIL_FROM') or os.getenv('SMTP_FROM')


def provider() -> str | None:
    if os.getenv('RESEND_API_KEY') and sender():
        return 'resend'
    if os.getenv('SMTP_HOST') and sender():
        return 'smtp'
    return None


def public_url() -> str | None:
    base = (os.getenv('SENTINEL_PUBLIC_URL') or '').rstrip('/')
    parsed = urlparse(base)
    if parsed.scheme == 'https' or (parsed.scheme == 'http' and parsed.hostname in ('localhost', '127.0.0.1')):
        return base
    return None


def ready() -> bool:
    return provider() is not None and public_url() is not None


ACCOUNT_COPY = {
    'verify': ('Verify your email address', 'Confirm your email to activate your SentinelAI account.', 'Verify email'),
    'reset': ('Reset your password', 'Use the button below to choose a new SentinelAI password.', 'Choose a new password'),
    'invite': ('You have been invited to SentinelAI', 'An administrator invited you to a SentinelAI security workspace. Set a password to get started.', 'Accept invitation'),
}


def account_mail(email: str, token: str, purpose: str, name: str | None = None) -> Mail:
    subject, lead, button = ACCOUNT_COPY[purpose]
    link = public_url() + '/?' + urlencode({'account_action': 'reset' if purpose == 'invite' else purpose, 'token': token})
    greeting = f'Hi {name},' if name else 'Hi,'
    footer = 'This link expires in 30 minutes and works once. If you did not request it, you can ignore this email.'
    text = f'{greeting}\n\n{lead}\n\n{button}: {link}\n\n{footer}\n\n— SentinelAI'
    e = html.escape
    body = f"""<!doctype html><html><body style="margin:0;background:#0f141b;padding:32px 12px;font-family:Segoe UI,Helvetica,Arial,sans-serif">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:520px;background:#161e29;border:1px solid #263243;border-radius:10px">
<tr><td style="padding:28px 32px 8px;font-size:20px;font-weight:700;color:#e8eef6">Sentinel<span style="color:#5fd3a5">AI</span></td></tr>
<tr><td style="padding:8px 32px 0;color:#e8eef6;font-size:18px;font-weight:600">{e(subject)}</td></tr>
<tr><td style="padding:14px 32px 0;color:#aab7c8;font-size:14px;line-height:22px">{e(greeting)}<br>{e(lead)}</td></tr>
<tr><td style="padding:24px 32px"><a href="{e(link, quote=True)}" style="display:inline-block;background:#5fd3a5;color:#0b1a13;text-decoration:none;font-weight:600;font-size:14px;padding:12px 20px;border-radius:6px">{e(button)}</a></td></tr>
<tr><td style="padding:0 32px 8px;color:#7d8da3;font-size:12px;line-height:18px">Or paste this link into your browser:<br><span style="color:#aab7c8;word-break:break-all">{e(link)}</span></td></tr>
<tr><td style="padding:16px 32px 28px;color:#7d8da3;font-size:12px;line-height:18px;border-top:1px solid #263243">{e(footer)}</td></tr>
</table></td></tr></table></body></html>"""
    return Mail(to=email, subject='SentinelAI — ' + subject, text=text, html=body)


def _send_resend(mail: Mail) -> None:
    try:
        response = httpx.post(
            RESEND_URL,
            headers={'Authorization': 'Bearer ' + os.environ['RESEND_API_KEY'], 'Idempotency-Key': mail.idempotency_key},
            json={'from': sender(), 'to': [mail.to], 'subject': mail.subject, 'text': mail.text, 'html': mail.html},
            timeout=10,
        )
    except httpx.HTTPError as error:
        raise MailError(f'Resend unreachable: {type(error).__name__}') from error
    if response.status_code >= 400:
        # 429 and 5xx are temporary; other 4xx (bad key, unverified domain) will not fix themselves.
        raise MailError(f'Resend returned {response.status_code}: {response.text[:200]}',
                        retry=response.status_code == 429 or response.status_code >= 500)


def _send_smtp(mail: Mail) -> None:
    message = EmailMessage()
    message['From'], message['To'], message['Subject'] = sender(), mail.to, mail.subject
    message.set_content(mail.text)
    message.add_alternative(mail.html, subtype='html')
    try:
        with smtplib.SMTP(os.environ['SMTP_HOST'], int(os.getenv('SMTP_PORT', '587')), timeout=10) as smtp:
            smtp.starttls(context=ssl.create_default_context())
            if os.getenv('SMTP_USERNAME'):
                smtp.login(os.environ['SMTP_USERNAME'], os.environ['SMTP_PASSWORD'])
            smtp.send_message(message)
    except smtplib.SMTPAuthenticationError as error:
        raise MailError('SMTP authentication failed', retry=False) from error
    except (OSError, smtplib.SMTPException) as error:
        raise MailError(f'SMTP delivery failed: {type(error).__name__}') from error


def deliver(mail: Mail, sleep=time.sleep) -> bool:
    """Send with retries. Returns True on success; never raises."""
    send = _send_resend if provider() == 'resend' else _send_smtp
    for attempt, delay in enumerate(RETRY_DELAYS, 1):
        if delay:
            sleep(delay)
        try:
            send(mail)
            log.info('mail.sent provider=%s attempt=%s', provider(), attempt)
            return True
        except MailError as error:
            log.warning('mail.failed provider=%s attempt=%s retry=%s reason=%s', provider(), attempt, error.retry, error)
            if not error.retry:
                break
    return False


def queue(mail: Mail) -> None:
    """Deliver in the background; the caller has already committed its transaction."""
    if os.getenv('SENTINEL_MAIL_SYNC') == 'true':
        deliver(mail)
    else:
        _pool.submit(deliver, mail)
