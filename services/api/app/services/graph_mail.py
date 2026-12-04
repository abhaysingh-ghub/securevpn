"""Microsoft Graph client-credentials mail transport; secrets stay in memory."""
import base64
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener
from uuid import UUID
from app.services.mail_transport import MailConfigurationError, MailOutcomeUnknown, MailRejected, mailbox, read_setup_document


@dataclass(frozen=True)
class GraphSettings:
    tenant_id: str
    client_id: str
    client_secret: str = field(repr=False)
    sender: str
    sender_name: str
    document: Path


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class MailThrottled(MailRejected):
    def __init__(self,delay):
        self.delay=delay
        super().__init__('Microsoft throttled the queue; waiting before retrying')


def load_graph_settings():
    try:
        data = json.loads(Path(os.getenv('VPN_GRAPH_CONFIG_FILE', '/run/secrets/vpn_graph_mail.json')).read_text())
        if data.get('enabled') is not True:
            raise MailConfigurationError('Mail delivery is not enabled')
        secret = data['client_secret']
        if not isinstance(secret, str) or not secret or len(secret) > 4096:
            raise ValueError('Invalid credential')
        sender = mailbox(data['sender'])
        if sender.lower() != 'support@example.invalid':
            raise ValueError('Unapproved sender')
        settings = GraphSettings(str(UUID(data['tenant_id'])), str(UUID(data['client_id'])),
                                 secret, sender, 'ZeroHackVPN', Path(data['document']))
        read_setup_document(settings)
        return settings
    except MailConfigurationError:
        raise
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise MailConfigurationError('Mail configuration is unavailable or invalid') from exc


def get_graph_token(settings, opener):
    request = Request(f'https://login.microsoftonline.com/{settings.tenant_id}/oauth2/v2.0/token',
        data=urlencode({'client_id': settings.client_id, 'client_secret': settings.client_secret,
                        'scope': 'https://graph.microsoft.com/.default', 'grant_type': 'client_credentials'}).encode(),
        headers={'Content-Type': 'application/x-www-form-urlencoded'}, method='POST')
    try:
        with opener.open(request, timeout=20) as response:
            token = json.load(response)['access_token']
        if not isinstance(token, str) or not token:
            raise ValueError('Missing token')
        return token
    except (OSError, URLError, ValueError, KeyError) as exc:
        raise MailRejected('Microsoft authentication failed; no mail was submitted') from exc


def send_graph_message(settings, message):
    if message['From'].addresses[0].addr_spec.lower() != settings.sender.lower():
        raise MailConfigurationError('Message sender mismatch')
    wire = base64.b64encode(message.as_bytes())
    # Graph sendMail accepts MIME content and preserves the two attachments.
    if len(wire) > 4 * 1024 * 1024:
        raise MailRejected('The configuration and setup guide exceed the mail size limit')
    opener = build_opener(NoRedirect(), HTTPSHandler(context=ssl.create_default_context()))
    token = get_graph_token(settings, opener)
    request = Request(f'https://graph.microsoft.com/v1.0/users/{quote(settings.sender, safe="")}/sendMail',
        data=wire, headers={'Authorization': f'Bearer {token}', 'Content-Type': 'text/plain'}, method='POST')
    try:
        with opener.open(request, timeout=25) as response:
            if response.status != 202:
                raise MailOutcomeUnknown('Unexpected mail acceptance response; review before retrying')
            return response.headers.get('request-id')
    except HTTPError as exc:
        if exc.code==429:
            try:delay=max(30,min(86400,int(exc.headers.get('Retry-After','60'))))
            except (ValueError,TypeError):delay=60
            raise MailThrottled(delay) from None
        if 400 <= exc.code < 500:
            raise MailRejected(f'Microsoft rejected the message (HTTP {exc.code})') from exc
        raise MailOutcomeUnknown('Microsoft submission outcome is uncertain; review before retrying') from exc
    except (OSError, URLError) as exc:
        raise MailOutcomeUnknown('Microsoft submission outcome is uncertain; review before retrying') from exc
