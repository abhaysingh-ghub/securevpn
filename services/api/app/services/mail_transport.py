"""TLS-only, single-recipient mail transport. Never logs credentials or attachments.

This module does not consume VPN credentials. The caller must handle the
one-time delivery transaction and persist ambiguous outcomes before any retry.
"""
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.policy import SMTP as SMTP_POLICY
from email.utils import formataddr
import json
import os
from pathlib import Path
import re
import smtplib
import ssl
from uuid import UUID


VPN_MAIL_BODY = (
    'Hello,\n\n'
    'Please find attached your VPN configuration file and the VPN installation guide.\n\n'
    'Kindly follow the installation guide to install ZerohackVPN and import the provided configuration file.\n\n'
    'Important: This configuration file is confidential and provides access to your VPN account. Please do not share it with anyone and ensure it is stored securely.\n\n'
    'Our Support Team is available 24x7 to assist you. If you require any help with the installation or configuration process, please contact us at support@example.invalid.\n\n\n\n'
    'Thanks & Regards\n\n'
    'Services Team (Whizhack Technologies Pvt. Ltd.)\n'
    'Website -  https://whizhack.com\n'
    'Please care with WHIZHACK TECHNOLOGIES for the Environment🌳and only print this email if necessary\u00a0!\n'
)


class MailConfigurationError(Exception):
    pass


class MailRejected(Exception):
    """The SMTP service did not accept the message; no delivery was confirmed."""


class MailOutcomeUnknown(Exception):
    """Do not retry automatically: the SMTP service may have accepted DATA."""


def mailbox(value):
    if (not isinstance(value, str) or len(value) > 254
            or not re.fullmatch(r'[A-Za-z0-9.!#$%&\'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,63}', value)):
        raise MailConfigurationError('A valid single email address is required')
    return value


@dataclass(frozen=True)
class MailSettings:
    host: str
    port: int
    tls: str
    sender: str
    sender_name: str
    username: str = field(repr=False)
    password: str = field(repr=False)
    document: Path
    timeout: int = 20


def load_mail_settings(config_path=None):
    path = Path(config_path or os.getenv('VPN_MAIL_CONFIG_FILE', '/run/secrets/vpn_mail.json'))
    try:
        raw = path.read_bytes()
        if len(raw) > 16384:
            raise ValueError('Oversized configuration')
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get('enabled') is not True:
            raise MailConfigurationError('Mail delivery is not enabled')
        host = data['host']
        if not isinstance(host, str) or not re.fullmatch(r'[A-Za-z0-9.-]{1,253}', host):
            raise ValueError('Invalid SMTP host')
        port = data['port']
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError('Invalid SMTP port')
        mode = data['tls']
        if mode not in ('starttls', 'ssl'):
            raise ValueError('TLS is required')
        sender = mailbox(data['sender'])
        name = data.get('sender_name', 'ZeroHackVPN')
        if not isinstance(name, str) or len(name) > 128 or any(ord(c) < 32 for c in name):
            raise ValueError('Invalid sender name')
        username = data.get('username', '')
        if not isinstance(username, str) or len(username) > 254 or any(ord(c) < 32 for c in username):
            raise ValueError('Invalid SMTP username')
        password_file = data.get('password_file')
        if bool(username) != bool(password_file):
            raise ValueError('SMTP username and password file must be configured together')
        password = ''
        if password_file:
            secret_path = Path(password_file)
            if not secret_path.is_absolute():
                raise ValueError('Password file must be absolute')
            password = secret_path.read_text().rstrip('\r\n')
            if not password or len(password) > 4096 or '\r' in password or '\n' in password:
                raise ValueError('Invalid SMTP password file')
        document = Path(data['document'])
        if not document.is_absolute():
            raise ValueError('Document path must be absolute')
        timeout = data.get('timeout', 20)
        if type(timeout) is not int or not 1 <= timeout <= 30:
            raise ValueError('Invalid SMTP timeout')
        settings = MailSettings(host, port, mode, sender, name, username, password, document, timeout)
        read_setup_document(settings)
        return settings
    except MailConfigurationError:
        raise
    except (KeyError, OSError, ValueError, TypeError) as exc:
        # Never include raw JSON, provider responses or secret values in errors.
        raise MailConfigurationError('Mail configuration or setup document is unavailable or invalid') from exc


def read_setup_document(settings):
    try:
        if settings.document.stat().st_size > 10 * 1024 * 1024:
            raise ValueError('Oversized PDF')
        content = settings.document.read_bytes()
        if not content.startswith(b'%PDF-'):
            raise ValueError('A PDF setup document is required')
        return content
    except (OSError, ValueError) as exc:
        raise MailConfigurationError('The VPN installation PDF is unavailable or invalid') from exc


def build_vpn_message(settings, *, recipient, username, config, delivery_id):
    recipient = mailbox(recipient)
    if not isinstance(username, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', username):
        raise MailConfigurationError('Invalid VPN username')
    if (not isinstance(config, bytes) or not config.startswith(b'[Interface]')
            or len(config) > 1024 * 1024
            or any(token not in config for token in (b'PrivateKey = ', b'[Peer]', b'Endpoint = '))):
        raise MailConfigurationError('Invalid VPN configuration attachment')
    try:
        identifier = str(UUID(str(delivery_id)))
    except ValueError as exc:
        raise MailConfigurationError('Invalid delivery identifier') from exc
    message = EmailMessage(policy=SMTP_POLICY)
    message['From'] = formataddr((settings.sender_name, settings.sender))
    message['To'] = recipient
    message['Subject'] = 'Your ZeroHackVPN configuration and setup guide'
    message['Message-ID'] = f'<zvpn-{identifier}@{settings.sender.rsplit("@", 1)[1]}>'
    message.set_content(VPN_MAIL_BODY)
    message.add_attachment(config, maintype='application', subtype='octet-stream', filename=f'{username}.conf')
    message.add_attachment(read_setup_document(settings), maintype='application', subtype='pdf', filename='Whizhack VPN Setup Guide.pdf')
    return message


def send_vpn_message(settings, message):
    """Return only after SMTP DATA acceptance. Acceptance is not inbox delivery."""
    recipient = mailbox(str(message['To']))
    # Build the wire representation before any SMTP transaction.
    wire = message.as_bytes()
    client = None
    submitting = False
    accepted = False
    try:
        context = ssl.create_default_context()
        if settings.tls == 'ssl':
            client = smtplib.SMTP_SSL(settings.host, settings.port, timeout=settings.timeout, context=context)
        elif settings.tls == 'starttls':
            client = smtplib.SMTP(settings.host, settings.port, timeout=settings.timeout)
            client.ehlo()
            client.starttls(context=context)
        else:
            raise MailConfigurationError('TLS is required')
        client.ehlo()
        if settings.username:
            client.login(settings.username, settings.password)
        submitting = True
        refused = client.sendmail(settings.sender, [recipient], wire)
        if refused:
            raise MailRejected('The SMTP server rejected the recipient')
        accepted = True
    except (smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused, smtplib.SMTPDataError) as exc:
        raise MailRejected('The SMTP server rejected the message') from exc
    except (smtplib.SMTPException, OSError) as exc:
        if submitting:
            raise MailOutcomeUnknown('SMTP outcome is uncertain; manual review is required before retrying') from exc
        raise MailRejected('Unable to establish an authenticated TLS SMTP connection') from exc
    finally:
        if client is not None:
            # A QUIT failure after DATA acceptance must never cause a resend.
            try:
                if accepted:
                    client.quit()
                else:
                    client.close()
            except (OSError, smtplib.SMTPException):
                pass
