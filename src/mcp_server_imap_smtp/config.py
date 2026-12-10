# SPDX-License-Identifier: AGPL-3.0-or-later
"""Runtime settings, loaded from one TOML file. Environment-specific values live only here."""
from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urlparse

from .mail.hosts import MailServer, address_literal, is_ehlo_name

DEFAULT_REDIRECTS = (
    "https://claude.ai/api/mcp/auth_callback",
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://chatgpt.com/connector/oauth/*",  # a trailing * = this URL or anything under it
    "https://grok.com/connectors-oauth-exchange-code/",      # exact: the trailing slash is part of it
    "cursor://anysphere.cursor-mcp/oauth/callback",          # Grok Build desktop (formerly Cursor)
    "https://www.cursor.com/agents/mcp/oauth/callback",      # Grok Build agents on the web (formerly Cursor)
    # Every entry below is exact: no trailing slash unless shown, no prefix.
    "https://console.x.ai/connectors-oauth-exchange-code/",  # Grok Business (listed in Grok's document)
    "https://www.cursor.com/bot/mcp/oauth/callback",         # Grok Bot (listed in Grok Build's document at cursor.com)
    "https://vscode.dev/redirect",                           # VS Code (web and desktop)
    "https://insiders.vscode.dev/redirect",                  # VS Code Insiders
    "github-app://oauth/callback",                           # GitHub Copilot app
    "https://antigravity.google/oauth-callback",             # Google Antigravity
    "https://antigravity.google.com/oauth/callback",         # Google Antigravity
    "https://vertexaisearch.cloud.google.com/oauth-redirect",    # Gemini Enterprise
    "https://teams.microsoft.com/api/platform/v1.0/oAuthRedirect",  # Microsoft 365 Copilot
    "https://www.perplexity.ai/rest/connections/oauth_callback",         # Perplexity
    "https://enterprise.perplexity.ai/rest/connections/oauth_callback",  # Perplexity Enterprise
    "https://api.devin.ai/mcp/oauth/document-callback",      # Devin
    "https://oauth2.slack.com/external/auth/callback",       # Slack
    "https://www.make.com/oauth/cb/mcp",                     # Make
    "warp://mcp/oauth2callback",                             # Warp
    "https://callback.mistral.ai/v1/integrations_auth/oauth2_callback",  # Mistral Le Chat
)

# Client ID Metadata Document hosts: the AI vendors that publish their own app's document on their own domain.
DEFAULT_CIMD_HOSTS = (
    "chatgpt.com", "openai.com",                 # ChatGPT, Codex
    "claude.ai", "claude.com", "anthropic.com",  # Claude, Claude Code
    "grok.com",                                  # Grok
    "cursor.com",                                # Grok Build (formerly Cursor), Grok Bot
    "vscode.dev",                                # VS Code
    "github.com",                                # GitHub Copilot (CLI, app)
    "antigravity.google",                        # Google Antigravity
    "api.devin.ai",                              # Devin
    "zed.dev",                                   # Zed
    "goose-docs.ai",                             # goose
    "kiro.dev",                                  # Kiro
    "slack.com",                                 # Slack
)


SEND_MODES = ("send", "draft_only", "off")


@dataclass(frozen=True)
class Settings:
    issuer_url: str
    mail_resource_url: str
    mail_servers: tuple[MailServer, ...]   # at least one; see load_settings for the TOML forms
    db_path: Path
    operator_name: str = "the operator"   # the hosting company, as users see it
    product_name: str = "Mail Connector"  # the connector's name: MCP server name, instructions, sign-in page
    support_url: str = ""                 # shown to users when set (http or https only)
    support_email: str = ""               # shown to users when set
    legacy_mail_host: str = ""            # server for mailboxes sealed before servers were (see legacy_server)
    listen_host: str = "127.0.0.1"
    listen_port: int = 8765
    redirect_allowlist: tuple[str, ...] = DEFAULT_REDIRECTS
    allow_loopback_redirects: bool = True
    access_ttl: int = 3600
    refresh_ttl: int = 30 * 86400
    code_ttl: int = 300
    grant_max_age: int = 90 * 86400   # a connection ends this long after sign-in, however often it refreshes; 0 = never
    pending_ttl: int = 300        # a sign-in page left open longer must be started again from the AI app
    login_failures: int = 5       # wrong passwords per client IP (IPv6: per /64) and per mailbox, per login_window
    login_window: int = 900
    login_daily_failures: int = 20    # wrong passwords per mailbox per 24 hours
    host_login_failures: int = 50     # wrong passwords per mail server, all clients together, per login_window
    request_login_failures: int = 5   # wrong passwords on one sign-in page before the user must start again
    register_limit: int = 30      # POST /register per client IP per login_window
    register_overall_limit: int = 1000   # POST /register from all clients together per login_window
    authorize_limit: int = 30     # GET and POST /authorize together, per client IP per login_window
    token_limit: int = 120        # POST /token per client IP per login_window
    trusted_proxy: bool = False
    forwarded_allow_ips: str = "127.0.0.1"   # reverse proxy address(es) whose X-Forwarded-For is trusted
    extra_allowed_hosts: tuple[str, ...] = field(default_factory=tuple)
    # Mailboxes in one connection (grant): 0 means no limit. The sign-in form is still bounded in bytes.
    max_mailboxes: int = 0
    # mail_search mailbox="*" searches at most this many of a grant's mailboxes per call (in sign-in
    # order; the rest are listed as not searched). 0 means every mailbox.
    search_max_mailboxes: int = 0
    # Sending. "send": mail_send and mail_draft; "draft_only": mail_draft but no mail_send (the AI prepares
    # replies, a person sends them from the mail app); "off": neither. The per-grant caps below are off
    # (0 = unlimited) unless the operator sets them; they count in memory. The mail server's own outgoing
    # limits apply either way.
    send_mode: str = "send"
    send_hourly_limit: int = 0        # messages sent per grant per hour; 0 = no cap
    send_daily_limit: int = 0         # messages sent per grant per 24 hours; 0 = no cap
    send_max_recipients: int = 0      # To + Cc + Bcc on one message; 0 = no cap
    send_allow_bcc: bool = True
    # Mail server sessions (mail/sessions.py). Each [[mail_servers]] entry caps the sessions open on it at once
    # (max_sessions, default 8); max_sessions_per_mailbox caps the IMAP sessions one mailbox has open, below
    # Dovecot's mail_max_userip_connections (10 on Plesk), since every client connects from this one address.
    # A logged-in IMAP session is kept for imap_idle_seconds after a call and reused by the next call for the
    # same connection and mailbox; 0 turns reuse off. It is never reused once imap_max_session_age seconds have
    # passed since its login, so a password changed on the mail server takes effect within that time.
    max_sessions_per_mailbox: int = 4
    # Tool calls one connection (grant) runs at once; a further call waits its turn, and is told the
    # connection is busy if none comes free in 30 seconds. mail_search mailbox="*" counts as one call.
    max_calls_per_grant: int = 4
    imap_idle_seconds: int = 60
    imap_max_session_age: int = 300
    # Client ID Metadata Document URLs are fetched only from these hosts (exact or subdomain): SSRF guard.
    cimd_allowed_hosts: tuple[str, ...] = DEFAULT_CIMD_HOSTS
    # A file holding the server's sealing secret (at least 32 bytes), mixed into the key that wraps each grant
    # key. Kept outside the database and its backups. Unset: the systemd credential "sealing-secret" is used
    # when the unit loads one (LoadCredential=), otherwise none (grant keys are wrapped with the token alone).
    sealing_secret_file: str = ""
    # The name the connector gives in SMTP EHLO. Unset: the host name in issuer_url (an address literal when
    # that is an IP address). Never the machine's own name, which would leak or invent one. A
    # [[mail_servers]] entry may set its own.
    ehlo_name: str = ""

    def __post_init__(self):
        if isinstance(self.mail_servers, list):
            object.__setattr__(self, "mail_servers", tuple(self.mail_servers))
        if not self.mail_servers or not all(isinstance(m, MailServer) for m in self.mail_servers):
            raise ValueError("mail_servers must hold at least one MailServer")
        if self.ehlo_name and not is_ehlo_name(self.ehlo_name):
            raise ValueError("ehlo_name must be a DNS name or an address literal such as [192.0.2.1]")
        ehlo = self.ehlo_name or _public_ehlo_name(self.issuer_url)
        object.__setattr__(self, "mail_servers", tuple(
            m if m.ehlo_name or not ehlo else replace(m, ehlo_name=ehlo) for m in self.mail_servers))
        for name in ("operator_name", "product_name"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name).strip():
                raise ValueError(f"{name} must be a non-empty string")
        if self.support_url and urlparse(self.support_url).scheme not in ("http", "https"):
            raise ValueError("support_url must be an http or https URL")
        if self.legacy_mail_host and self.legacy_mail_host not in {m.host for m in self.mail_servers}:
            raise ValueError("legacy_mail_host must be the host of one of the configured mail servers")
        if self.send_mode not in SEND_MODES:
            raise ValueError(f"send_mode must be one of {', '.join(SEND_MODES)}")
        for name in ("max_mailboxes", "search_max_mailboxes", "send_hourly_limit", "send_daily_limit",
                     "send_max_recipients"):
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise ValueError(f"{name} must be a whole number, 0 or more (0 means no limit)")
        if type(self.max_sessions_per_mailbox) is not int or self.max_sessions_per_mailbox < 1:
            raise ValueError("max_sessions_per_mailbox must be a whole number, 1 or more")
        if type(self.grant_max_age) is not int or self.grant_max_age < 0:
            raise ValueError("grant_max_age must be a whole number of seconds, 0 or more (0 means no limit)")
        if type(self.max_calls_per_grant) is not int or self.max_calls_per_grant < 1:
            raise ValueError("max_calls_per_grant must be a whole number, 1 or more")
        if type(self.imap_idle_seconds) is not int or self.imap_idle_seconds < 0:
            raise ValueError("imap_idle_seconds must be a whole number of seconds, 0 or more (0 turns reuse off)")
        if type(self.imap_max_session_age) is not int or self.imap_max_session_age < 0:
            raise ValueError("imap_max_session_age must be a whole number of seconds, 0 or more (0 turns reuse off)")
        if self.support_email and ("@" not in self.support_email or any(c in self.support_email for c in " <>\"'")):
            raise ValueError("support_email must be a plain email address")

    @property
    def legacy_server(self) -> MailServer | None:
        """Where a mailbox sealed as a bare password (before its server was sealed with it) signs in:
        the server named by legacy_mail_host; when that is unset, the only server if exactly one is
        configured; otherwise None, and such a mailbox must be reconnected (never guessed)."""
        if self.legacy_mail_host:
            return next(m for m in self.mail_servers if m.host == self.legacy_mail_host)
        return self.mail_servers[0] if len(self.mail_servers) == 1 else None

    @property
    def mail_path(self) -> str:
        return urlparse(self.mail_resource_url).path or "/"

    @property
    def service_url(self) -> str:
        """Where the mail service's own pages live: the MCP endpoint's URL (mail_resource_url), so the sign-in
        and manage pages sit under the same service path ("/mail/login") and another service mounted on the
        same gateway cannot clash with them. The OAuth endpoints and metadata stay at the issuer's root."""
        return self.mail_resource_url.rstrip("/")

    @property
    def service_path(self) -> str:
        """service_url's path without a trailing slash: "/mail", or "" when the service is the whole site."""
        return self.mail_path.rstrip("/")

    @property
    def public_host(self) -> str:
        return urlparse(self.issuer_url).netloc


def _public_ehlo_name(issuer_url: str) -> str:
    """The host name in issuer_url as an EHLO name; an IP address becomes an address literal; "" if neither."""
    host = urlparse(issuer_url).hostname or ""
    try:
        return address_literal(host)
    except ValueError:
        return host if is_ehlo_name(host) else ""


_SERVER_KEYS = {"host", "imap_port", "smtp_port", "domains", "match_mx", "max_sessions", "imap_security",
                "smtp_security", "ehlo_name"}
_SERVER_DEFAULT_KEYS = ("imap_port", "smtp_port", "imap_security", "smtp_security")


def _mail_servers(raw: dict) -> tuple[MailServer, ...]:
    """Either `[[mail_servers]]` tables or the legacy `mail_host = "..."` (one server for every
    address, no DNS), never both. Top-level imap_port, smtp_port, imap_security and smtp_security are
    the defaults for each; a port set nowhere follows the server's security mode. A top-level port
    belongs to the top-level mode, so an entry that chooses another mode must name its own port."""
    defaults = {key: raw.pop(key) for key in _SERVER_DEFAULT_KEYS if key in raw}
    tables, legacy = raw.pop("mail_servers", None), raw.pop("mail_host", None)
    if tables is not None and legacy is not None:
        raise ValueError("set either mail_host or [[mail_servers]], not both")
    if legacy is not None:
        return (MailServer(host=legacy, domains=("*",), match_mx=False, **defaults),)
    if not tables:
        raise ValueError("no mail server configured: add [[mail_servers]] (or the legacy mail_host)")
    if not isinstance(tables, list) or not all(isinstance(t, dict) for t in tables):
        raise ValueError("mail_servers must be an array of tables ([[mail_servers]])")
    servers = []
    for table in tables:
        unknown = set(table) - _SERVER_KEYS
        if unknown or "host" not in table:
            raise ValueError(f"[[mail_servers]] entry {table.get('host', '?')!r}: "
                             + (f"unknown key(s) {sorted(unknown)}" if unknown else "host is required"))
        if not isinstance(table.get("domains", []), list):
            raise ValueError(f"[[mail_servers]] entry {table['host']!r}: domains must be a list")
        for service in ("imap", "smtp"):
            mode, port = f"{service}_security", f"{service}_port"
            if (port in defaults and port not in table and mode in table
                    and table[mode] != defaults.get(mode, "tls")):
                raise ValueError(f"[[mail_servers]] entry {table['host']!r}: {mode} = {table[mode]!r} differs "
                                 f"from the top-level mode, so the top-level {port} = {defaults[port]!r} does "
                                 f"not fit it; set {port} in this entry")
        servers.append(MailServer(**{**defaults, **table, "domains": tuple(table.get("domains", ()))}))
    hosts = [s.host for s in servers]
    if len(set(hosts)) != len(hosts):
        raise ValueError("each [[mail_servers]] host may appear only once")
    return tuple(servers)


def load_settings(path: Path) -> Settings:
    raw = tomllib.loads(Path(path).read_text())
    raw["db_path"] = Path(raw["db_path"])
    raw["mail_servers"] = _mail_servers(raw)
    for key in ("redirect_allowlist", "extra_allowed_hosts", "cimd_allowed_hosts"):
        if key in raw:
            raw[key] = tuple(raw[key])
    return Settings(**raw)


SEALING_SECRET_MIN = 32
SEALING_CREDENTIAL = "sealing-secret"


def load_sealing_secret(settings: Settings, env: dict | None = None) -> bytes | None:
    """The sealing secret from settings.sealing_secret_file, else from $CREDENTIALS_DIRECTORY/sealing-secret
    (systemd LoadCredential=), else None. Surrounding whitespace is ignored. A configured file that is
    missing or shorter than 32 bytes stops the service rather than running without it."""
    env = os.environ if env is None else env
    path = settings.sealing_secret_file
    if not path and env.get("CREDENTIALS_DIRECTORY"):
        candidate = Path(env["CREDENTIALS_DIRECTORY"]) / SEALING_CREDENTIAL
        path = str(candidate) if candidate.exists() else ""
    if not path:
        return None
    try:
        secret = Path(path).read_bytes().strip()
    except OSError as exc:
        raise ValueError(f"sealing secret {path} cannot be read ({exc.__class__.__name__})") from None
    if len(secret) < SEALING_SECRET_MIN:
        raise ValueError(f"sealing secret {path} is shorter than {SEALING_SECRET_MIN} bytes")
    return secret


# In what follows a prefix entry: no climbing out of the prefix once a client or browser normalises or
# decodes the path ("..", backslashes, encoded dots, slashes and backslashes, a double-encoded %), no
# path parameters and no fragment.
_UNSAFE_REMAINDER = re.compile(r"\.\.|\\|%2e|%2f|%5c|%25|;|#", re.IGNORECASE)


def redirect_allowed(uri: str, settings: Settings) -> bool:
    parsed = urlparse(uri)
    # RFC 8252 section 7.3: native apps use an http loopback redirect on any port, IPv4 or IPv6 ([::1]).
    if settings.allow_loopback_redirects and parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost", "::1"):
        return True
    for allowed in settings.redirect_allowlist:
        if allowed.endswith("*"):
            # A prefix entry: the URL before the * or anything under it (see _UNSAFE_REMAINDER).
            prefix = allowed[:-1]
            if uri.startswith(prefix) and not _UNSAFE_REMAINDER.search(uri[len(prefix):]):
                return True
        elif uri == allowed:        # every other entry, a trailing slash included, matches exactly
            return True
    return False
