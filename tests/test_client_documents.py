# SPDX-License-Identifier: AGPL-3.0-or-later
"""The AI apps' own client ID metadata documents, saved verbatim from their URLs on 10 December 2026.

Each must be accepted with the default settings, and keep every redirect URI it lists: a document that
lost one would still connect, but that app's sign-in through the lost callback would fail."""
import json
from pathlib import Path

import httpx
import pytest

from mcp_server_imap_smtp.auth.cimd import fetch_client_document
from mcp_server_imap_smtp.config import Settings
from mcp_server_imap_smtp.mail.hosts import MailServer

FIXTURES = Path(__file__).parent / "fixtures" / "client_documents"

# app (fixture name) -> the document's URL, which is also its client_id
DOCUMENTS = {
    "grok": "https://grok.com/oauth/mcp-client.json",
    "cursor": "https://cursor.com/oauth/mcp-client.json",
    "chatgpt": "https://chatgpt.com/oauth/client.json",
    "codex": "https://chatgpt.com/oauth/codex/client.json",
    "claude": "https://claude.ai/oauth/mcp-oauth-client-metadata",
    "claude-code": "https://claude.ai/oauth/claude-code-client-metadata",
    "vscode": "https://vscode.dev/oauth/client-metadata.json",
    "copilot-cli": "https://github.com/copilot/cli/client-metadata.json",
    "copilot-desktop": "https://github.com/copilot/desktop/client-metadata.json",
    "copilot": "https://github.com/copilot/client-metadata.json",
    "antigravity": "https://antigravity.google/oauth/client-metadata.json",
    "devin": "https://api.devin.ai/mcp/oauth/client-metadata.json",
    "zed": "https://zed.dev/oauth/client-metadata.json",
    "goose": "https://goose-docs.ai/oauth/client-metadata.json",
    "kiro": "https://kiro.dev/oauth/client-metadata.json",
    "slack": "https://slack.com/.well-known/oauth-client-metadata",
}

DEFAULTS = Settings(issuer_url="https://mcp.example.test", mail_resource_url="https://mcp.example.test/mail",
                    mail_servers=(MailServer("mail.example.test"),), db_path=Path("/nonexistent"))


def fixture(name: str) -> bytes:
    return (FIXTURES / f"{name}.json").read_bytes()


def test_every_fixture_is_listed():
    assert {p.stem for p in FIXTURES.glob("*.json")} == set(DOCUMENTS)


@pytest.mark.parametrize("name,url", DOCUMENTS.items(), ids=DOCUMENTS)
def test_each_app_document_is_accepted_with_every_redirect(name, url):
    body = fixture(name)
    served = []

    def handler(req):
        served.append(str(req.url))
        return httpx.Response(200, content=body, headers={"content-type": "application/json"})

    info = fetch_client_document(url, DEFAULTS, httpx.Client(transport=httpx.MockTransport(handler)))
    assert served == [url]
    assert info is not None and info.client_id == url and info.token_endpoint_auth_method == "none"
    assert [str(u) for u in info.redirect_uris] == json.loads(body)["redirect_uris"]
