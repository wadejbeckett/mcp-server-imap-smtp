# SPDX-License-Identifier: AGPL-3.0-or-later
"""Live vendor check: each AI app's real client ID metadata document, fetched now over the internet with
the real fetcher and the default settings, is still accepted with every redirect URI it lists. A vendor
that changes its document (a new callback, a moved URL) shows up here before its users are locked out.

Deselected by default; run it before a deploy with:  pytest -m live"""
import pytest

from mcp_server_imap_smtp.auth.cimd import fetch_client_document
from tests.test_client_documents import DEFAULTS, DOCUMENTS

pytestmark = pytest.mark.live


@pytest.mark.parametrize("url", DOCUMENTS.values(), ids=DOCUMENTS)
def test_live_document_is_accepted_with_every_redirect(url):
    dropped: list[str] = []
    info = fetch_client_document(url, DEFAULTS, dropped=dropped)
    assert info is not None, f"{url} was refused or did not answer"
    assert dropped == [], f"{url} lists redirect URIs not on the default allowlist: {dropped}"
