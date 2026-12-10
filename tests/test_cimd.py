# SPDX-License-Identifier: AGPL-3.0-or-later
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from mcp_server_imap_smtp.auth.cimd import MAX_BYTES, fetch_client_document
from mcp_server_imap_smtp.auth.provider import GatewayProvider
from mcp_server_imap_smtp.config import Settings, redirect_allowed
from mcp_server_imap_smtp.store import Store
from mcp_server_imap_smtp.mail.hosts import MailServer

S = Settings(issuer_url="http://127.0.0.1:8765", mail_resource_url="http://127.0.0.1:8765/mail",
             mail_servers=(MailServer("mail1.hosting.example"),), db_path="/tmp/x")
URL = "https://chatgpt.com/oauth/client.json"
REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"


def good_doc(url=URL):
    return {"client_id": url, "client_name": "ChatGPT", "redirect_uris": [REDIRECT],
            "token_endpoint_auth_method": "none"}


class Recorder:
    """A MockTransport handler that counts how often the network was reached."""
    def __init__(self, response=None):
        self.calls, self.requests = 0, []
        self.response = response or (lambda req: httpx.Response(200, json=good_doc(str(req.url))))

    def __call__(self, req):
        self.calls += 1
        self.requests.append(req)
        return self.response(req)

    def client(self):
        return httpx.Client(transport=httpx.MockTransport(self))


def client_for(doc, status=200):
    return Recorder(lambda req: httpx.Response(status, json=doc)).client()


def test_valid_document():
    info = fetch_client_document(URL, S, client_for(good_doc()))
    assert info.client_id == URL and info.token_endpoint_auth_method == "none"


def test_rejects_mismatch_and_bad_redirects():
    assert fetch_client_document(URL, S, client_for({"client_id": "https://other/x", "redirect_uris": [REDIRECT]})) is None
    assert fetch_client_document(URL, S, client_for({"client_id": URL, "redirect_uris": ["https://evil.com/cb"]})) is None
    assert fetch_client_document("http://chatgpt.com/x", S, client_for({})) is None      # https only
    assert fetch_client_document("https://127.0.0.1/x", S, client_for({})) is None       # no IP literals


def test_rejects_non_none_auth_method_and_non_object_documents():
    assert fetch_client_document(URL, S, client_for({**good_doc(), "token_endpoint_auth_method": "client_secret_basic"})) is None
    assert fetch_client_document(URL, S, client_for([good_doc()])) is None
    assert fetch_client_document(URL, S, client_for(good_doc(), status=404)) is None


# ChatGPT's client ID metadata document, verbatim as fetched from https://chatgpt.com/oauth/client.json on
# 10 December 2026: the singular names private_key_jwt, the plural lists none as well.
CHATGPT_DOC = {"client_id": "https://chatgpt.com/oauth/client.json", "client_uri": "https://chatgpt.com/",
               "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"], "client_name": "ChatGPT",
               "logo_uri": "https://persistent.oaistatic.com/sonic/misc/openai-logo.png",
               "token_endpoint_auth_method": "private_key_jwt",
               "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
               "grant_types": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"],
               "response_types": ["code"], "token_endpoint_auth_signing_alg": "RS256",
               "jwks_uri": "https://chatgpt.com/oauth/jwks.json"}


def test_chatgpt_document_is_a_public_client():
    info = fetch_client_document(URL, S, client_for(CHATGPT_DOC))
    assert info is not None and info.token_endpoint_auth_method == "none"
    assert [str(u) for u in info.redirect_uris] == [REDIRECT]


def test_no_auth_method_at_all_means_none():
    doc = {k: v for k, v in good_doc().items() if k != "token_endpoint_auth_method"}
    assert fetch_client_document(URL, S, client_for(doc)).token_endpoint_auth_method == "none"


@pytest.mark.parametrize("fields", [
    {"token_endpoint_auth_methods_supported": ["private_key_jwt"]},                 # no method we support
    {"token_endpoint_auth_methods_supported": ["none", "client_secret_basic"]},     # shared secret named
    {"token_endpoint_auth_methods_supported": ["none", "client_secret_post"]},
    {"token_endpoint_auth_methods_supported": ["none", "client_secret_jwt"]},
    {"token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_methods_supported": ["none"]},
    {"token_endpoint_auth_methods_supported": "none"},                               # not a list
    {"token_endpoint_auth_methods_supported": ["none", 1]},                          # not all strings
    {"token_endpoint_auth_methods_supported": []},
])
def test_refused_auth_method_lists(fields):
    doc = {k: v for k, v in good_doc().items() if k != "token_endpoint_auth_method"}
    assert fetch_client_document(URL, S, client_for({**doc, **fields})) is None


@pytest.mark.parametrize("url", [
    "https://internal.example.com/client.json",     # not on the allowlist
    "https://chatgpt.com.evil.com/client.json",     # suffix trick
    "https://evilchatgpt.com/client.json",          # not a subdomain
    "https://localhost/client.json",
    "https://user:pw@chatgpt.com/client.json",      # userinfo
    "https://user@chatgpt.com/client.json",
    "https://chatgpt.com:8443/client.json",         # non-443 port
    "https://chatgpt.com/client.json#frag",         # fragment
    "https://[::1]/client.json",                    # IPv6 literal
    "https://chatgpt.com%09/x",                     # httpx.InvalidURL-style / encoded junk in the host
    "https://chatgpt.com\t/x",                      # raw control character (httpx.InvalidURL)
    "https://evil.com\\.chatgpt.com/x",             # backslash: parsers disagree about the host
    "https://evil.com\\@chatgpt.com/x",
    "https://chatgpt.com\\@evil.com/x",
    "https://evil.com%2f.chatgpt.com/x",
    "https://a b.chatgpt.com/x",
    "https://chatgpt.com./x",                       # trailing dot
    "https://.chatgpt.com/x",
    "https://chatgpt.com:/x" + "\x00",
])
def test_refused_urls_never_reach_the_network(url):
    rec = Recorder()
    assert fetch_client_document(url, S, rec.client()) is None
    assert rec.calls == 0


def test_allowlisted_subdomain_and_explicit_443_are_fetched():
    sub = "https://auth.openai.com/client.json"
    rec = Recorder(lambda req: httpx.Response(200, json=good_doc(sub)))
    assert fetch_client_document(sub, S, rec.client()).client_id == sub
    explicit = "https://chatgpt.com:443/client.json"
    rec2 = Recorder(lambda req: httpx.Response(200, json=good_doc(explicit)))
    assert fetch_client_document(explicit, S, rec2.client()).client_id == explicit


def test_allowlist_is_configurable():
    s = Settings(issuer_url=S.issuer_url, mail_resource_url=S.mail_resource_url, mail_servers=S.mail_servers,
                 db_path=S.db_path, cimd_allowed_hosts=("example.org",))
    url = "https://example.org/c.json"
    rec = Recorder(lambda req: httpx.Response(200, json={"client_id": url, "redirect_uris": [REDIRECT]}))
    assert fetch_client_document(url, s, rec.client()) is not None
    assert fetch_client_document(URL, s, Recorder().client()) is None


def test_oversize_body_is_refused_while_streaming():
    big = b'{"client_id": "' + b"x" * (MAX_BYTES + 1) + b'"}'
    assert fetch_client_document(URL, S, Recorder(lambda req: httpx.Response(200, content=big)).client()) is None

    class Endless(httpx.SyncByteStream):
        def __init__(self):
            self.yielded = 0
        def __iter__(self):
            while True:
                self.yielded += 1
                yield b"x" * 1024
                assert self.yielded < 1000, "the body was read without a cap"

    stream = Endless()
    assert fetch_client_document(URL, S, Recorder(lambda req: httpx.Response(200, stream=stream)).client()) is None
    assert stream.yielded <= MAX_BYTES // 1024 + 2


def test_redirects_are_not_followed():
    rec = Recorder(lambda req: httpx.Response(302, headers={"location": "https://chatgpt.com/other.json"})
                   if req.url.path == "/oauth/client.json" else httpx.Response(200, json=good_doc()))
    assert fetch_client_document(URL, S, rec.client()) is None
    assert rec.calls == 1


def test_slow_drip_body_hits_the_total_deadline():
    now = [0.0]

    class Drip(httpx.SyncByteStream):
        def __init__(self):
            self.yielded = 0
        def __iter__(self):
            while True:
                self.yielded += 1
                now[0] += 1.0                # each tiny chunk "takes" one second
                yield b" "

    stream = Drip()
    rec = Recorder(lambda req: httpx.Response(200, stream=stream))
    assert fetch_client_document(URL, S, rec.client(), clock=lambda: now[0]) is None
    assert stream.yielded <= 7               # gave up at the 5 s deadline, long before the size cap


def test_fetch_sets_a_timeout_and_accepts_json():
    rec = Recorder()
    fetch_client_document(URL, S, rec.client())
    assert rec.requests[0].headers["accept"] == "application/json"
    assert rec.requests[0].extensions["timeout"]["read"] == 5.0


# provider: in-memory 24 h cache, not persisted
@pytest.fixture
def anyio_backend():
    return "asyncio"


def make_provider(tmp_path, rec, now):
    s = Settings(issuer_url=S.issuer_url, mail_resource_url=S.mail_resource_url, mail_servers=S.mail_servers,
                 db_path=tmp_path / "s.sqlite")
    store = Store(s.db_path)
    return GatewayProvider(s, store, cimd_http=rec.client(), clock=lambda: now[0]), store


@pytest.mark.anyio
async def test_get_client_caches_for_24h_without_persisting(tmp_path):
    rec, now = Recorder(), [1000.0]
    prov, store = make_provider(tmp_path, rec, now)
    first = await prov.get_client(URL)
    assert first.client_id == URL and rec.calls == 1
    now[0] += 86400 - 1
    assert (await prov.get_client(URL)).client_id == URL and rec.calls == 1   # within TTL: no refetch
    assert store.get_client(URL) is None                                      # never persisted
    now[0] += 2
    await prov.get_client(URL)
    assert rec.calls == 2                                                      # expired: refetched


@pytest.mark.anyio
async def test_failures_are_cached_for_60s_and_plain_ids_skip_the_network(tmp_path):
    rec, now = Recorder(lambda req: httpx.Response(500)), [0.0]
    prov, _ = make_provider(tmp_path, rec, now)
    assert await prov.get_client(URL) is None and await prov.get_client(URL) is None
    assert rec.calls == 1                      # the second attempt within 60 s never fetches
    now[0] += 59
    assert await prov.get_client(URL) is None and rec.calls == 1
    now[0] += 2
    assert await prov.get_client(URL) is None and rec.calls == 2
    assert await prov.get_client("not-a-url") is None
    assert await prov.get_client("https://internal.example.com/x") is None
    assert rec.calls == 2


@pytest.mark.anyio
async def test_a_refused_document_is_logged_once_with_only_its_url(tmp_path, caplog):
    import logging
    secret_doc = {**good_doc(), "token_endpoint_auth_methods_supported": ["private_key_jwt"], "client_name": "SECRETNAME"}
    rec, now = Recorder(lambda req: httpx.Response(200, json=secret_doc)), [0.0]
    prov, _ = make_provider(tmp_path, rec, now)
    with caplog.at_level(logging.WARNING, logger="mcp_server_imap_smtp.auth.provider"):
        await prov.get_client(URL)
        await prov.get_client(URL)                          # within 60 s: no fetch, no second line
        await prov.get_client("https://internal.example.com/x")   # refused before any fetch: no line
    lines = [r.getMessage() for r in caplog.records if r.name == "mcp_server_imap_smtp.auth.provider"]
    assert lines == [f"client metadata document refused or unreachable: {URL!r}"]
    assert rec.calls == 1


@pytest.mark.anyio
async def test_a_full_failure_cache_logs_no_more_lines(tmp_path, caplog, monkeypatch):
    # A caller varying the URL can fill the failure cache; a failure it cannot record is not logged,
    # so the log is never noisier than once a minute per URL the cache holds.
    import logging
    import mcp_server_imap_smtp.auth.provider as provider
    monkeypatch.setattr(provider, "CIMD_CACHE_MAX", 2)
    rec, now = Recorder(lambda req: httpx.Response(404)), [0.0]
    prov, _ = make_provider(tmp_path, rec, now)
    with caplog.at_level(logging.WARNING, logger="mcp_server_imap_smtp.auth.provider"):
        for n in range(2):
            await prov.get_client(f"{URL}?n={n}")
        for _ in range(3):
            await prov.get_client(f"{URL}?n=9")      # the table is full: fetched each time, logged never
    lines = [r.getMessage() for r in caplog.records if r.name == "mcp_server_imap_smtp.auth.provider"]
    assert len(lines) == 2 and rec.calls == 5


@pytest.mark.anyio
async def test_concurrent_requests_for_one_failing_url_log_one_line(tmp_path, caplog):
    # Parallel requests all pass the failure check before any fetch ends; only the first to record
    # the failure logs, so the line stays once a minute per URL however the requests arrive.
    import logging
    import time
    import anyio

    def slow_404(req):
        time.sleep(0.05)
        return httpx.Response(404)

    rec, now = Recorder(slow_404), [0.0]
    prov, _ = make_provider(tmp_path, rec, now)
    with caplog.at_level(logging.WARNING, logger="mcp_server_imap_smtp.auth.provider"):
        async with anyio.create_task_group() as tg:
            for _ in range(20):
                tg.start_soon(prov.get_client, URL)
    lines = [r.getMessage() for r in caplog.records if r.name == "mcp_server_imap_smtp.auth.provider"]
    assert lines == [f"client metadata document refused or unreachable: {URL!r}"]


@pytest.mark.anyio
async def test_refused_urls_do_not_raise_from_get_client(tmp_path):
    rec, now = Recorder(), [0.0]
    prov, _ = make_provider(tmp_path, rec, now)
    for bad in ("https://chatgpt.com%09/x", "https://chatgpt.com\t/x", "https://evil.com\\.chatgpt.com/x"):
        assert await prov.get_client(bad) is None
    assert rec.calls == 0


@pytest.mark.anyio
async def test_cimd_fetches_use_their_own_small_worker_limiter(tmp_path):
    import threading
    import time
    import anyio
    lock, live, peak = threading.Lock(), [0], [0]

    def handler(req):
        with lock:
            live[0] += 1
            peak[0] = max(peak[0], live[0])
        time.sleep(0.05)
        with lock:
            live[0] -= 1
        return httpx.Response(200, json=good_doc(str(req.url)))

    prov, _ = make_provider(tmp_path, Recorder(handler), [0.0])
    urls = [f"https://c{i}.chatgpt.com/c.json" for i in range(12)]
    async with anyio.create_task_group() as tg:
        for u in urls:
            tg.start_soon(prov.get_client, u)
    assert 1 < peak[0] <= 4


@pytest.mark.anyio
async def test_cache_size_is_bounded(tmp_path):
    rec, now = Recorder(lambda req: httpx.Response(404)), [0.0]
    prov, _ = make_provider(tmp_path, rec, now)
    for i in range(1500):
        await prov.get_client(f"https://c.chatgpt.com/{i}.json")
    assert len(prov._cimd_failures) <= 1024


CLAUDE_CODE = "https://claude.ai/oauth/claude-code-client-metadata"


def claude_code_doc(req):
    # Claude Code's published client metadata document lists loopback redirects with no port and picks a
    # free port at run time (RFC 8252 section 7.3).
    return httpx.Response(200, json={"client_id": CLAUDE_CODE, "client_name": "Claude Code",
                                     "redirect_uris": ["http://localhost/callback", "http://127.0.0.1/callback"],
                                     "token_endpoint_auth_method": "none",
                                     "grant_types": ["authorization_code", "refresh_token"],
                                     "response_types": ["code"]})


@pytest.mark.anyio
async def test_claude_code_loopback_redirect_on_any_port(tmp_path):
    from pydantic import AnyUrl
    from mcp.shared.auth import InvalidRedirectUriError
    prov, _ = make_provider(tmp_path, Recorder(claude_code_doc), [1000.0])
    client = await prov.get_client(CLAUDE_CODE)
    for ok in ("http://localhost:64766/callback", "http://127.0.0.1:50000/callback", "http://localhost/callback"):
        assert str(client.validate_redirect_uri(AnyUrl(ok))) == ok
    for bad in ("http://localhost:64766/other",          # path must match
                "https://localhost:64766/callback",      # http only for loopback
                "http://127.0.0.2:64766/callback",        # not a loopback host we accept
                "http://[::1]:64766/callback",            # host must match a registered one
                "http://localhost:64766/callback?x=1",    # query must match
                "http://evil.example:64766/callback"):
        with pytest.raises(InvalidRedirectUriError):
            client.validate_redirect_uri(AnyUrl(bad))


@pytest.mark.anyio
async def test_non_loopback_redirects_stay_exact(tmp_path):
    from pydantic import AnyUrl
    from mcp.shared.auth import InvalidRedirectUriError
    prov, _ = make_provider(tmp_path, Recorder(), [1000.0])
    client = await prov.get_client(URL)
    assert str(client.validate_redirect_uri(AnyUrl(REDIRECT))) == REDIRECT
    with pytest.raises(InvalidRedirectUriError):
        client.validate_redirect_uri(AnyUrl("https://chatgpt.com:8443/connector_platform_oauth_redirect"))


@pytest.mark.parametrize("uri", ["cursor://anysphere.cursor-mcp/oauth/callback",
                                 "https://www.cursor.com/agents/mcp/oauth/callback"])
def test_cursor_callbacks_are_on_the_default_list(uri):
    s = Settings(issuer_url="https://mcp.example", mail_resource_url="https://mcp.example/mail",
                 mail_servers=(MailServer("mail.example"),), db_path=Path("/nonexistent"))
    assert redirect_allowed(uri, s)
    assert not redirect_allowed(uri, replace(s, redirect_allowlist=()))      # an operator can drop them
    assert not redirect_allowed(uri + "x", s)


# Keep, do not refuse: a document keeps the redirect URIs the allowlist accepts and drops the rest; only a
# document with none left is refused. A vendor adding one callback must not lock its users out, and a code
# still only ever goes to an allowlisted URI.
UNKNOWN = "https://new-callback.example.test/cb"


def test_a_document_keeps_its_allowed_redirects_and_drops_the_rest():
    info = fetch_client_document(URL, S, client_for({**good_doc(), "redirect_uris": [UNKNOWN, REDIRECT]}))
    assert info is not None and [str(u) for u in info.redirect_uris] == [REDIRECT]


def test_a_document_with_no_allowed_redirect_is_still_refused():
    doc = {**good_doc(), "redirect_uris": [UNKNOWN, "https://evil.example.test/cb"]}
    assert fetch_client_document(URL, S, client_for(doc)) is None


def test_fetch_reports_the_dropped_redirects_to_the_caller():
    dropped = []
    fetch_client_document(URL, S, client_for({**good_doc(), "redirect_uris": [UNKNOWN, REDIRECT]}), dropped=dropped)
    assert dropped == [UNKNOWN]
    dropped = []
    fetch_client_document(URL, S, client_for({**good_doc(), "redirect_uris": [UNKNOWN]}), dropped=dropped)
    assert dropped == [UNKNOWN]


def provider_lines(caplog):
    return [r.getMessage() for r in caplog.records if r.name == "mcp_server_imap_smtp.auth.provider"]


@pytest.mark.anyio
async def test_a_dropped_redirect_is_logged_once_with_only_the_document_url(tmp_path, caplog):
    import logging
    doc = {**good_doc(), "client_name": "SECRETNAME", "logo_uri": "https://chatgpt.com/SECRETLOGO.png",
           "redirect_uris": [UNKNOWN, REDIRECT]}
    rec, now = Recorder(lambda req: httpx.Response(200, json=doc)), [0.0]
    prov, _ = make_provider(tmp_path, rec, now)
    with caplog.at_level(logging.WARNING, logger="mcp_server_imap_smtp.auth.provider"):
        client = await prov.get_client(URL)
        await prov.get_client(URL)                    # cached for 24 h: no fetch, no second line
    assert [str(u) for u in client.redirect_uris] == [REDIRECT]
    assert provider_lines(caplog) == [f"client metadata document {URL!r}: redirect_uri {UNKNOWN!r} not allowed, dropped"]
    assert "SECRETNAME" not in caplog.text and "SECRETLOGO" not in caplog.text and rec.calls == 1


@pytest.mark.anyio
async def test_a_document_left_with_no_redirect_logs_its_drops_once(tmp_path, caplog):
    import logging
    doc = {**good_doc(), "client_name": "SECRETNAME", "redirect_uris": [UNKNOWN]}
    rec, now = Recorder(lambda req: httpx.Response(200, json=doc)), [0.0]
    prov, _ = make_provider(tmp_path, rec, now)
    with caplog.at_level(logging.WARNING, logger="mcp_server_imap_smtp.auth.provider"):
        assert await prov.get_client(URL) is None
        assert await prov.get_client(URL) is None     # failure cached for 60 s: no fetch, no line
    assert provider_lines(caplog) == [
        f"client metadata document {URL!r}: redirect_uri {UNKNOWN!r} not allowed, dropped",
        f"client metadata document refused or unreachable: {URL!r}"]
    assert "SECRETNAME" not in caplog.text and rec.calls == 1


@pytest.mark.anyio
async def test_a_full_failure_cache_logs_no_dropped_redirects(tmp_path, caplog, monkeypatch):
    import logging
    import mcp_server_imap_smtp.auth.provider as provider
    monkeypatch.setattr(provider, "CIMD_CACHE_MAX", 1)
    rec, now = Recorder(lambda req: httpx.Response(200, json={**good_doc(str(req.url)), "redirect_uris": [UNKNOWN]})), [0.0]
    prov, _ = make_provider(tmp_path, rec, now)
    with caplog.at_level(logging.WARNING, logger="mcp_server_imap_smtp.auth.provider"):
        await prov.get_client(f"{URL}?n=0")
        for _ in range(3):
            await prov.get_client(f"{URL}?n=9")       # the table is full: fetched each time, logged never
    assert len(provider_lines(caplog)) == 2 and rec.calls == 4


@pytest.mark.anyio
async def test_dropped_redirect_lines_are_capped_per_document(tmp_path, caplog):
    import logging
    doc = {**good_doc(), "redirect_uris": [f"https://x{i}.example.test/cb" for i in range(40)] + [REDIRECT]}
    prov, _ = make_provider(tmp_path, Recorder(lambda req: httpx.Response(200, json=doc)), [0.0])
    with caplog.at_level(logging.WARNING, logger="mcp_server_imap_smtp.auth.provider"):
        assert await prov.get_client(URL) is not None
    lines = provider_lines(caplog)
    assert len(lines) == 11 and lines[-1] == f"client metadata document {URL!r}: 30 more redirect_uris not allowed, dropped"


@pytest.mark.anyio
async def test_parallel_first_fetches_log_a_dropped_redirect_once(tmp_path, caplog):
    # Several requests can miss the cache and fetch together; only the first to cache the document logs,
    # as the failure branch does, so the line still appears once per cache period.
    import logging
    import time
    import anyio

    def slow(req):
        time.sleep(0.05)
        return httpx.Response(200, json={**good_doc(), "redirect_uris": [UNKNOWN, REDIRECT]})
    prov, _ = make_provider(tmp_path, Recorder(slow), [0.0])
    with caplog.at_level(logging.WARNING, logger="mcp_server_imap_smtp.auth.provider"):
        async with anyio.create_task_group() as tg:
            for _ in range(5):
                tg.start_soon(prov.get_client, URL)
    assert provider_lines(caplog) == [f"client metadata document {URL!r}: redirect_uri {UNKNOWN!r} not allowed, dropped"]
