"""Human-private setup inside an independently trusted customer/provider runtime.

This module opens no listener. A qualified hosting adapter must authenticate the
human browser independently, keep that browser inaccessible to agent tools, and
inject RuntimeHumanPrincipal into the reserved WSGI context key. HTTP headers
never establish that identity. Policy declarations are prerequisites, not proof
that any existing provider or public origin satisfies them. Mounting this on the
ordinary Anamnesis API host is not a private-enrollment path.

Recovery words appear only in one authenticated browser response, never in a
URL, log, tool result or persisted flow. Account-grant credentials and memory
custody remain in MemoryClient's private store. No API automatically confirms
the human's recovery words or approves an arbitrary posted pairing candidate.
"""

from dataclasses import dataclass
from html import escape
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from urllib.parse import parse_qs, urlsplit
from uuid import UUID


PRINCIPAL_ENV = "anamnesis.private_setup.human"
HEADERS = (
    ("Content-Type", "text/html; charset=utf-8"),
    ("Cache-Control", "private, no-store, max-age=0"),
    ("Pragma", "no-cache"),
    # Native form navigation under no-referrer serializes Origin as null in
    # Chromium. Keep the exact Origin guard, suppress cross-origin referrers,
    # and expose only fixed same-origin paths (queries are refused below).
    ("Referrer-Policy", "same-origin"),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Robots-Tag", "noindex, nofollow"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
)


class PrivateSetupRefused(RuntimeError):
    """Stable refusal codes only; never include private configuration or input."""


def _origin(value):
    if not isinstance(value, str):
        raise PrivateSetupRefused("private_https_origin_required")
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise PrivateSetupRefused("private_https_origin_required")
    try:
        port = parsed.port
    except ValueError:
        raise PrivateSetupRefused("private_https_origin_required") from None
    host = parsed.hostname.lower()
    if ":" in host:
        host = "[" + host + "]"
    return "https://" + host + (":" + str(port) if port not in (None, 443) else "")


@dataclass(frozen=True)
class PrivateRuntimePolicy:
    origin: str
    owner_subject: str
    runtime_id: str
    username: str
    tenant_public_id: str
    independent_client_verified: bool
    operator_can_read_custody: bool
    agent_can_open_browser: bool
    authenticated_human_browser: bool
    flow_ttl_seconds: int = 600
    maximum_form_bytes: int = 4096

    def __post_init__(self):
        if (self.independent_client_verified is not True or self.operator_can_read_custody is not False
                or self.agent_can_open_browser is not False or self.authenticated_human_browser is not True):
            raise PrivateSetupRefused("qualified_private_runtime_required")
        if _origin(self.origin) != self.origin:
            raise PrivateSetupRefused("canonical_private_origin_required")
        if (not all(isinstance(value, str) and 0 < len(value) <= 200
                    for value in (self.owner_subject, self.runtime_id))
                or not isinstance(self.username, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", self.username)):
            raise PrivateSetupRefused("private_runtime_identity_required")
        try:
            if str(UUID(self.tenant_public_id)) != self.tenant_public_id:
                raise ValueError
        except (ValueError, TypeError, AttributeError):
            raise PrivateSetupRefused("private_tenant_binding_required") from None
        if (type(self.flow_ttl_seconds) is not int or not 30 <= self.flow_ttl_seconds <= 1800
                or type(self.maximum_form_bytes) is not int or not 1024 <= self.maximum_form_bytes <= 16384):
            raise PrivateSetupRefused("bounded_private_setup_policy_required")


@dataclass(frozen=True, repr=False)
class RuntimeHumanPrincipal:
    """Set by the qualified provider adapter after authenticating a private human browser."""
    owner_subject: str
    runtime_id: str
    browser_session_id: str

    def __repr__(self):
        return "RuntimeHumanPrincipal(private browser identity redacted)"


@dataclass(repr=False)
class _Flow:
    session_hash: str
    binding: str
    csrf: str
    expires_at: float
    stage: str
    prepared: object = None


class PrivateSetupApplication:
    """WSGI callable for one owner/runtime; all state transitions are serialized.

    `pairing_request`, when present, is a deep snapshot of a new tool's signed
    public request. The client validates it and derives the fingerprint from
    its keys; no posted key, URL or independent fingerprint can replace it.
    """

    def __init__(self, client, deployment: PrivateRuntimePolicy, *, pairing_request=None, clock=time.monotonic):
        if not isinstance(deployment, PrivateRuntimePolicy):
            raise PrivateSetupRefused("qualified_private_runtime_required")
        gateway = urlsplit(client.config.base_url)
        private = urlsplit(deployment.origin)
        if (private.hostname == gateway.hostname or private.hostname.endswith("." + gateway.hostname)
                or client.config.username != deployment.username):
            raise PrivateSetupRefused("independent_private_origin_required")
        self.client, self.deployment, self.clock = client, deployment, clock
        self._lock = threading.RLock()
        self._flow = None
        self._pairing_request = None
        self._pairing_summary = None
        if pairing_request is not None:
            try:
                snapshot = json.loads(json.dumps(pairing_request, sort_keys=True, separators=(",", ":")))
                summary = client.pairing_summary(snapshot)
                digest = summary["candidate_sha256"]
                if (not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                        or summary["tenant_public_id"] != deployment.tenant_public_id):
                    raise ValueError
            except Exception:
                raise PrivateSetupRefused("pairing_candidate_invalid") from None
            self._pairing_request, self._pairing_summary = snapshot, dict(summary)

    def __repr__(self):
        return "PrivateSetupApplication(private runtime state redacted)"

    def _binding(self):
        record = self.client.custody.load() or {}
        grant = record.get("browser_grant")
        if (not isinstance(grant, dict) or not all(isinstance(grant.get(name), str) and grant[name]
                                                 for name in ("key", "client_id", "refresh_token"))):
            raise PrivateSetupRefused("private_account_connection_required")
        # Refresh authorization metadata through the actual account-bound token;
        # an old or revoked browser connection cannot approve private setup.
        capabilities = self.client.capabilities(refresh=True)
        if capabilities.get("enabled") is not True:
            raise PrivateSetupRefused("private_memory_unavailable")
        required = ({"memory:read", "memory:append"} if self._pairing_request is not None else
                    {"memory:enrol"} if not self.client.enrolled else set())
        if not required <= set(grant.get("scopes", [])):
            raise PrivateSetupRefused("private_setup_permission_required")
        tenant = self.client.tenant_public_id
        if tenant != self.deployment.tenant_public_id:
            raise PrivateSetupRefused("private_tenant_binding_changed")
        value = [self.deployment.owner_subject, self.deployment.runtime_id, self.client.config.base_url,
                 self.client.config.username, tenant, grant["client_id"], grant["key"]]
        return hashlib.sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()

    def _principal(self, environ):
        principal = environ.get(PRINCIPAL_ENV)
        if (not isinstance(principal, RuntimeHumanPrincipal)
                or principal.owner_subject != self.deployment.owner_subject
                or principal.runtime_id != self.deployment.runtime_id
                or not isinstance(principal.browser_session_id, str) or not 32 <= len(principal.browser_session_id) <= 256):
            raise PrivateSetupRefused("private_human_browser_required")
        return hashlib.sha256(principal.browser_session_id.encode()).hexdigest()

    def _new_flow(self, session, binding):
        record = self.client.custody.load() or {}
        stage = ("pair" if self._pairing_request is not None and self.client.enrolled else
                 "complete" if self.client.enrolled else "resume" if "pending_share" in record else "start")
        if self._pairing_request is not None and not self.client.enrolled:
            raise PrivateSetupRefused("enrolled_private_device_required")
        return _Flow(session, binding, secrets.token_urlsafe(32), self.clock() + self.deployment.flow_ttl_seconds, stage)

    @staticmethod
    def _form(path, csrf, fields, button, *, base=""):
        return (f'<form method="post" action="{escape(base + path, quote=True)}"><input type="hidden" name="csrf" value="{escape(csrf, quote=True)}">'
                + fields + f'<button type="submit">{button}</button></form>')

    def _render(self, flow, message="", *, show_phrase=False, base=""):
        body = "<h1>Private memory setup</h1>"
        body += f"<p>Account: {escape(self.deployment.username)}. This page is private to your trusted AI runtime.</p>"
        if message:
            body += '<p role="status">' + escape(message) + "</p>"
        if flow.stage == "start":
            body += "<p>Set up private memory only if this is your first memory device. Save the recovery words outside conversations.</p>"
            body += self._form("/start", flow.csrf, "", "Set up my first memory device", base=base)
        elif flow.stage in ("confirm", "resume"):
            if show_phrase:
                body += ('<p>Write these 24 recovery words somewhere private. They will not be shown again. '
                         'Do not paste them into a chat.</p><pre aria-label="Recovery words">'
                         + escape(flow.prepared.phrase) + "</pre>")
            else:
                body += "<p>Use the recovery words you saved. Submitted words are never redisplayed.</p>"
            fields = ('<label>Saved recovery words <input type="password" name="words" autocomplete="off" '
                      'spellcheck="false" required maxlength="1024"></label>'
                      '<label><input type="checkbox" name="saved" value="yes" required>'
                      'I saved these recovery words somewhere private</label>')
            path = "/confirm" if flow.stage == "confirm" else "/resume"
            body += self._form(path, flow.csrf, fields, "Confirm private setup" if path == "/confirm" else "Resume private setup", base=base)
        elif flow.stage == "pair":
            digest = self._pairing_summary["candidate_sha256"]
            body += ("<p>Compare this fingerprint with the one shown by your new AI tool. "
                     "Only approve a connection you started yourself.</p><code aria-label=\"Fingerprint prefix\">"
                     + escape(digest[:-8]) + "…</code>")
            fields = ('<label>Last 8 fingerprint characters from the new tool '
                      '<input name="fingerprint_suffix" autocomplete="off" spellcheck="false" required '
                      'pattern="[0-9a-fA-F]{8}" minlength="8" maxlength="8"></label>'
                      '<label><input type="checkbox" name="confirmed" value="yes" required>'
                      'I started this connection and checked the fingerprint</label>')
            body += self._form("/pair", flow.csrf, fields, "Approve this tool", base=base)
        elif flow.stage == "paired":
            body += "<p role=\"status\">Tool approved. Return to the new AI tool to finish connecting.</p>"
        elif flow.stage == "complete":
            body += "<p role=\"status\">Private memory is set up in this runtime. You can return to your AI tool.</p>"
        elif flow.stage == "legacy_backup_unverified":
            body += ("<p>This older pending setup cannot verify that the entered words match its original recovery backup. "
                     "Do not keep retrying this page. Use an already trusted device or the established private manual recovery procedure.</p>")
        else:
            body += "<p>Private setup was closed. No stored memory or pending recovery state was discarded.</p>"
        if flow.stage in ("start", "confirm", "resume", "pair"):
            body += self._form("/cancel", flow.csrf, "", "Close setup", base=base)
        return body

    @staticmethod
    def _response(start_response, status, body, *, head=False, refresh=None, base=""):
        meta = (f'<meta http-equiv="refresh" content="{refresh};url={escape(base + "/", quote=True)}">' if refresh is not None else "")
        if status[:1] in ("4", "5"):
            body += '<p><a href="' + escape(base + "/", quote=True) + '">Open private setup again</a></p>'
        document = ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
                    '<meta name="viewport" content="width=device-width,initial-scale=1">'
                    '<title>Private memory setup</title>' + meta + '</head><body><main>' + body + '</main></body></html>')
        raw = document.encode("utf-8")
        start_response(status, [*HEADERS, ("Content-Length", str(len(raw)))])
        return [] if head else [raw]

    def __call__(self, environ, start_response):
        method, path = environ.get("REQUEST_METHOD"), environ.get("PATH_INFO")
        base = ""
        try:
            mount = environ.get("SCRIPT_NAME", "")
            if not isinstance(mount, str) or re.fullmatch(r"(?:/[A-Za-z0-9_-]+)*", mount) is None:
                raise PrivateSetupRefused("private_mount_invalid")
            base = mount
            if (environ.get("wsgi.url_scheme") != "https"
                    or _origin("https://" + environ.get("HTTP_HOST", "")) != self.deployment.origin
                    or environ.get("QUERY_STRING")):
                raise PrivateSetupRefused("private_origin_required")
            session = self._principal(environ)
            if (method not in ("GET", "HEAD", "POST") or path not in ("/", "/start", "/confirm", "/resume", "/pair", "/cancel")
                    or (method in ("GET", "HEAD") and path != "/") or (method == "POST" and path == "/")):
                return self._response(start_response, "404 Not Found", "<h1>Page not found</h1>", head=method == "HEAD", base=base)
            with self._lock:
                binding = self._binding()
                if method in ("GET", "HEAD"):
                    expired = self._flow is not None and self._flow.expires_at <= self.clock()
                    if (self._flow is None or self._flow.session_hash != session
                            or self._flow.binding != binding or expired):
                        self._flow = self._new_flow(session, binding)
                    message = "This setup session expired. Start again or resume with your saved words." if expired else ""
                    return self._response(start_response, "200 OK", self._render(self._flow, message, base=base),
                                          head=method == "HEAD", refresh=self.deployment.flow_ttl_seconds + 1, base=base)
                if environ.get("HTTP_ORIGIN") != self.deployment.origin:
                    raise PrivateSetupRefused("same_origin_required")
                flow = self._flow
                if (flow is None or flow.session_hash != session or flow.binding != binding
                        or flow.expires_at <= self.clock()):
                    if flow is not None and flow.session_hash == session and flow.expires_at <= self.clock():
                        flow.prepared, self._flow = None, None
                    return self._response(start_response, "410 Gone", "<h1>Private setup timed out</h1><p>Reload this private page to check or resume setup.</p>", base=base)
                if environ.get("CONTENT_TYPE", "").split(";", 1)[0] != "application/x-www-form-urlencoded":
                    raise PrivateSetupRefused("private_form_required")
                length = int(environ.get("CONTENT_LENGTH", "0"))
                if not 0 < length <= self.deployment.maximum_form_bytes:
                    raise PrivateSetupRefused("bounded_private_form_required")
                raw = environ["wsgi.input"].read(length)
                if len(raw) != length:
                    raise PrivateSetupRefused("private_form_invalid")
                form = parse_qs(raw.decode("utf-8"), keep_blank_values=True, strict_parsing=True, max_num_fields=4)
                allowed = {"csrf", "words", "saved"} if path in ("/confirm", "/resume") else (
                    {"csrf", "fingerprint_suffix", "confirmed"} if path == "/pair" else {"csrf"})
                if (set(form) - allowed or any(len(values) != 1 for values in form.values())
                        or not hmac.compare_digest(form.get("csrf", [""])[0].encode("utf-8"), flow.csrf.encode("ascii"))):
                    raise PrivateSetupRefused("private_form_invalid")
                # Reading a slow request body may cross the expiry boundary.
                # Check again immediately before consuming consent or effects.
                if flow.expires_at <= self.clock():
                    flow.prepared, self._flow = None, None
                    return self._response(start_response, "410 Gone", "<h1>Private setup timed out</h1><p>Reload this private page to check or resume setup.</p>", base=base)
                flow.csrf = secrets.token_urlsafe(32)  # consume before any local or remote effect
                if path == "/cancel":
                    flow.prepared, flow.stage = None, "closed"
                elif path == "/start" and flow.stage == "start":
                    if self.client.enrolled or "pending_share" in (self.client.custody.load() or {}):
                        raise PrivateSetupRefused("private_setup_state_changed")
                    prepared = self.client.begin_enrolment()
                    if not getattr(prepared.device, "phase2", False):
                        raise PrivateSetupRefused("phase2_private_device_required")
                    flow.prepared, flow.stage = prepared, "confirm"
                    return self._response(start_response, "200 OK", self._render(flow, show_phrase=True, base=base),
                                          refresh=self.deployment.flow_ttl_seconds + 1, base=base)
                elif path in ("/confirm", "/resume") and flow.stage == path[1:]:
                    words = " ".join(form.get("words", [""])[0].lower().split())
                    if len(words.split()) != 24 or form.get("saved") != ["yes"]:
                        return self._response(start_response, "422 Unprocessable Entity", self._render(flow, "Enter your 24 saved recovery words and confirm you saved them privately.", base=base), base=base)
                    if path == "/confirm" and not hmac.compare_digest(words.encode("utf-8"), flow.prepared.phrase.encode("utf-8")):
                        return self._response(start_response, "422 Unprocessable Entity", self._render(flow, "Those recovery words did not match. Submitted words were not retained.", base=base), base=base)
                    try:
                        view = (self.client.complete_enrolment(flow.prepared, words) if path == "/confirm"
                                else self.client.resume_enrolment(words, require_verified_backup=True))
                        if not self.client.enrolled or view.get("auth_phase") != 2:
                            raise PrivateSetupRefused("private_setup_not_verified")
                        flow.stage = "complete"
                    except Exception as failure:
                        if getattr(failure, "code", None) == "legacy_pending_recovery_backup_unverified":
                            flow.stage, flow.prepared = "legacy_backup_unverified", None
                            return self._response(start_response, "409 Conflict", self._render(flow, base=base), base=base)
                        flow.stage = "resume" if "pending_share" in (self.client.custody.load() or {}) else "closed"
                        flow.prepared = None
                        return self._response(start_response, "503 Service Unavailable", self._render(flow, "Setup could not be verified. Private state was kept; use your saved words to resume when available.", base=base), base=base)
                    finally:
                        flow.prepared = None
                elif path == "/pair" and flow.stage == "pair":
                    suffix = form.get("fingerprint_suffix", [""])[0].lower()
                    if (form.get("confirmed") != ["yes"] or re.fullmatch(r"[0-9a-f]{8}", suffix) is None
                            or not hmac.compare_digest(suffix, self._pairing_summary["candidate_sha256"][-8:])):
                        return self._response(start_response, "422 Unprocessable Entity", self._render(flow, "The fingerprint did not match. Check the new tool before approving.", base=base), base=base)
                    if self.client.pairing_summary(self._pairing_request) != self._pairing_summary:
                        raise PrivateSetupRefused("pairing_candidate_changed")
                    try:
                        self.client.approve_pairing(self._pairing_request)
                    except Exception:
                        return self._response(start_response, "503 Service Unavailable", self._render(flow, "Pairing could not be verified. Private state was kept; retry only this same request.", base=base), base=base)
                    flow.stage = "paired"
                else:
                    raise PrivateSetupRefused("private_setup_action_invalid")
                return self._response(start_response, "200 OK", self._render(flow, base=base), base=base)
        except PrivateSetupRefused:
            return self._response(start_response, "403 Forbidden", "<h1>Private setup refused</h1><p>Open the authenticated private browser of your trusted AI runtime. Reload there to check setup.</p>", head=method == "HEAD", base=base)
        except Exception:
            # No exception text, request input, credential, phrase or traceback is logged or returned.
            return self._response(start_response, "503 Service Unavailable", "<h1>Private setup unavailable</h1><p>Private state was kept. Reconnect your account or reload this private page later.</p>", head=method == "HEAD", base=base)
