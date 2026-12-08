"""Browser approval for a private local OR remote tool runtime.

Only ApprovalPrompt and ConnectionStatus may be shown in a conversation. Device
codes, access/refresh credentials and the distinct grant signing key stay in the
client's private custody. This does not enrol a memory device, recover S, or turn
a read-only browser into an HTTP-capable tool. Existing memory custody is kept.

The server's device-grant API is a JSON application profile of RFC 8628, with
RFC 9449 proofs at its token endpoints; it is not an OAuth authorization-code
endpoint or an MCP server. Browser credential transactions are serialized across
threads and processes using one owner-only lock file per runtime custody store.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import base64
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import threading
import time
from urllib.parse import parse_qs, quote, urlsplit
from uuid import UUID

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from .errors import CredentialAlarm, LocalStateError, MemoryClientError, Refused
from .transport import require_safe_base_url

AUTHORIZE = '/api/auth/device/authorize'
TOKEN = '/api/auth/device/token'
REVOKE = '/api/auth/device/revoke'
POLL_BACKOFF_SECONDS = 5  # RFC 8628 section 3.5, after each slow_down response.
_CODE = re.compile(r'^[A-Z]{4}-[A-Z]{4}$')
_ERROR = re.compile(r'^[a-z][a-z0-9_]{2,63}$')


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b'=').decode('ascii')


def _json(value: dict) -> str:
    return _b64(json.dumps(value, separators=(',', ':'), sort_keys=True).encode('utf-8'))


def new_grant_key() -> str:
    """Separate from both memory keys: possession never supplies S or a device signature."""
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode('ascii')


def dpop_proof(private_pem: str, url: str, *, clock=time.time) -> str:
    try:
        key = serialization.load_pem_private_key(private_pem.encode('ascii'), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
            raise ValueError
    except (ValueError, TypeError, UnicodeError):
        raise LocalStateError('browser_grant_key_invalid') from None
    point = key.public_key().public_numbers()
    public = {'kty': 'EC', 'crv': 'P-256', 'x': _b64(point.x.to_bytes(32, 'big')),
              'y': _b64(point.y.to_bytes(32, 'big'))}
    parts = urlsplit(url)
    target = parts._replace(query='', fragment='').geturl()
    header = _json({'typ': 'dpop+jwt', 'alg': 'ES256', 'jwk': public})
    claims = _json({'jti': secrets.token_urlsafe(24), 'htm': 'POST', 'htu': target, 'iat': int(clock())})
    signed = (header + '.' + claims).encode('ascii')
    r, s = decode_dss_signature(key.sign(signed, ec.ECDSA(hashes.SHA256())))
    return header + '.' + claims + '.' + _b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))


@dataclass(frozen=True)
class ApprovalPrompt:
    user_code: str
    verification_uri: str
    verification_uri_complete: str
    expires_at: str
    interval: int


@dataclass(frozen=True)
class ConnectionStatus:
    connected: bool
    scopes: tuple[str, ...]
    expires_at: str


class ApprovalPending(MemoryClientError):
    def __init__(self, retry_after: int):
        super().__init__('authorization_pending', retry_after=retry_after)


class DeviceSignIn:
    """The runtime half of browser approval. Credentials are never returned by poll()."""

    def __init__(self, base_url: str, *, username: str, custody, http: httpx.Client, clock=time.time, lock_path=None):
        require_safe_base_url(base_url)
        parts = urlsplit(base_url)
        if parts.path not in ('', '/') or parts.query or parts.fragment:
            raise LocalStateError('browser_grant_origin_invalid')
        self.base_url = base_url.rstrip('/')
        if not isinstance(username, str) or not re.fullmatch(r'[a-z][a-z0-9_]*', username):
            raise LocalStateError('username_invalid')
        self.username = username
        self.custody, self.http, self.clock = custody, http, clock
        self._lock = threading.RLock()
        custody_path = getattr(custody, 'path', None)
        self._lock_path = Path(lock_path) if lock_path is not None else (
            Path(custody_path).with_suffix('.browser-lock.sqlite3') if custody_path is not None else None)
        if self._lock_path is None:
            raise LocalStateError('browser_custody_lock_path_required')

    @contextmanager
    def _serialized(self):
        """SQLite's OS lock works on supported Python platforms, including Windows.

        The file contains no credentials. Lock the whole read/refresh/write
        transaction, not individual custody operations. An ambiguous network
        outcome leaves private state intact for the next serialized retry.
        """
        with self._lock:
            self._lock_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.chmod(self._lock_path.parent, 0o700)
            descriptor = os.open(self._lock_path, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
            try:
                info = os.fstat(descriptor)
                if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077
                        or (hasattr(os, 'getuid') and info.st_uid != os.getuid())):
                    raise LocalStateError('browser_custody_lock_not_private')
            finally:
                os.close(descriptor)
            connection = sqlite3.connect(self._lock_path, timeout=10, isolation_level=None)
            try:
                try:
                    connection.execute('BEGIN EXCLUSIVE')
                except sqlite3.Error:
                    raise LocalStateError('browser_custody_busy') from None
                yield
            finally:
                if connection.in_transaction:
                    connection.rollback()
                connection.close()

    def _record(self) -> dict:
        return self.custody.load() or {}

    def _save(self, **changes) -> None:
        record = self._record()
        for key, value in changes.items():
            if value is None:
                record.pop(key, None)
            else:
                record[key] = value
        self.custody.save(record)

    @staticmethod
    def _positive(value, name: str) -> int:
        if type(value) is not int or not 0 < value <= 366 * 86400:
            raise MemoryClientError('browser_grant_response_invalid', detail=name)
        return value

    @staticmethod
    def _iso(timestamp: float) -> str:
        return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()

    def _request(self, path: str, body: dict, key: str) -> dict:
        response = self.http.post(self.base_url + path, json=body, follow_redirects=False,
                                  headers={'DPoP': dpop_proof(key, self.base_url + path, clock=self.clock)})
        try:
            value = response.json()
        except ValueError:
            raise MemoryClientError('browser_grant_response_invalid') from None
        if not isinstance(value, dict):
            raise MemoryClientError('browser_grant_response_invalid')
        if response.status_code != 200:
            code = value.get('detail')
            # Never echo unknown provider text, URLs, submitted secrets or response bodies.
            if not isinstance(code, str) or not _ERROR.fullmatch(code):
                code = 'browser_grant_request_refused'
            raise Refused(code, status=response.status_code)
        return value

    def start(self, *, client_id: str, device_name: str, scopes: list[str]) -> ApprovalPrompt:
        with self._serialized():
            if self._record().get('browser_grant'):
                raise LocalStateError('browser_already_connected')
            if self._record().get('browser_candidate'):
                raise LocalStateError('verify_or_disconnect_pending_browser_connection')
            pending = self._record().get('browser_approval')
            if pending and pending['expires_at'] > self.clock():
                raise LocalStateError('browser_approval_pending')
            key = new_grant_key()
            value = self._request(AUTHORIZE, {'client_id': client_id, 'device_name': device_name,
                                              'scopes': scopes}, key)
            code = value.get('user_code')
            device_code = value.get('device_code')
            uri, complete = value.get('verification_uri'), value.get('verification_uri_complete')
            if (not isinstance(code, str) or not _CODE.fullmatch(code)
                    or not isinstance(device_code, str) or not 32 <= len(device_code) <= 200):
                raise MemoryClientError('browser_grant_response_invalid')
            # The browser link is an identifier, not the device code or an access credential.
            expected = self.base_url + '/app/#connect'
            if uri != expected or not isinstance(complete, str):
                raise MemoryClientError('browser_grant_response_invalid')
            parsed = urlsplit(complete)
            try:
                prefix = parse_qs(parsed.fragment.partition('?')[2], strict_parsing=True)
            except ValueError:
                raise MemoryClientError('browser_grant_response_invalid') from None
            if (complete.partition('#')[0] != expected.partition('#')[0]
                    or parsed.fragment.partition('?')[0] != 'connect'
                    or prefix != {'code_prefix': [code[:4]]}):
                raise MemoryClientError('browser_grant_response_invalid')
            ttl = self._positive(value.get('expires_in'), 'expires_in')
            interval = self._positive(value.get('interval'), 'interval')
            now = self.clock()
            self._save(browser_approval={'client_id': client_id, 'key': key, 'device_code': device_code,
                                         'scopes': sorted(set(scopes)), 'expires_at': now + ttl,
                                         'interval': interval, 'next_poll_at': now + interval})
            return ApprovalPrompt(code, uri, complete, self._iso(now + ttl), interval)

    def poll(self) -> ConnectionStatus:
        """One bounded poll, suitable for tools; never blocks while waiting for the human."""
        with self._serialized():
            if self._record().get('browser_candidate'):
                return self._complete_candidate()
            pending = self._record().get('browser_approval')
            if not pending:
                raise LocalStateError('browser_approval_absent')
            now = self.clock()
            if pending['expires_at'] <= now:
                self._save(browser_approval=None)
                raise Refused('expired_token', status=400)
            wait = pending['next_poll_at'] - now
            if wait > 0:
                from math import ceil
                raise ApprovalPending(ceil(wait))
            # Persist pacing BEFORE sending, including across lost replies and process restarts.
            pending['next_poll_at'] = now + pending['interval']
            self._save(browser_approval=pending)
            try:
                value = self._request(TOKEN, {'grant_type': 'device_code', 'client_id': pending['client_id'],
                                             'device_code': pending['device_code']}, pending['key'])
            except Refused as error:
                if error.code in ('access_denied', 'expired_token'):
                    self._save(browser_approval=None)
                if error.code not in ('authorization_pending', 'slow_down'):
                    raise
                if error.code == 'slow_down':
                    pending['interval'] += POLL_BACKOFF_SECONDS
                    pending['next_poll_at'] = now + pending['interval']
                    self._save(browser_approval=pending)
                raise ApprovalPending(pending['interval']) from None
            return self._accept(value, pending)

    def _accept(self, value: dict, previous: dict) -> ConnectionStatus:
        access, refresh = value.get('access_token'), value.get('refresh_token')
        scope = value.get('scope')
        if (value.get('token_type') != 'Bearer' or not isinstance(access, str) or not 32 <= len(access) <= 200
                or not isinstance(refresh, str) or not 32 <= len(refresh) <= 200 or not isinstance(scope, str)):
            raise MemoryClientError('browser_grant_response_invalid')
        scopes = sorted(set(scope.split()))
        if not scopes or not set(scopes) <= set(previous['scopes']):
            raise MemoryClientError('browser_grant_scope_mismatch')
        expiry = self.clock() + self._positive(value.get('expires_in'), 'expires_in')
        grant = {'client_id': previous['client_id'], 'key': previous['key'], 'refresh_token': refresh,
                 'access_expires_at': expiry, 'scopes': scopes}
        # Preserve a real exchange before a second network operation. If identity
        # validation loses its reply, poll() resumes it, not the consumed code.
        self._save(browser_candidate={'api_token': access, 'grant': grant,
                                      'username': self.username, 'origin': self.base_url})
        return self._complete_candidate()

    def _complete_candidate(self) -> ConnectionStatus:
        candidate = self._record()['browser_candidate']
        if candidate['username'] != self.username or candidate['origin'] != self.base_url:
            raise LocalStateError('browser_grant_identity_changed')
        grant = candidate['grant']
        if grant['access_expires_at'] <= self.clock():
            value = self._request(TOKEN, {'grant_type': 'refresh_token', 'client_id': grant['client_id'],
                                         'refresh_token': grant['refresh_token']}, grant['key'])
            return self._accept(value, grant)
        response = self.http.get(self.base_url + '/' + quote(self.username, safe='') + '/api',
                                 headers={'Authorization': 'Bearer ' + candidate['api_token']},
                                 follow_redirects=False)
        if response.status_code != 200:
            code = ('browser_connection_account_mismatch' if response.status_code == 404 else
                    'browser_connection_account_unverified')
            raise Refused(code, status=response.status_code)
        try:
            tenant = str(UUID(str(response.json()['tenant_public_id'])))
        except (KeyError, ValueError, TypeError):
            raise MemoryClientError('browser_grant_response_invalid') from None
        pinned = self._record().get('tenant_public_id')
        if pinned is not None and pinned != tenant:
            raise CredentialAlarm('tenant_identity_changed')
        self._save(api_token=candidate['api_token'], browser_grant=grant, browser_approval=None,
                   browser_candidate=None)
        return ConnectionStatus(True, tuple(grant['scopes']), self._iso(grant['access_expires_at']))

    def access_token(self) -> str:
        """Transport-only: never expose this return value as a tool result or model context."""
        with self._serialized():
            if self._record().get('browser_candidate'):
                self._complete_candidate()
            record = self._record()
            grant = record.get('browser_grant')
            if not grant:
                raise LocalStateError('browser_connection_absent')
            if grant['access_expires_at'] > self.clock():
                return record['api_token']
            value = self._request(TOKEN, {'grant_type': 'refresh_token', 'client_id': grant['client_id'],
                                         'refresh_token': grant['refresh_token']}, grant['key'])
            self._accept(value, grant)
            return self._record()['api_token']

    def disconnect(self) -> None:
        """Revoke before forgetting; a failed request retains custody so it can be retried."""
        with self._serialized():
            candidate = self._record().get('browser_candidate')
            grant = self._record().get('browser_grant')
            if not candidate and not grant and not self._record().get('browser_approval'):
                raise LocalStateError('browser_connection_absent')
            if candidate:
                self._revoke(candidate['grant'])
                self._save(browser_candidate=None)
            if not grant:
                self._save(browser_approval=None)
                return
            self._revoke(grant)
            self._save(browser_grant=None, browser_approval=None, api_token=None)

    def _revoke(self, grant: dict) -> None:
        response = self.http.post(self.base_url + REVOKE,
                                  json={'client_id': grant['client_id'], 'refresh_token': grant['refresh_token']},
                                  headers={'DPoP': dpop_proof(grant['key'], self.base_url + REVOKE,
                                                             clock=self.clock)}, follow_redirects=False)
        if response.status_code != 204:
            raise Refused('browser_disconnect_refused', status=response.status_code)
