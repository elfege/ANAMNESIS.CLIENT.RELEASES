"""Ask the customer to confirm the device's selection in their ordinary account browser."""

from dataclasses import dataclass
import base64
from hashlib import sha256
import json
import secrets
import time
from urllib.parse import urlsplit, urlunsplit

import httpx

from .errors import LocalStateError
from .transport import require_safe_base_url


@dataclass(repr=False)
class AccountConfirmation:
    account_url: str
    pickup_url: str
    secret: str
    binding: dict
    deadline: float


def prepare_account_confirmation(client, *, tenant, device_id, selection, request_expires_at):
    origin = urlsplit(require_safe_base_url(client.config.base_url))
    if origin.scheme != "https" or origin.query or origin.fragment or origin.path not in ("", "/"):
        raise LocalStateError("hosted_step_up_account_origin_required")
    remaining = request_expires_at - int(client.clock().timestamp())
    if not 0 < remaining <= 300:
        raise LocalStateError("hosted_request_expired")
    deadline = time.monotonic() + remaining
    secret = secrets.token_hex(32)
    binding = {"tenant": str(tenant), "device_id": device_id, "selection": selection,
               "request_expires_at": request_expires_at, "nonce": sha256(bytes.fromhex(secret)).hexdigest()}
    encoded = base64.urlsafe_b64encode(json.dumps(binding, separators=(",", ":")).encode()).decode().rstrip("=")
    account_url = urlunsplit((origin.scheme, origin.netloc, "/app/", "", "hosted-approval?context=" + encoded))
    pickup = urlunsplit((origin.scheme, origin.netloc, "/api/auth/hosted-step-up/pickup", "", ""))
    return AccountConfirmation(account_url, pickup, secret, binding, deadline)


def poll_account_confirmation(client, pending):
    left = pending.deadline - time.monotonic()
    if left <= 0:
        raise LocalStateError("hosted_request_expired")
    try:
        response = client.api.http.post(pending.pickup_url, json={"pickup_secret": pending.secret},
                                        follow_redirects=False, timeout=min(left, 10))
    except httpx.TransportError:
        return None
    if response.status_code in (502, 503, 504):
        return None
    if response.status_code != 200:
        raise LocalStateError("hosted_step_up_unavailable")
    try:
        result = response.json()
    except ValueError:
        raise LocalStateError("hosted_step_up_unavailable") from None
    if not isinstance(result, dict) or set(result) != {"receipt"}:
        raise LocalStateError("hosted_step_up_unavailable")
    receipt = result["receipt"]
    if receipt is not None:
        statement = receipt.get("statement") if isinstance(receipt, dict) else None
        if not isinstance(statement, dict) or any(statement.get(k) != v for k, v in pending.binding.items()):
            raise LocalStateError("hosted_step_up_mismatch")
    return receipt


def browser_step_up(client, **binding):
    import webbrowser
    pending = prepare_account_confirmation(client, **binding)
    if not webbrowser.open(pending.account_url):
        raise LocalStateError("hosted_step_up_browser_unavailable")
    while True:
        receipt = poll_account_confirmation(client, pending)
        if receipt is not None:
            return receipt
        time.sleep(max(0, min(pending.deadline - time.monotonic(), 2)))
