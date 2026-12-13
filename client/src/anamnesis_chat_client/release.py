"""One reviewed immutable worker release, authenticated by the installed client package, never the gateway.

A different measurement requires an explicit newly authenticated package/release. This module has no
network trust update, mutable latest pointer, alternative root, or runtime override.
"""
import hashlib
from importlib.resources import files
import json

from .attestation import AWS_NITRO_ROOT_SHA256, AttestationPolicy, AttestationRefused

PUBLIC_RELEASE_SHA256 = '1a6419b592f5fa20edb5c0decb8f68116ccaaaf758fa2fa86abe4a8787e7f68f'
PRODUCTION_GATEWAY = 'https://anamnesis.chat'


def installed_release():
    try:
        entry = files(__package__).joinpath('public_release.json')
        if not entry.is_file():
            raise OSError()
        raw = entry.read_bytes()
    except OSError:
        raise AttestationRefused('installed_release_record_unavailable') from None
    if hashlib.sha256(raw).hexdigest() != PUBLIC_RELEASE_SHA256:
        raise AttestationRefused('installed_release_record_changed')
    value = json.loads(raw)
    if (value['schema'] != 'anamnesis.memory.client-release.v1' or value['gateway'] != PRODUCTION_GATEWAY
            or value['aws_nitro_root_sha256'] != AWS_NITRO_ROOT_SHA256):
        raise AttestationRefused('installed_release_record_invalid')
    policy = AttestationPolicy.load(value['attestation_policy'])
    if (policy.pcr0 == '0' * 96 or policy.pcr8 == '0' * 96 or value['worker_artifact']['eif_signed'] is not True
            or policy.pcr0 != value['worker_artifact']['pcr0'] or policy.pcr8 != value['worker_artifact']['pcr8']):
        raise AttestationRefused('installed_release_record_invalid')
    return value


def supports_word_confirmation(enclave):
    """Negotiate this enrolment field only with a measured image known to understand it."""
    release = installed_release()
    artifact = release['worker_artifact']
    return (artifact.get('word_confirmation_v1') is True
            and (enclave.pcr0, enclave.pcr8) == (artifact['pcr0'], artifact['pcr8']))


def installed_policy():
    value = installed_release()
    if value.get('audience') != 'production':
        raise AttestationRefused('production_release_not_published')
    return AttestationPolicy.load(value['attestation_policy'])


def predecessor_policies():
    """Policies of every earlier production release a saved profile may still carry, as named in this record.

    A profile saved under one of them still opens (ClientConfig.from_json), so an upgrade never resets a device. The
    list is cumulative: client.json is never rewritten, so a profile keeps the policy it was created under, and each
    release keeps every entry of the record it succeeds plus that record's own policy (the shipped-policy test in
    tests/test_browser_owner_runtime.py checks this). They are never used to verify an enclave: attestation always
    uses installed_policy(). Like the rest of the record they are pinned by PUBLIC_RELEASE_SHA256; there is no
    runtime override.
    """
    return [AttestationPolicy.load(policy).to_json()
            for policy in installed_release().get('predecessor_attestation_policies', [])]
