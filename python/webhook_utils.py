"""
Fliqa webhook signature verification (Python 3.8+)

See: https://documentation.fliqa.io/api/settings/webhook-signature-verification
"""
import hashlib
import hmac
import re
import time

# Recommended maximum difference in seconds between the signature time and the current time
DEFAULT_MAX_AGE = 300


def check_signature(signature, secret, old_secret, hook_url, body, max_age=DEFAULT_MAX_AGE, now=None):
    """
    Header format: t={time},v={sig with current secret}[,v0={sig with previous secret}]
    v0 is only sent for 24h after the secret was rotated on Fliqa's side, so a tenant that
    has not yet updated its secret can still verify against v0.

    :param signature:  X-Fliqa-Signature header value, as is
    :param secret:     the secret currently configured by the tenant
    :param old_secret: optional previous secret (kept while rotating), may be None/empty
    :param hook_url:   called hook URL, exactly as called by Fliqa
    :param body:       raw request body as text, as received (before json.loads),
                       e.g. request.get_data(as_text=True) in Flask
    :param max_age:    max allowed difference in seconds between signature time and now,
                       rejects replayed requests; None disables the check (for tests only)
    :param now:        current time in epoch seconds (for tests), None for the current time
    :return: True if signature is valid (and not too old), False otherwise
    :raises ValueError: if the signature header is malformed
    """
    if not isinstance(signature, str):
        raise ValueError("Missing signature!")

    # Split signature to t={time},v={verification},v0={old_verification}
    parts = signature.split(",")
    if len(parts) < 2 or len(parts) > 3:
        raise ValueError(f"Invalid signature, expected time and verification but got: '{signature}'!")

    signature_time = _get_signature_time(parts)

    if max_age is not None:
        current = int(time.time()) if now is None else now
        if abs(current - int(signature_time)) > max_age:
            return False  # too old (or from the future): possible replay

    # Signatures sent by Fliqa: v always, v0 only within 24h after a secret change
    verifications = [_get_part(parts, "v=")]
    if len(parts) == 3:
        verifications.append(_get_part(parts, "v0="))

    # Secrets known to us: never sign with an empty secret (anyone could compute that HMAC)
    secrets = [s for s in (secret, old_secret) if s]

    # The secret might not be updated on our side yet, while Fliqa already uses the new one (or vice versa),
    # so accept if any of our secrets produces any of the provided signatures
    for candidate in secrets:
        expected = _sign(candidate, signature_time, hook_url, body)
        for verification in verifications:
            if verification and hmac.compare_digest(expected, verification.lower()):  # constant time compare
                return True

    return False


def _sign(secret, signature_time, hook_url, body):
    message = f"{signature_time}.{hook_url}.{body}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def _get_signature_time(parts):
    signature_time = _get_part(parts, "t=")
    if not re.fullmatch(r"\d+", signature_time):
        raise ValueError(f"Signature time (t=<timestamp>) invalid: 't={signature_time}'!")
    return signature_time


def _get_part(parts, prefix):
    for part in parts:
        if part.startswith(prefix):
            return part[len(prefix):]
    raise ValueError(f"Missing {prefix} in signature.")
