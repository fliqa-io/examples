# Run with: python3 webhook_utils_test.py

import hashlib
import hmac
import sys

from webhook_utils import DEFAULT_MAX_AGE, check_signature

failed = 0


def check(name, condition):
    global failed
    print(("OK   " if condition else "FAIL ") + name)
    if not condition:
        failed += 1


# Example from https://documentation.fliqa.io/api/settings/webhook-signature-verification#check-your-implementation
url = "https://my.server.url/webhook"
secret = "0ddf43e8-43fa-46ce-8bb0-c6aab3c0b511"
body = '{"paymentId":"00000000000000000000000000000000","status":"successful","created":"2023-10-25T08:59:27.327069Z","modified":"2023-10-25T09:00:57.327093Z","paymentData":null,"providerId":"hooked-bank","name":"Test webhook call","description":"Manual webhook trigger","pointOfSaleId":"fb6e0508e9714066b45ea598acfe2df4","sourceIban":"SI56010000000100090","sourceName":"Janez Novak","targetIban":"SI56044030255412331","targetName":"Fliqa top up","amount":1.23,"currency":"EUR","country":"SI","data":[{"key":"customer_id","value":"0000-00-0000"}],"locale":"en"}'
time = 1698224457
signature = "bfdc348a0f12ba8c1c5da1e0af9b2a2ce2840f34a61cc77ef163c1a198cc3afa"
header = f"t={time},v={signature}"

check("documentation example", check_signature(header, secret, None, url, body, DEFAULT_MAX_AGE, time + 10))
check("tampered body rejected", not check_signature(header, secret, None, url, body + " ", DEFAULT_MAX_AGE, time + 10))
check("wrong secret rejected", not check_signature(header, "other", None, url, body, DEFAULT_MAX_AGE, time + 10))
check("wrong URL rejected", not check_signature(header, secret, None, url + "/", body, DEFAULT_MAX_AGE, time + 10))
check("too old rejected", not check_signature(header, secret, None, url, body, DEFAULT_MAX_AGE, time + 301))
check("from the future rejected", not check_signature(header, secret, None, url, body, DEFAULT_MAX_AGE, time - 301))
check("default max age rejects old signature", not check_signature(header, secret, None, url, body))


# Secret rotation: v signed with the new secret, v0 with the old one
def sign(key, content=body):
    return hmac.new(key.encode("utf-8"), f"{time}.{url}.{content}".encode("utf-8"), hashlib.sha256).hexdigest()


rotated = f"t={time},v={sign('NewSecret')},v0={sign('OldSecret')}"
check("rotation: updated to new secret", check_signature(rotated, "NewSecret", None, url, body, None))
check("rotation: not yet updated", check_signature(rotated, "OldSecret", None, url, body, None))
check("rotation: after 24h old secret fails",
      not check_signature(f"t={time},v={sign('NewSecret')}", "OldSecret", None, url, body, None))
check("empty signatures rejected", not check_signature(f"t={time},v=,v0=", "NewSecret", "", url, body, None))

# A signature starting with zeros must keep them (64 hex characters)
zero_body = '{"n":279}'
zero_signature = sign(secret, zero_body)
check("leading zeros kept", zero_signature.startswith("00") and len(zero_signature) == 64
      and check_signature(f"t={time},v={zero_signature}", secret, None, url, zero_body, None))

try:
    check_signature(f"t=notANumber,v={signature}", secret, None, url, body)
    check("invalid time throws", False)
except ValueError:
    check("invalid time throws", True)

sys.exit(0 if failed == 0 else 1)
