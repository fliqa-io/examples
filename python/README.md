# Fliqa Python code examples

Project contains Python code examples referenced from [documentation.fliqa.io](https://documentation.fliqa.io)

> **NOTE:** The code examples provided are for illustration purposes only. **Use at own risk!**

Requires **Python 3.8+** (no external dependencies).

## See following examples

- Webhook signature verification [webhook_utils.py](webhook_utils.py),
  see [Webhook signature verification](https://documentation.fliqa.io/api/settings/webhook-signature-verification)

### Usage

Include the verification in your code

```python
from webhook_utils import check_signature
```

Example using [Flask](https://flask.palletsprojects.com):

```python
@app.post("/webhook")
def webhook():
    # verify the RAW body, so read it as text - do NOT use request.get_json() before verifying
    body = request.get_data(as_text=True)
    signature = request.headers.get("X-Fliqa-Signature")
    if not signature:
        return "", 400

    try:
        is_valid = check_signature(signature,
                                   webhook_secret,      # current secret
                                   webhook_secret_old,  # optional previous secret (None if none)
                                   webhook_url,         # the URL exactly as called by Fliqa (with filled-in placeholders)
                                   body)                # also rejects signatures older than 5 minutes
    except ValueError:
        is_valid = False

    if not is_valid:
        return "", 401  # invalid signature - stop processing!

    data = json.loads(body)
    ...
    return "", 200
```

### Tests

```bash
python3 webhook_utils_test.py
```
