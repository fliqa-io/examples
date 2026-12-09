# Fliqa PHP code examples

Project contains PHP code examples referenced from [documentation.fliqa.io](https://documentation.fliqa.io)

> **NOTE:** The code examples provided are for illustration purposes only. **Use at own risk!**

Requires **PHP 8.0+**.

## See following examples

- Webhook signature verification [webhook-utils.php](webhook-utils.php),
  see [Webhook signature verification](https://documentation.fliqa.io/api/settings/webhook-signature-verification)

### Usage

Include the verification in your code

```php
require_once __DIR__ . '/webhook-utils.php';
```

```php
public function webhook_listener()
{
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        http_response_code(405);
        return;
    }

    // header names are case-insensitive, $_SERVER holds them normalized
    $signature = $_SERVER['HTTP_X_FLIQA_SIGNATURE'] ?? '';
    if ($signature === '') {
        http_response_code(400);
        return;
    }

    // verify the RAW body, before decoding it
    $rawData = file_get_contents('php://input');

    try {
        $isValid = WebHookUtils::checkSignature($signature,
            $this->webhook_secret,      // current secret
            $this->webhook_secret_old,  // optional previous secret (null if none)
            $this->get_webhook_url(),   // the URL exactly as called by Fliqa (with filled-in placeholders)
            $rawData);                  // also rejects signatures older than 5 minutes
    } catch (InvalidArgumentException $e) {
        $isValid = false;
    }

    if (!$isValid) {
        http_response_code(401); // invalid signature - stop processing!
        return;
    }

    http_response_code(200); // acknowledge first, then process
    $data = json_decode($rawData, true);
    ...
}
```

### Tests

```bash
php webhook-utils-test.php
```
