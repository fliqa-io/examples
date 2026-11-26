# Fliqa PHP code examples

Project contains PHP code examples referenced from [documentation.fliqa.io](https://documentation.fliqa.io)

> **NOTE:** The code examples provided are for illustration purposes only. **Use at own risk!**

## See following examples

- WebHook check of signature verification [webhook-utils.php](https://github.com/fliqa-io/examples/blob/main/php/webhook-utils.php)

### Usage

Include the verification in you code

```php
require_once __DIR__ . '/webhook-utils.php';
```

```php
public function webhook_listener()
{
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        $this->err('Only POST is allowed');
        return;
    }

    $headers = getallheaders();
    if (empty($headers[self::X_SIGNATURE_HEADER])) {
        $this->err('Missing X-Fliqa-Signature');
        return;
    }

    // verify the RAW body, before decoding it
    $rawData = file_get_contents('php://input');

    $isValid = WebHookUtils::checkSignature($headers[self::X_SIGNATURE_HEADER],
        $this->webhook_secret,      // current secret
        $this->webhook_secret_old,  // optional previous secret (null if none)
        $this->get_webhook_url(),
        $rawData);

    if (!$isValid) {
        $this->err('Invalid Fliqa signature - stop processing!');
        return;
    }

    $data = json_decode($rawData, true);
    ...
}
```