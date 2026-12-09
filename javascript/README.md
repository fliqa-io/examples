# Fliqa JavaScript code examples

Project contains JavaScript (Node.js) code examples referenced from [documentation.fliqa.io](https://documentation.fliqa.io)

> **NOTE:** The code examples provided are for illustration purposes only. **Use at own risk!**

Requires **Node.js 16+** (no external dependencies).

## See following examples

- Webhook signature verification [webhook-utils.js](webhook-utils.js),
  see [Webhook signature verification](https://documentation.fliqa.io/api/settings/webhook-signature-verification)

### Usage

Include the verification in your code

```javascript
const { checkSignature } = require('./webhook-utils');
```

Example using [Express](https://expressjs.com):

```javascript
// verify the RAW body, so read it as a string - do NOT use express.json() on this route
app.post('/webhook', express.text({ type: '*/*' }), (req, res) => {
    // header names are case-insensitive, Node.js holds them in lower case
    const signature = req.get('X-Fliqa-Signature');
    if (!signature) {
        return res.sendStatus(400);
    }

    let isValid;
    try {
        isValid = checkSignature(signature,
            webhookSecret,      // current secret
            webhookSecretOld,   // optional previous secret (null if none)
            webhookUrl,         // the URL exactly as called by Fliqa (with filled-in placeholders)
            req.body);          // also rejects signatures older than 5 minutes
    } catch (e) {
        isValid = false;
    }

    if (!isValid) {
        return res.sendStatus(401); // invalid signature - stop processing!
    }

    res.sendStatus(200); // acknowledge first, then process
    const data = JSON.parse(req.body);
    ...
});
```

### Tests

```bash
node webhook-utils-test.js
```
