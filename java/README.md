# Fliqa Java code examples

Project contains Java code examples referenced from [documentation.fliqa.io](https://documentation.fliqa.io)

> **NOTE:** The code examples provided are for illustration purposes only. **Use at own risk!**

Requires **Java 11+**.

## Build project

Build project using maven
```bash
mvn clean test
```

## See following examples

- Webhook signature verification [WebHookUtils.java](src/main/java/io/fliqa/example/webhook/WebHookUtils.java),
  see [Webhook signature verification](https://documentation.fliqa.io/api/settings/webhook-signature-verification)

### Usage

```java
boolean valid = WebHookUtils.checkSignature(
        request.getHeader("X-Fliqa-Signature"),
        secret,                        // current secret
        oldSecret,                     // optional previous secret (null if none)
        hookUrl,                       // the URL exactly as called by Fliqa (with filled-in placeholders)
        rawBody,                       // raw request body, before parsing the JSON
        WebHookUtils.DEFAULT_MAX_AGE); // reject signatures older than 5 minutes (replay protection)
```
