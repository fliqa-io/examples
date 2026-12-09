<?php
// Run with: php webhook-utils-test.php

require_once __DIR__ . '/webhook-utils.php';

$failed = 0;
function check(string $name, bool $condition): void
{
    global $failed;
    echo ($condition ? 'OK   ' : 'FAIL ') . $name . PHP_EOL;
    if (!$condition) {
        $failed++;
    }
}

// Example from https://documentation.fliqa.io/api/settings/webhook-signature-verification#check-your-implementation
$url = 'https://my.server.url/webhook';
$secret = '0ddf43e8-43fa-46ce-8bb0-c6aab3c0b511';
$body = '{"paymentId":"00000000000000000000000000000000","status":"successful","created":"2023-10-25T08:59:27.327069Z","modified":"2023-10-25T09:00:57.327093Z","paymentData":null,"providerId":"hooked-bank","name":"Test webhook call","description":"Manual webhook trigger","pointOfSaleId":"fb6e0508e9714066b45ea598acfe2df4","sourceIban":"SI56010000000100090","sourceName":"Janez Novak","targetIban":"SI56044030255412331","targetName":"Fliqa top up","amount":1.23,"currency":"EUR","country":"SI","data":[{"key":"customer_id","value":"0000-00-0000"}],"locale":"en"}';
$time = 1698224457;
$signature = 'bfdc348a0f12ba8c1c5da1e0af9b2a2ce2840f34a61cc77ef163c1a198cc3afa';
$header = "t=$time,v=$signature";

check('documentation example', WebHookUtils::checkSignature($header, $secret, null, $url, $body, WebHookUtils::DEFAULT_MAX_AGE, $time + 10));
check('tampered body rejected', !WebHookUtils::checkSignature($header, $secret, null, $url, $body . ' ', WebHookUtils::DEFAULT_MAX_AGE, $time + 10));
check('wrong secret rejected', !WebHookUtils::checkSignature($header, 'other', null, $url, $body, WebHookUtils::DEFAULT_MAX_AGE, $time + 10));
check('wrong URL rejected', !WebHookUtils::checkSignature($header, $secret, null, $url . '/', $body, WebHookUtils::DEFAULT_MAX_AGE, $time + 10));
check('too old rejected', !WebHookUtils::checkSignature($header, $secret, null, $url, $body, WebHookUtils::DEFAULT_MAX_AGE, $time + 301));
check('from the future rejected', !WebHookUtils::checkSignature($header, $secret, null, $url, $body, WebHookUtils::DEFAULT_MAX_AGE, $time - 301));
check('default max age rejects old signature', !WebHookUtils::checkSignature($header, $secret, null, $url, $body));

// Secret rotation: v signed with the new secret, v0 with the old one
$new = hash_hmac('sha256', "$time.$url.$body", 'NewSecret');
$old = hash_hmac('sha256', "$time.$url.$body", 'OldSecret');
$rotated = "t=$time,v=$new,v0=$old";
check('rotation: updated to new secret', WebHookUtils::checkSignature($rotated, 'NewSecret', null, $url, $body, null));
check('rotation: not yet updated', WebHookUtils::checkSignature($rotated, 'OldSecret', null, $url, $body, null));
check('rotation: after 24h old secret fails', !WebHookUtils::checkSignature("t=$time,v=$new", 'OldSecret', null, $url, $body, null));
check('empty signatures rejected', !WebHookUtils::checkSignature("t=$time,v=,v0=", 'NewSecret', '', $url, $body, null));

try {
    WebHookUtils::checkSignature("t=notANumber,v=$signature", $secret, null, $url, $body);
    check('invalid time throws', false);
} catch (InvalidArgumentException $e) {
    check('invalid time throws', true);
}

exit($failed === 0 ? 0 : 1);
