'use strict';
// Run with: node webhook-utils-test.js

const crypto = require('crypto');
const { checkSignature, DEFAULT_MAX_AGE } = require('./webhook-utils');

let failed = 0;
function check(name, condition) {
    console.log(`${condition ? 'OK   ' : 'FAIL '}${name}`);
    if (!condition) {
        failed++;
    }
}

// Example from https://documentation.fliqa.io/api/settings/webhook-signature-verification#check-your-implementation
const url = 'https://my.server.url/webhook';
const secret = '0ddf43e8-43fa-46ce-8bb0-c6aab3c0b511';
const body = '{"paymentId":"00000000000000000000000000000000","status":"successful","created":"2023-10-25T08:59:27.327069Z","modified":"2023-10-25T09:00:57.327093Z","paymentData":null,"providerId":"hooked-bank","name":"Test webhook call","description":"Manual webhook trigger","pointOfSaleId":"fb6e0508e9714066b45ea598acfe2df4","sourceIban":"SI56010000000100090","sourceName":"Janez Novak","targetIban":"SI56044030255412331","targetName":"Fliqa top up","amount":1.23,"currency":"EUR","country":"SI","data":[{"key":"customer_id","value":"0000-00-0000"}],"locale":"en"}';
const time = 1698224457;
const signature = 'bfdc348a0f12ba8c1c5da1e0af9b2a2ce2840f34a61cc77ef163c1a198cc3afa';
const header = `t=${time},v=${signature}`;

check('documentation example', checkSignature(header, secret, null, url, body, DEFAULT_MAX_AGE, time + 10));
check('tampered body rejected', !checkSignature(header, secret, null, url, body + ' ', DEFAULT_MAX_AGE, time + 10));
check('wrong secret rejected', !checkSignature(header, 'other', null, url, body, DEFAULT_MAX_AGE, time + 10));
check('wrong URL rejected', !checkSignature(header, secret, null, url + '/', body, DEFAULT_MAX_AGE, time + 10));
check('too old rejected', !checkSignature(header, secret, null, url, body, DEFAULT_MAX_AGE, time + 301));
check('from the future rejected', !checkSignature(header, secret, null, url, body, DEFAULT_MAX_AGE, time - 301));
check('default max age rejects old signature', !checkSignature(header, secret, null, url, body));

// Secret rotation: v signed with the new secret, v0 with the old one
const hmac = (key) => crypto.createHmac('sha256', key).update(`${time}.${url}.${body}`).digest('hex');
const rotated = `t=${time},v=${hmac('NewSecret')},v0=${hmac('OldSecret')}`;
check('rotation: updated to new secret', checkSignature(rotated, 'NewSecret', null, url, body, null));
check('rotation: not yet updated', checkSignature(rotated, 'OldSecret', null, url, body, null));
check('rotation: after 24h old secret fails', !checkSignature(`t=${time},v=${hmac('NewSecret')}`, 'OldSecret', null, url, body, null));
check('empty signatures rejected', !checkSignature(`t=${time},v=,v0=`, 'NewSecret', '', url, body, null));

try {
    checkSignature(`t=notANumber,v=${signature}`, secret, null, url, body);
    check('invalid time throws', false);
} catch (e) {
    check('invalid time throws', true);
}

process.exit(failed === 0 ? 0 : 1);
