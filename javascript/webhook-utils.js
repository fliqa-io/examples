'use strict';

/**
 * Fliqa webhook signature verification (Node.js 16+)
 *
 * See: https://documentation.fliqa.io/api/settings/webhook-signature-verification
 */
const crypto = require('crypto');

const DIGEST = 'sha256';

/**
 * Recommended maximum difference in seconds between the signature time and the current time
 */
const DEFAULT_MAX_AGE = 300;

/**
 * Header format: t={time},v={sig with current secret}[,v0={sig with previous secret}]
 * v0 is only sent for 24h after the secret was rotated on Fliqa's side, so a tenant that
 * has not yet updated its secret can still verify against v0.
 *
 * @param {string}      signature   X-Fliqa-Signature header value, as is
 * @param {string}      secret      the secret currently configured by the tenant
 * @param {string|null} oldSecret   optional previous secret (kept while rotating), may be null/empty
 * @param {string}      hookUrl     called hook URL, exactly as called by Fliqa
 * @param {string}      body        raw request body, as received (before JSON.parse)
 * @param {number|null} [maxAge]    max allowed difference in seconds between signature time and now,
 *                                  rejects replayed requests; null disables the check (for tests only)
 * @param {number|null} [now]       current time in epoch seconds (for tests), null for the current time
 * @returns {boolean} true if signature is valid (and not too old), false otherwise
 * @throws {Error} if the signature header is malformed
 */
function checkSignature(signature, secret, oldSecret, hookUrl, body, maxAge = DEFAULT_MAX_AGE, now = null) {
    if (typeof signature !== 'string') {
        throw new Error('Missing signature!');
    }

    // Split signature to t={time},v={verification},v0={old_verification}
    const parts = signature.split(',');
    if (parts.length < 2 || parts.length > 3) {
        throw new Error(`Invalid signature, expected time and verification but got: '${signature}'!`);
    }

    const time = getSignatureTime(parts);

    if (maxAge !== null) {
        const current = now ?? Math.floor(Date.now() / 1000);
        if (Math.abs(current - Number(time)) > maxAge) {
            return false; // too old (or from the future): possible replay
        }
    }

    // Signatures sent by Fliqa: v always, v0 only within 24h after a secret change
    const verifications = [getPart(parts, 'v=')];
    if (parts.length === 3) {
        verifications.push(getPart(parts, 'v0='));
    }

    // Secrets known to us: never sign with an empty secret (anyone could compute that HMAC)
    const secrets = [secret, oldSecret].filter((s) => typeof s === 'string' && s !== '');

    // The secret might not be updated on our side yet, while Fliqa already uses the new one (or vice versa),
    // so accept if any of our secrets produces any of the provided signatures
    for (const candidate of secrets) {
        const expected = Buffer.from(sign(candidate, time, hookUrl, body), 'utf8');
        for (const verification of verifications) {
            const provided = Buffer.from(verification.toLowerCase(), 'utf8');
            if (provided.length === expected.length && crypto.timingSafeEqual(expected, provided)) { // constant time compare
                return true;
            }
        }
    }

    return false;
}

function sign(secret, time, hookUrl, body) {
    return crypto.createHmac(DIGEST, secret)
        .update(`${time}.${hookUrl}.${body}`, 'utf8')
        .digest('hex');
}

function getSignatureTime(parts) {
    const time = getPart(parts, 't=');
    if (!/^\d+$/.test(time)) {
        throw new Error(`Signature time (t=<timestamp>) invalid: 't=${time}'!`);
    }
    return time;
}

function getPart(parts, prefix) {
    const found = parts.find((part) => part.startsWith(prefix));
    if (found === undefined) {
        throw new Error(`Missing ${prefix} in signature.`);
    }
    return found.substring(prefix.length);
}

module.exports = { checkSignature, DEFAULT_MAX_AGE };
