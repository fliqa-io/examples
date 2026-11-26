<?php

class WebHookUtils
{
    private const DIGEST = 'sha256';

    /**
     * Header format: t={time},v={sig with current secret}[,v0={sig with previous secret}]
     * v0 is only sent for 24h after the secret was rotated on Fliqa's side, so a tenant that
     * has not yet updated its secret can still verify against v0.
     *
     * @param string      $secret    the secret currently configured by the tenant
     * @param string|null $oldSecret optional previous secret (kept while rotating), may be null/empty
     */
    public static function checkSignature(string $signature, string $secret, ?string $oldSecret, string $hookUrl, string $body): bool
    {
        // Split signature to t={time},v={verification},v0={old_verification}
        $parts = explode(',', $signature);
        if (count($parts) < 2 || count($parts) > 3) {
            throw new InvalidArgumentException(sprintf(
                "Invalid signature, expected time and verification but got: '%s'!",
                $signature
            ));
        }

        $time = self::getSignatureTime($parts);

        // Signatures sent by Fliqa: v always, v0 only within 24h after a secret change
        $verifications = [self::getSignatureVerification($parts)];
        if (count($parts) === 3) {
            $verifications[] = self::getOldSignatureVerification($parts);
        }

        // Secrets known to us: never sign with an empty secret (anyone could compute that HMAC)
        $secrets = array_filter([$secret, $oldSecret], fn($s) => $s !== null && $s !== '');

        // The secret might not be updated on our side yet, while Fliqa already uses the new one (or vice versa),
        // so accept if any of our secrets produces any of the provided signatures
        foreach ($secrets as $candidate) {
            $expected = self::sign($candidate, $time, $hookUrl, $body);
            foreach ($verifications as $verification) {
                if ($verification !== '' && hash_equals($expected, strtolower($verification))) {
                    return true;
                }
            }
        }

        return false;
    }

    protected static function sign(string $secret, string $time, string $hookUrl, string $content): string
    {
        $input = sprintf('%s.%s.%s', $time, $hookUrl, $content);
        return hash_hmac(self::DIGEST, $input, $secret);
    }

    protected static function getSignatureTime(array $parts): string
    {
        foreach ($parts as $part) {
            if (str_starts_with($part, 't='))
                return substr($part, 2);
        }

        throw new InvalidArgumentException('Missing time (t=) in signature.');
    }

    protected static function getSignatureVerification(array $parts): string
    {
        foreach ($parts as $part) {
            if (str_starts_with($part, 'v='))
                return substr($part, 2);
        }

        throw new InvalidArgumentException('Missing verification (v=) in signature.');
    }

    protected static function getOldSignatureVerification(array $parts): string
    {
        foreach ($parts as $part) {
            if (str_starts_with($part, 'v0='))
                return substr($part, 3);
        }

        throw new InvalidArgumentException('Missing old verification (v0=) in signature.');
    }
}
