package io.fliqa.example.webhook;

import javax.crypto.*;
import javax.crypto.spec.*;
import java.nio.charset.*;
import java.security.*;
import java.time.*;
import java.util.*;

/**
 * Signature is created by using SHA256 to create a hash
 * Input is:
 * - {time-in-epoch-seconds}.{hookUrl}.{recieved_body}
 * X-Fliqa-Signature header holds: {time-in-epoch-seconds} and created hash in format:
 *     t={time-in-epoch-seconds},v={hashHexEncoded}
 * alternately header can hold old and new verification if secret was changed within 24h in format:
 *     t={time-in-epoch-seconds},v={hashHexEncoded},v0={oldHashHexEncoded}
 *
 * Use {@link #checkSignature(String, String, String, String, String, Duration)} in production:
 * it also rejects requests with an old timestamp, so a captured request can't be replayed.
 */
public class WebHookUtils {

    private WebHookUtils() { // hide constructor
        throw new IllegalStateException("Utility class!");
    }

    private static final String DIGEST = "HmacSHA256";
    private static final String TIME_STAMP = "t=";
    private static final String VERIFICATION = "v=";
    private static final String OLD_VERIFICATION = "v0=";

    /**
     * Recommended maximum difference between the signature time and the current time
     */
    public static final Duration DEFAULT_MAX_AGE = Duration.ofMinutes(5);

    /**
     * Checks provided signature against know data and rejects signatures older (or newer) than given max age
     *
     * @param signature provided as is (X-Fliqa-Signature header value)
     * @param secret    internal WebHook secret
     * @param oldSecret internal WebHook old-secret (if secret has been altered), can be null
     * @param hookUrl   called hook-url (your hook URL endpoint, exactly as called by Fliqa)
     * @param body      posted JSON body (raw, as received)
     * @param maxAge    max allowed difference between signature time and now, i.e. {@link #DEFAULT_MAX_AGE}
     * @return true if signature is valid and not too old, false otherwise
     */
    public static boolean checkSignature(String signature, String secret, String oldSecret, String hookUrl, String body, Duration maxAge) {
        return checkSignature(signature, secret, oldSecret, hookUrl, body, maxAge, Instant.now());
    }

    static boolean checkSignature(String signature, String secret, String oldSecret, String hookUrl, String body, Duration maxAge, Instant now) {
        Objects.requireNonNull(maxAge, "Missing max age!");
        Objects.requireNonNull(signature, "Missing signature!");

        long time = getSignatureTime(signature.split(","));
        if (Math.abs(now.getEpochSecond() - time) > maxAge.getSeconds()) {
            return false; // too old (or from the future): possible replay
        }

        return checkSignature(signature, secret, oldSecret, hookUrl, body);
    }

    /**
     * Checks provided signature against know data (without checking the signature time)
     *
     * @param signature provided as is (X-Fliqa-Signature header value)
     * @param secret    internal WebHook secret
     * @param oldSecret internal WebHook old-secret (if secret has been altered)
     * @param hookUrl   called hook-url (your hook URL endpoint)
     * @param body      posted JSON body
     * @return true if signature is valid, false otherwise
     */
    public static boolean checkSignature(String signature, String secret, String oldSecret, String hookUrl, String body) {
        Objects.requireNonNull(signature, "Missing signature!");

        // Split signature to t={time} v={verification} and v0={old_verification}
        String[] timeAndVerification = signature.split(",");
        if (timeAndVerification.length < 2 || timeAndVerification.length > 3) {
            throw new IllegalArgumentException(String.format("Invalid signature, expected time and verification but got: '%s'!", signature));
        }

        Long time = getSignatureTime(timeAndVerification);

        // Signatures sent by Fliqa: v always, v0 only within 24h after a secret change
        List<String> verifications = new ArrayList<>();
        verifications.add(getSignatureVerification(timeAndVerification));
        if (timeAndVerification.length == 3) {
            verifications.add(getOldSignatureVerification(timeAndVerification));
        }

        // The secret might not be updated on our side yet, while Fliqa already uses the new one (or vice versa),
        // so accept if any of our (non-empty) secrets produces any of the provided signatures
        for (String candidate : Arrays.asList(secret, oldSecret)) {
            if (candidate == null || candidate.isEmpty()) {
                continue; // never sign with an empty secret (anyone could compute that HMAC)
            }

            byte[] expected = sign(candidate, time.toString(), hookUrl, body).getBytes(StandardCharsets.UTF_8);
            for (String verification : verifications) {
                if (!verification.isEmpty() &&
                    MessageDigest.isEqual(expected, verification.toLowerCase().getBytes(StandardCharsets.UTF_8))) { // constant time compare
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Generates signature from given secret, time and payload
     *
     * @param secret  internal hook secret
     * @param time    timestamp in seconds as string
     * @param hookUrl called hook URL
     * @param body    JSON post payload
     * @return generated SHA-256 signature in Hex format
     */
    protected static String sign(String secret, String time, String hookUrl, String body) {
        String input = String.format("%s.%s.%s", time, hookUrl, body);

        try {
            Mac mac = Mac.getInstance(DIGEST);
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), DIGEST));
            return toHexString(mac.doFinal(input.getBytes(StandardCharsets.UTF_8)));
        } catch (InvalidKeyException | NoSuchAlgorithmException e) {
            throw new IllegalStateException("Failed to create SHA signature!", e);
        }
    }

    /**
     * Converts byte array to hex string
     *
     * @param content byte array
     * @return hex representation of byte array
     */
    public static String toHexString(byte[] content) {
        StringBuilder hex = new StringBuilder(content.length * 2);
        for (byte b : content) {
            hex.append(String.format("%02x", b)); // keep leading zeros (64 chars for SHA-256)
        }
        return hex.toString();
    }

    /**
     * Tries to extract time stamp from signature header
     *
     * @param timeAndVerification X-Fliqa-Signature header split by ','
     * @return timestamp if present
     * @throws IllegalArgumentException if timestamp is not present
     */
    protected static Long getSignatureTime(String[] timeAndVerification) {
        Optional<String> found = Arrays.stream(timeAndVerification).filter(item -> item.toLowerCase().startsWith(TIME_STAMP)).findFirst();
        if (found.isPresent()) {
            try {
                return Long.parseLong(found.get().substring(TIME_STAMP.length())); // we expect number (we do not check if it is a possible time!)
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(String.format("Signature time (%s<timestamp>) invalid: '%s'!", TIME_STAMP, found.get()));
            }
        }

        throw new IllegalArgumentException(String.format("Signature time (%s<timestamp>) missing!", TIME_STAMP));
    }

    /**
     * Tries to extract verification from signature header
     *
     * @param timeAndVerification X-Fliqa-Signature header split by ','
     * @return verification if present
     * @throws IllegalArgumentException if verification is not present
     */
    protected static String getSignatureVerification(String[] timeAndVerification) {
        Optional<String> found = Arrays.stream(timeAndVerification).filter(item -> item.toLowerCase().startsWith(VERIFICATION)).findFirst();
        return found.map(s -> s.substring(VERIFICATION.length())).orElseThrow(
            () -> new IllegalArgumentException(String.format("Signature verification (%s<verification>) missing!", VERIFICATION))
        );
    }

    /**
     * Tries to extract old verification from signature header
     *
     * @param timeAndVerification X-Fliqa-Signature header split by ','
     * @return verification if present
     * @throws IllegalArgumentException if verification is not present
     */
    protected static String getOldSignatureVerification(String[] timeAndVerification) {
        Optional<String> found = Arrays.stream(timeAndVerification).filter(item -> item.toLowerCase().startsWith(OLD_VERIFICATION)).findFirst();
        return found.map(s -> s.substring(OLD_VERIFICATION.length())).orElseThrow(
            () -> new IllegalArgumentException(String.format("Signature old verification (%s<verification>) missing!", OLD_VERIFICATION))
        );
    }
}