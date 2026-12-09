package io.fliqa.example.webhook;

import io.fliqa.example.*;
import org.junit.jupiter.api.*;

import java.time.*;

import static io.fliqa.example.TestHelper.*;
import static io.fliqa.example.webhook.WebHookUtils.checkSignature;
import static org.junit.jupiter.api.Assertions.*;

class WebHookUtilsTest {

    String response = removeWhitespace(readResourceToString("/payment/payment_response.json"));

    Instant timestamp = Instant.parse("2023-08-03T08:35:24.00Z");

    @Test
    public void checkGeneratedSignature() {
        assertTrue(checkSignature("t=1691051724,v=3b47cc0de87b2324f14a9c415efe5768b80fc7a8125814ecde33f38f8155d72d",
                                  "MySecret",
                                  null,
                                  "https://my.webhook.url/",
                                  response));

        assertTrue(checkSignature("t=1691051724,v=e3e414763628ae9e6c5c85fda429fcdcd6a5cceec60f1714f4ccc9ed3960f203,v0=80b2ee2b802fbbd18b02a284dea67b13158cc1f733580952e372c162e72a966a",
                                  "Secret",
                                  "OldSecret",
                                  "https://my.webhook.url/",
                                  response));

        assertTrue(checkSignature("t=1691051724,v=3b47cc0de87b2324f14a9c415efe5768b80fc7a8125814ecde33f38f8155d72d,v0=80b2ee2b802fbbd18b02a284dea67b13158cc1f733580952e372c162e72a966a",
                                  "Secret",
                                  "OldSecret",
                                  "https://my.webhook.url/",
                                  response));
    }

    @Test
    public void invalidSignature() {
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> checkSignature("t=toNiCas,v=3b47cc0de87b2324f14a9c415efe5768b80fc7a8125814ecde33f38f8155d72d",
                                                                                                    "MySecret",
                                                                                                    null,
                                                                                                    "https://my.webhook.url/",
                                                                                                    response));

        assertEquals("Signature time (t=<timestamp>) invalid: 't=toNiCas'!", ex.getMessage());
    }

    @Test
    public void invalidSignatureMissingTime() {
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> checkSignature("v=3b47cc0de87b2324f14a9c415efe5768b80fc7a8125814ecde33f38f8155d72d",
                                                                                                    "MySecret",
                                                                                                    null,
                                                                                                    "https://my.webhook.url/",
                                                                                                    response));
        assertEquals("Invalid signature, expected time and verification but got: 'v=3b47cc0de87b2324f14a9c415efe5768b80fc7a8125814ecde33f38f8155d72d'!", ex.getMessage());
    }

    @Test
    public void secretRotation() {
        String newSig = "e3e414763628ae9e6c5c85fda429fcdcd6a5cceec60f1714f4ccc9ed3960f203";
        String oldSig = "80b2ee2b802fbbd18b02a284dea67b13158cc1f733580952e372c162e72a966a";
        String header = "t=1691051724,v=" + newSig + ",v0=" + oldSig;

        // tenant already updated to new secret
        assertTrue(checkSignature(header, "Secret", null, "https://my.webhook.url/", response));
        // tenant has not updated yet (within 24h v0 is still sent)
        assertTrue(checkSignature(header, "OldSecret", null, "https://my.webhook.url/", response));
        // after 24h v0 is not sent anymore - not updated tenant must fail
        assertFalse(checkSignature("t=1691051724,v=" + newSig, "OldSecret", null, "https://my.webhook.url/", response));
    }

    @Test
    public void forgedSignatureIsRejected() {
        assertFalse(checkSignature("t=1,v=garbage", "MySecret", null, "https://my.webhook.url/", response));
        assertFalse(checkSignature("t=1,v=garbage", "MySecret", "", "https://my.webhook.url/", response));
        assertFalse(checkSignature("t=1,v=,v0=", "MySecret", "OldSecret", "https://my.webhook.url/", response));
        // wrong secret
        assertFalse(checkSignature("t=1691051724,v=3b47cc0de87b2324f14a9c415efe5768b80fc7a8125814ecde33f38f8155d72d",
                                   "OtherSecret", null, "https://my.webhook.url/", response));
        // tampered body
        assertFalse(checkSignature("t=1691051724,v=3b47cc0de87b2324f14a9c415efe5768b80fc7a8125814ecde33f38f8155d72d",
                                   "MySecret", null, "https://my.webhook.url/", response + " "));
    }

    @Test
    public void hexKeepsLeadingZeros() {
        assertEquals("000fff", WebHookUtils.toHexString(new byte[]{0, 15, (byte) 255}));
    }

    @Test
    public void documentationExample() {
        // https://documentation.fliqa.io/api/settings/webhook-signature-verification#check-your-implementation
        String body = "{\"paymentId\":\"00000000000000000000000000000000\",\"status\":\"successful\",\"created\":\"2023-10-25T08:59:27.327069Z\",\"modified\":\"2023-10-25T09:00:57.327093Z\",\"paymentData\":null,\"providerId\":\"hooked-bank\",\"name\":\"Test webhook call\",\"description\":\"Manual webhook trigger\",\"pointOfSaleId\":\"fb6e0508e9714066b45ea598acfe2df4\",\"sourceIban\":\"SI56010000000100090\",\"sourceName\":\"Janez Novak\",\"targetIban\":\"SI56044030255412331\",\"targetName\":\"Fliqa top up\",\"amount\":1.23,\"currency\":\"EUR\",\"country\":\"SI\",\"data\":[{\"key\":\"customer_id\",\"value\":\"0000-00-0000\"}],\"locale\":\"en\"}";

        assertTrue(checkSignature("t=1698224457,v=bfdc348a0f12ba8c1c5da1e0af9b2a2ce2840f34a61cc77ef163c1a198cc3afa",
                                  "0ddf43e8-43fa-46ce-8bb0-c6aab3c0b511",
                                  null,
                                  "https://my.server.url/webhook",
                                  body));
    }

    @Test
    public void maxAge() {
        String header = "t=1691051724,v=3b47cc0de87b2324f14a9c415efe5768b80fc7a8125814ecde33f38f8155d72d";
        Instant signed = Instant.ofEpochSecond(1691051724);

        // within max age
        assertTrue(WebHookUtils.checkSignature(header, "MySecret", null, "https://my.webhook.url/", response,
                                               WebHookUtils.DEFAULT_MAX_AGE, signed.plusSeconds(60)));
        // too old: possible replay
        assertFalse(WebHookUtils.checkSignature(header, "MySecret", null, "https://my.webhook.url/", response,
                                                WebHookUtils.DEFAULT_MAX_AGE, signed.plusSeconds(301)));
        // from the future
        assertFalse(WebHookUtils.checkSignature(header, "MySecret", null, "https://my.webhook.url/", response,
                                                WebHookUtils.DEFAULT_MAX_AGE, signed.minusSeconds(301)));
        // public variant with current time rejects an old signature
        assertFalse(WebHookUtils.checkSignature(header, "MySecret", null, "https://my.webhook.url/", response,
                                                WebHookUtils.DEFAULT_MAX_AGE));
    }
}
