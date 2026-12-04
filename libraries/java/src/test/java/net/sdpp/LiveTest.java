package net.sdpp;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Live DNS-over-HTTPS and publisher HTTPS check against sdpp.net (selector {@code pq1}). Runs only with
 * {@code -Dsdpp.live=true}, after the sdpp.net key records for {@code pq1} are published.
 */
@EnabledIfSystemProperty(named = "sdpp.live", matches = "true",
        disabledReason = "set -Dsdpp.live=true to run the live DNS/HTTPS check")
class LiveTest {
    private static final String BASE = "https://sdpp.net/examples/dispatch.txt";

    private static byte[] get(String url) throws Exception {
        try (HttpClient client = HttpClient.newHttpClient()) {
            HttpResponse<byte[]> res = client.send(HttpRequest.newBuilder(URI.create(url)).build(),
                    HttpResponse.BodyHandlers.ofByteArray());
            assertEquals(200, res.statusCode(), url);
            return res.body();
        }
    }

    @Test
    void sdppNetDispatch() throws Exception {
        byte[] content = get(BASE);
        byte[] sidecar = get(BASE + ".sdpp");
        Report report = Sdpp.verify(content, VerifyOptions.builder().sidecar(sidecar).build());
        assertEquals(List.of("Verified (DNS + HTTPS) sdpp.net pq1"), report.records().stream()
                .map(r -> r.status() + " " + r.domain() + " " + r.selector()).toList());
        assertTrue(Sdpp.isVerified(report));
        assertEquals(1, report.keyLookups());
        assertEquals(1, report.httpsLookups());
    }

    @Test
    void sdppNetKeyRecords() {
        Answer answer = Sdpp.lookupKey("sdpp.net", "pq1");
        assertEquals("insecure", answer.state());
        String line = answer.txt().stream().filter(t -> t.startsWith("v=SDPP1;")).findFirst().orElseThrow();
        String body = new String(Sdpp.fetchHttpsKey("sdpp.net", "pq1"), StandardCharsets.US_ASCII);
        assertTrue(body.startsWith("v=SDPP1; a="), body);
        assertEquals(line, body.stripTrailing(), "the HTTPS line is byte-identical to the DNS line");
    }
}
