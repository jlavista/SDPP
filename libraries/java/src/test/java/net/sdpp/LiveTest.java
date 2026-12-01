package net.sdpp;

import static org.junit.jupiter.api.Assertions.*;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/** Conformance item 7: live DNS-over-HTTPS and publisher HTTPS check. Runs only with {@code -Dsdpp.live=true}. */
class LiveTest {
    private static byte[] get(String url) throws Exception {
        HttpResponse<byte[]> res = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(url)).build(),
                HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(200, res.statusCode(), url);
        return res.body();
    }

    @Test
    void sdppNetDispatch() throws Exception {
        Assumptions.assumeTrue("true".equals(System.getProperty("sdpp.live")),
                "set -Dsdpp.live=true to run the live DNS/HTTPS check");
        byte[] content = get("https://sdpp.net/examples/dispatch.txt");
        byte[] sidecar = get("https://sdpp.net/examples/dispatch.txt.sdpp");
        Report report = Sdpp.verify(content, VerifyOptions.builder().sidecar(sidecar).build());
        assertEquals(List.of("Verified (DNS + HTTPS) sdpp.net demo1"), report.records().stream()
                .map(r -> r.status() + " " + r.domain() + " " + r.selector()).toList());
        assertTrue(Sdpp.isVerified(report));
        assertEquals("insecure", Sdpp.lookupKey("sdpp.net", "demo1").state());
        assertEquals(32, Sdpp.fetchHttpsKey("sdpp.net", "demo1").length);
    }
}
