package net.sdpp;

import static net.sdpp.Fixtures.*;
import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

/** Edge cases of source URIs and domain names, matching the Python reference's observed behavior. */
class EdgeCaseTest {
    private static void source(String uri) {
        Sdpp.signDetached(CONTENT, "example.org", "key1", KEY, SignOptions.builder().time(T).source(uri).build());
    }

    private static String sourceError(String uri) {
        return assertThrows(SdppException.class, () -> source(uri), uri).getMessage();
    }

    @Test
    void sourceUris() {
        for (String ok : new String[]{"http://[v1.x]/", "HTTP://a/", "http://[::1]/", "http://[::ffff:1.2.3.4]/",
                "http://a:99999/", "http://a:/", "http://a/b?c#d", "http://a/%2a", "https://xn--ls8h.la/",
                "http://1.2.3.4/", "http://[v1.x]"}) {
            assertDoesNotThrow(() -> source(ok), ok);
        }
        for (String bad : new String[]{"http://[1::2::3]/", "http://[V1.x]/"}) {
            assertEquals("Invalid source URI", sourceError(bad), bad);
        }
        for (String bad : new String[]{"http://:80/", "http://a/%zz", "http://a b/", "http:a", "http:///a",
                "http://a@b/", "http://[fe80::1%25eth0]/", "http://a/[", "ftp://a/"}) {
            assertEquals("Expected an absolute HTTP(S) source URI without userinfo", sourceError(bad), bad);
        }
        byte[] sidecar = Sdpp.signDetached(CONTENT, "example.org", "key1", KEY,
                SignOptions.builder().time(T).source("https://example.org/a?b=c").build());
        assertEquals("https://example.org/a?b=c", Sdpp.parseRecord(Sdpp.parseSidecar(sidecar).get(0)).source());
    }

    @Test
    void nsec3HashMatchesRfc5155AndDnspython() throws Exception {
        byte[] salt = java.util.HexFormat.of().parseHex("aabbccdd");
        assertEquals("0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM",
                Doh.nsec3Hash(org.xbill.DNS.Name.fromString("example."), salt, 12));
        assertEquals("35MTHGPGCU1QG68FAB165KLNSNK3DPVL",
                Doh.nsec3Hash(org.xbill.DNS.Name.fromString("a.example."), salt, 12));
    }

    @Test
    void idnaDomains() {
        for (String bad : new String[]{"xn--ls8h.la", "xn--abc.example", "xn--a-ecp.example", "ab--c.xn--bcher-kva.de"}) {
            assertEquals("Invalid IDNA domain",
                    assertThrows(SdppFormatException.class, () -> Sdpp.dnsName(bad, "key1")).getMessage(), bad);
        }
        assertEquals("key1._sdpp.xn--bcher-kva.example", Sdpp.dnsName("xn--bcher-kva.example", "key1"));
        assertEquals("Invalid domain or selector",
                assertThrows(SdppFormatException.class, () -> Sdpp.dnsName("xn--Bcher-kva.de", "key1")).getMessage());
    }
}
