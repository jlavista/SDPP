package net.sdpp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static net.sdpp.Fixtures.CONTENT;
import static net.sdpp.Fixtures.DIR;
import static net.sdpp.Fixtures.DNS_OWNER;
import static net.sdpp.Fixtures.DNS_TXT;
import static net.sdpp.Fixtures.DOMAIN;
import static net.sdpp.Fixtures.KEY;
import static net.sdpp.Fixtures.SELECTOR;
import static net.sdpp.Fixtures.SIDECAR;
import static net.sdpp.Fixtures.T;
import static net.sdpp.Fixtures.b64;
import static net.sdpp.Fixtures.secure;
import static net.sdpp.Fixtures.statuses;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Interoperability with the Python library 0.4.0-preview.10 ({@code python/sdpp}). Runs only with
 * {@code -Dsdpp.python=<python with the library's dependencies>} (or that interpreter in the environment variable
 * {@code SDPP_PYTHON}) and when {@code python/sdpp/__init__.py} declares version 0.4.0-preview.10. With
 * {@code SDPP_REQUIRE_FIXTURES=1} the tests fail instead of being skipped.
 */
class PythonInteropTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String PASSWORD = "pässword";
    private static final Path PYTHON_LIBRARY = DIR.getParent().resolve("python");
    private static String python;

    /** Each test is skipped, or fails with {@code SDPP_REQUIRE_FIXTURES=1}, unless Python is available. */
    @BeforeEach
    void requirePython() throws IOException {
        python = System.getProperty("sdpp.python", "");
        if (python.isEmpty() || python.startsWith("$")) {
            python = System.getenv().getOrDefault("SDPP_PYTHON", "");
        }
        require(!python.isEmpty(), "set -Dsdpp.python=<python executable> or SDPP_PYTHON to run the interop tests");
        Path init = PYTHON_LIBRARY.resolve("sdpp").resolve("__init__.py");
        require(Files.isRegularFile(init)
                        && Files.readString(init, StandardCharsets.UTF_8).contains("__version__ = \"0.4.0-preview.10\""),
                "the Python library at " + init + " is not version 0.4.0-preview.10");
    }

    /** Skips the tests unless {@code ready}, or fails them with {@code SDPP_REQUIRE_FIXTURES=1}. */
    private static void require(boolean ready, String reason) {
        if (!ready && "1".equals(System.getenv("SDPP_REQUIRE_FIXTURES"))) {
            fail("Python interoperability is required: " + reason);
        }
        Assumptions.assumeTrue(ready, reason);
    }

    /** Runs a Python script in {@code dir} and returns its last output line. */
    private static String run(Path dir, String script) throws Exception {
        Path file = dir.resolve("script.py");
        Files.writeString(file, script, StandardCharsets.UTF_8);
        ProcessBuilder pb = new ProcessBuilder(List.of(python, file.toString())).directory(dir.toFile())
                .redirectErrorStream(true);
        pb.environment().put("PYTHONPATH", PYTHON_LIBRARY + File.pathSeparator + PYTHON_LIBRARY.resolve("tests"));
        pb.environment().put("PYTHONIOENCODING", "utf-8");
        pb.environment().put("PYTHONUTF8", "1");
        Process p = pb.start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
        assertTrue(p.waitFor(300, TimeUnit.SECONDS));
        assertEquals(0, p.exitValue(), out);
        return out.substring(out.lastIndexOf('\n') + 1);
    }

    /** The positive embedded vectors (every case with an unsigned input). */
    private static List<JsonNode> embeddedCases() {
        List<JsonNode> out = new ArrayList<>();
        for (JsonNode c : Fixtures.embedded().get("cases")) {
            if (c.has("unsigned_base64")) {
                out.add(c);
            }
        }
        return out;
    }

    @Test
    void javaSignedFilesVerifyWithPython() throws Exception {
        Path dir = Fixtures.work("interop-java-to-python");
        SigningKey key = Sdpp.generateKey();
        SigningKey key65 = Sdpp.generateKey("mldsa65");
        ArrayNode manifest = JSON.createArrayNode();
        List<Integer> expected = new ArrayList<>();
        int i = 0;
        for (JsonNode c : embeddedCases()) {
            String binding = c.get("binding").asText();
            String name = c.get("filename").asText();
            byte[] signed = Sdpp.signEmbedded(b64(c.get("unsigned_base64").asText()), "example.net", "j1", key,
                    SignOptions.builder().filename(name).source("https://example.net/" + binding).build());
            byte[] cosigned = Sdpp.signEmbedded(b64(c.get("signed_base64").asText()), "example.com", "k2", key65,
                    SignOptions.builder().filename(name).build());
            expected.add(1);
            expected.add(c.get("records").size() + 1);
            for (byte[] data : List.of(signed, cosigned)) {
                String file = "f" + (i++);
                Files.write(dir.resolve(file), data);
                manifest.addObject().put("file", file).put("filename", name).put("binding", binding);
            }
        }
        byte[] sidecar = Sdpp.signDetached(CONTENT, "example.com", "k2", key65,
                SignOptions.builder().existingSidecar(SIDECAR).build());
        Files.write(dir.resolve("text"), CONTENT);
        Files.write(dir.resolve("text.sdpp"), sidecar);
        manifest.addObject().put("file", "text").put("sidecar", "text.sdpp").put("binding", "detached");
        expected.add(2);
        ObjectNode input = JSON.createObjectNode();
        input.set("files", manifest);
        input.putObject("txt").put(DNS_OWNER, DNS_TXT)
                .put("j1._sdpp.example.net", Sdpp.dnsTxtRecord(key.publicKey()))
                .put("k2._sdpp.example.com", Sdpp.dnsTxtRecord(key65.publicKey()));
        input.put("locked", Sdpp.exportPrivateKey(key65, "example.com", "k2", PASSWORD));
        input.put("password", PASSWORD);
        input.put("plain", Sdpp.exportPrivateKey(KEY, DOMAIN, SELECTOR));
        Files.writeString(dir.resolve("input.json"), JSON.writeValueAsString(input), StandardCharsets.UTF_8);
        String out = run(dir, """
                import base64, json, sdpp
                inp = json.load(open("input.json", encoding="utf-8"))
                def lookup(name):
                    return sdpp.Answer((inp["txt"][name],), "secure")
                def no_https(domain, selector):
                    raise AssertionError("unexpected HTTPS fetch")
                results = []
                for f in inp["files"]:
                    data = open(f["file"], "rb").read()
                    side = open(f["sidecar"], "rb").read() if "sidecar" in f else None
                    rep = sdpp.verify(data, sidecar=side, filename=f.get("filename"), lookup_txt=lookup,
                                      fetch_https_key=no_https)
                    off = sdpp.verify_offline(data, sidecar=side, filename=f.get("filename"))
                    results.append({"binding": rep.binding, "statuses": [r.status for r in rep.records],
                                    "offline": [o.valid for o in off]})
                locked = sdpp.load_key_file(inp["locked"], inp["password"])
                plain = sdpp.load_key_file(inp["plain"])
                print(json.dumps({"results": results, "locked_alg": sdpp.key_algorithm(locked.key),
                                  "locked_name": [locked.domain, locked.selector],
                                  "locked_pub": base64.b64encode(sdpp.public_key(locked.key)).decode(),
                                  "plain_export": sdpp.export_private_key(plain.key, plain.domain, plain.selector)}))
                """);
        JsonNode result = JSON.readTree(out);
        int n = 0;
        for (JsonNode r : result.get("results")) {
            JsonNode m = manifest.get(n);
            int count = expected.get(n++);
            assertEquals(m.get("binding").asText(), r.get("binding").asText(), m.toString());
            assertEquals(Collections.nCopies(count, Sdpp.VERIFIED_DNSSEC),
                    JSON.convertValue(r.get("statuses"), List.class), m.toString());
            assertEquals(Collections.nCopies(count, true), JSON.convertValue(r.get("offline"), List.class),
                    m.toString());
        }
        assertEquals(manifest.size(), n);
        assertEquals("mldsa65", result.get("locked_alg").asText());
        assertEquals(List.of("example.com", "k2"), JSON.convertValue(result.get("locked_name"), List.class));
        assertEquals(b64(key65.publicKey()), result.get("locked_pub").asText());
        assertEquals(Sdpp.exportPrivateKey(KEY, DOMAIN, SELECTOR), result.get("plain_export").asText(),
                "the unencrypted key file is canonical");
    }

    /** The record text through {@code "; b="} of each record in a payload or sidecar. */
    private static List<String> signedParts(byte[] payload) {
        return Sdpp.parseSidecar(payload).stream().map(line -> Sdpp.parseRecord(line).unsigned()).toList();
    }

    /**
     * Python signs hedged only (its cryptography backend has no deterministic ML-DSA), so files Python signs with the
     * vector key must match Java's deterministic output in length and in the record text up to {@code b=}, and
     * verify.
     */
    @Test
    void pythonSignedFilesVerifyWithJava() throws Exception {
        Path dir = Fixtures.work("interop-python-to-java");
        ObjectNode input = JSON.createObjectNode();
        input.put("fixtures", DIR.toString());
        input.put("key", Sdpp.exportPrivateKey(KEY, DOMAIN, SELECTOR));
        input.put("time", T);
        input.put("content", b64(CONTENT));
        input.put("password", PASSWORD);
        Files.writeString(dir.resolve("input.json"), JSON.writeValueAsString(input), StandardCharsets.UTF_8);
        run(dir, """
                import base64, json, sdpp
                inp = json.load(open("input.json", encoding="utf-8"))
                cases = json.load(open(inp["fixtures"] + "/sdpp-embedded-vectors-00.json", encoding="utf-8"))["cases"]
                file = sdpp.load_key_file(inp["key"])
                fresh = sdpp.generate_key("mldsa65")
                t = inp["time"]
                out = {"txt": sdpp.dns_txt_record(sdpp.public_key(fresh)), "files": [],
                       "locked": sdpp.export_private_key(fresh, "example.net", "p1", inp["password"]),
                       "fresh_pub": base64.b64encode(sdpp.public_key(fresh)).decode()}
                for i, c in enumerate(cases):
                    if "unsigned_base64" not in c:
                        continue
                    b, name = c["binding"], c["filename"]
                    unsigned = base64.b64decode(c["unsigned_base64"])
                    keyed = sdpp.sign_embedded(unsigned, file.domain, file.selector, file.key, time=t,
                                               source="https://example.org/" + b, filename=name)
                    open(f"keyed{i}", "wb").write(keyed)
                    res = sdpp.sign_file(unsigned, "example.net", "p1", fresh, filename=name, embed=True)
                    open(f"fresh{i}", "wb").write(res.file)
                    out["files"].append({"id": c["id"], "binding": b, "filename": name, "mode": res.mode,
                                         "keyed": f"keyed{i}", "fresh": f"fresh{i}"})
                text = base64.b64decode(inp["content"])
                open("text.sdpp", "wb").write(sdpp.sign_detached(text, "example.net", "p1", fresh))
                open("keyed.sdpp", "wb").write(sdpp.sign_detached(text, file.domain, file.selector, file.key, time=t))
                json.dump(out, open("output.json", "w", encoding="utf-8"))
                print("ok")
                """);
        JsonNode out = JSON.readTree(dir.resolve("output.json").toFile());
        String txt = out.get("txt").asText();
        Fixtures.Net net = secure(Map.of("p1._sdpp.example.net", txt, DNS_OWNER, DNS_TXT));
        assertEquals(embeddedCases().size(), out.get("files").size());
        for (JsonNode f : out.get("files")) {
            String id = f.get("id").asText();
            String binding = f.get("binding").asText();
            String name = f.get("filename").asText();
            byte[] unsigned = null;
            for (JsonNode c : embeddedCases()) {
                if (c.get("id").asText().equals(id)) {
                    unsigned = b64(c.get("unsigned_base64").asText());
                }
            }
            byte[] mine = Sdpp.signEmbedded(unsigned, "example.org", "key1", KEY, SignOptions.builder().time(T)
                    .source("https://example.org/" + binding).filename(name).deterministic(true).build());
            byte[] keyed = Files.readAllBytes(dir.resolve(f.get("keyed").asText()));
            assertEquals(mine.length, keyed.length, id);
            assertEquals(signedParts(Sdpp.extractEmbedded(mine, name).payload()),
                    signedParts(Sdpp.extractEmbedded(keyed, name).payload()), id);
            assertArrayEquals(unsigned, Sdpp.stripEmbedded(keyed, name), id);
            Report vector = Sdpp.verify(keyed, net.options(VerifyOptions.builder().filename(name)));
            assertEquals(List.of(Sdpp.VERIFIED_DNSSEC), statuses(vector), id);
            assertEquals("mldsa87", vector.records().get(0).algorithm(), id);

            assertEquals("embedded", f.get("mode").asText(), id);
            byte[] theirs = Files.readAllBytes(dir.resolve(f.get("fresh").asText()));
            Report report = Sdpp.verify(theirs, net.options(VerifyOptions.builder().filename(name)));
            assertEquals(binding, report.binding(), id);
            assertEquals(List.of(Sdpp.VERIFIED_DNSSEC), statuses(report), id);
            assertEquals("mldsa65", report.records().get(0).algorithm(), id);
            assertArrayEquals(unsigned, Sdpp.stripEmbedded(theirs, name), id);
        }
        byte[] keyedSidecar = Files.readAllBytes(dir.resolve("keyed.sdpp"));
        assertEquals(SIDECAR.length, keyedSidecar.length);
        assertEquals(signedParts(SIDECAR), signedParts(keyedSidecar), "Python reproduces the reference up to b=");
        assertTrue(Sdpp.isVerified(Sdpp.verify(CONTENT, net.options(VerifyOptions.builder().sidecar(keyedSidecar)))));
        assertTrue(Sdpp.isVerified(Sdpp.verify(CONTENT, net.options(VerifyOptions.builder()
                .sidecar(Files.readAllBytes(dir.resolve("text.sdpp")))))));
        KeyFile loaded = Sdpp.loadKeyFile(out.get("locked").asText(), PASSWORD);
        assertEquals(List.of("example.net", "p1", "mldsa65"),
                List.of(loaded.domain(), loaded.selector(), loaded.key().algorithm()));
        assertEquals(out.get("fresh_pub").asText(), b64(loaded.key().publicKey()));
        assertEquals(txt, Sdpp.dnsTxtRecord(loaded.key().publicKey()));
    }

    @Test
    void timestampsInteroperate() throws Exception {
        Path dir = Fixtures.work("interop-timestamps");
        byte[] query = Sdpp.timestampRequest(SIDECAR);
        Files.write(dir.resolve("query.tsq"), query);
        Files.write(dir.resolve("content"), CONTENT);
        Files.writeString(dir.resolve("txt"), DNS_TXT, StandardCharsets.US_ASCII);
        String genTime = run(dir, """
                from tsa_helper import GEN_TIME, issue_chain
                root, reply = issue_chain()
                open("root.pem", "wb").write(root if isinstance(root, bytes) else root.encode("ascii"))
                open("reply.tsr", "wb").write(reply(open("query.tsq", "rb").read()))
                print(GEN_TIME)
                """);
        String root = Files.readString(dir.resolve("root.pem"), StandardCharsets.US_ASCII);
        byte[] stamped = Sdpp.timestampAttach(SIDECAR, query, Files.readAllBytes(dir.resolve("reply.tsr")), root,
                TimestampOptions.defaults());
        Files.write(dir.resolve("stamped.sdpp"), stamped);
        String out = run(dir, """
                import sdpp
                txt = open("txt").read()
                root = open("root.pem", "rb").read()
                content = open("content", "rb").read()
                stamped = open("stamped.sdpp", "rb").read()
                rep = sdpp.verify(content, sidecar=stamped, tsa_roots=root,
                                  lookup_txt=lambda n: sdpp.Answer((txt,), "secure"))
                r = rep.records[0]
                print(r.status, "|", r.time_evidence.status, r.time_evidence.trusted_time, r.time_evidence.renew_before)
                """);
        TimeEvidence mine = Sdpp.verify(CONTENT, secure().options(VerifyOptions.builder().sidecar(stamped)
                .tsaRoots(root))).records().get(0).timeEvidence();
        assertEquals("trusted", mine.status());
        assertEquals(Long.parseLong(genTime), mine.trustedTime());
        assertEquals("Verified (DNSSEC) | trusted " + mine.trustedTime() + " " + mine.renewBefore(), out);
    }
}
