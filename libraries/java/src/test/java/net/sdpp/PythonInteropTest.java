package net.sdpp;

import static net.sdpp.Fixtures.*;
import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Conformance item 6: interoperability with the Python reference. Runs only with
 * {@code -Dsdpp.python=<path to a python with the reference's dependencies>}.
 */
class PythonInteropTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static String python;

    @BeforeAll
    static void requirePython() {
        python = System.getProperty("sdpp.python");
        Assumptions.assumeTrue(python != null && !python.isBlank() && !python.startsWith("${"),
                "set -Dsdpp.python=<python executable> to run the interop tests");
    }

    private static String run(Path dir, String script, String... args) throws Exception {
        Path file = dir.resolve("script.py");
        Files.writeString(file, script, StandardCharsets.UTF_8);
        List<String> cmd = new java.util.ArrayList<>(List.of(python, file.toString()));
        cmd.addAll(List.of(args));
        ProcessBuilder pb = new ProcessBuilder(cmd).directory(dir.toFile()).redirectErrorStream(true);
        Path ref = DIR.getParent().resolve("python");
        pb.environment().put("PYTHONPATH", ref + File.pathSeparator + ref.resolve("tests"));
        pb.environment().put("PYTHONIOENCODING", "utf-8");
        Process p = pb.start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(p.waitFor(300, TimeUnit.SECONDS));
        assertEquals(0, p.exitValue(), out);
        return out.strip();
    }

    private static String nameFor(String binding) {
        return NAMES.getOrDefault(binding, "sample." + binding);
    }

    @Test
    void javaSignedFilesVerifyWithPython() throws Exception {
        Path dir = Fixtures.work("interop-java-to-python");
        SigningKey key = Sdpp.generateKey();
        ArrayNode manifest = JSON.createArrayNode();
        int i = 0;
        for (JsonNode c : EMBEDDED) {
            String binding = c.get("binding").asText();
            byte[] signed = Sdpp.signEmbedded(b64(c.get("unsigned_base64").asText()), "example.org", "key1", key,
                    SignOptions.builder().filename(nameFor(binding)).source("https://example.org/" + binding).build());
            // co-sign an already signed vector, too
            byte[] cosigned = Sdpp.signEmbedded(b64(c.get("signed_base64").asText()), "example.org", "key1", key,
                    SignOptions.builder().filename(nameFor(binding)).build());
            for (byte[] data : List.of(signed, cosigned)) {
                String file = "f" + (i++);
                Files.write(dir.resolve(file), data);
                manifest.addObject().put("file", file).put("filename", nameFor(binding)).put("binding", binding);
            }
        }
        byte[] text = "interop text\n".getBytes(StandardCharsets.US_ASCII);
        Files.write(dir.resolve("text"), text);
        Files.write(dir.resolve("text.sdpp"), Sdpp.signDetached(text, "example.org", "key1", key));
        manifest.addObject().put("file", "text").put("sidecar", "text.sdpp").put("binding", "detached");
        ObjectNode input = JSON.createObjectNode();
        input.set("files", manifest);
        input.put("txt", Sdpp.dnsTxtRecord(Sdpp.publicKey(key)));
        input.put("locked", Sdpp.exportPrivateKey(key, "pässword"));
        input.put("plain", Sdpp.exportPrivateKey(KEY));
        Files.writeString(dir.resolve("input.json"), JSON.writeValueAsString(input));
        String out = run(dir, """
                import base64, json, sdpp
                from cryptography.hazmat.primitives import serialization
                inp = json.load(open("input.json", encoding="utf-8"))
                results = []
                for f in inp["files"]:
                    data = open(f["file"], "rb").read()
                    side = open(f["sidecar"], "rb").read() if "sidecar" in f else None
                    def lookup(name):
                        return sdpp.Answer((inp["txt"],), "secure")
                    rep = sdpp.verify(data, sidecar=side, filename=f.get("filename"), lookup_txt=lookup,
                                      fetch_https_key=lambda d, s: (_ for _ in ()).throw(AssertionError("net")))
                    off = sdpp.verify_offline(data, sidecar=side, filename=f.get("filename"))
                    results.append({"binding": rep.binding, "statuses": [r.status for r in rep.records],
                                    "offline": [o.valid for o in off]})
                k = serialization.load_pem_private_key(inp["locked"].encode(), "pässword".encode())
                plain = sdpp.export_private_key(sdpp.load_private_key(inp["plain"]))
                print(json.dumps({"results": results, "locked_pub": base64.b64encode(k.public_key().public_bytes_raw()).decode(),
                                  "plain_equal": plain == inp["plain"]}))
                """);
        JsonNode result = JSON.readTree(out.substring(out.lastIndexOf("\n") + 1));
        int n = 0;
        for (JsonNode r : result.get("results")) {
            JsonNode m = manifest.get(n++);
            assertEquals(m.get("binding").asText(), r.get("binding").asText());
            for (JsonNode ok : r.get("offline")) {
                assertTrue(ok.asBoolean(), m.toString());
            }
            JsonNode statuses = r.get("statuses");
            // the last record is ours; an earlier fixture record (different key) is Unable to verify here
            assertEquals("Verified (DNSSEC)", statuses.get(statuses.size() - 1).asText(), m.toString());
        }
        assertEquals(EMBEDDED.size() * 2 + 1, n);
        assertEquals(Base64.getEncoder().encodeToString(Sdpp.publicKey(key)), result.get("locked_pub").asText());
        assertTrue(result.get("plain_equal").asBoolean());
    }

    @Test
    void pythonSignedFilesVerifyWithJavaByteForByte() throws Exception {
        Path dir = Fixtures.work("interop-python-to-java");
        ObjectNode input = JSON.createObjectNode();
        input.put("fixtures", DIR.toString());
        Files.writeString(dir.resolve("input.json"), JSON.writeValueAsString(input));
        run(dir, """
                import base64, json, sdpp
                inp = json.load(open("input.json", encoding="utf-8"))
                vec = json.load(open(inp["fixtures"] + "/sdpp-test-vectors-00.json"))
                emb = json.load(open(inp["fixtures"] + "/sdpp-embedded-vectors-00.json"))["cases"]
                names = {"html": "page.html", "js": "app.js", "css": "site.css", "json": "data.json"}
                key = sdpp.load_private_key(bytes.fromhex(vec["positive"]["seed_hex"]))
                fresh = sdpp.generate_key()
                out = {"txt": sdpp.dns_txt_record(sdpp.public_key(fresh)), "files": [],
                       "locked": sdpp.export_private_key(fresh, "pässword"),
                       "fresh_pub": base64.b64encode(sdpp.public_key(fresh)).decode()}
                for i, c in enumerate(emb):
                    b = c["binding"]
                    name = names.get(b, "sample." + b)
                    unsigned = base64.b64decode(c["unsigned_base64"])
                    fixed = sdpp.sign_embedded(unsigned, "example.org", "key1", key, time=1795284000,
                                               source="https://example.org/" + b, filename=name)
                    open(f"fixed{i}", "wb").write(fixed)
                    signed = sdpp.sign_file(unsigned, "example.org", "key1", fresh, filename=name).file
                    open(f"fresh{i}", "wb").write(signed)
                    out["files"].append({"binding": b, "filename": name, "fixed": f"fixed{i}", "fresh": f"fresh{i}"})
                text = b"python text\\n"
                open("text", "wb").write(text)
                open("text.sdpp", "wb").write(sdpp.sign_detached(text, "example.org", "key1", fresh))
                open("fixed.sdpp", "wb").write(sdpp.sign_detached(text, "example.org", "key1", key, time=1795284000,
                                                                  source="https://example.org/t"))
                json.dump(out, open("output.json", "w"))
                """);
        JsonNode out = JSON.readTree(dir.resolve("output.json").toFile());
        Answer fresh = new Answer(List.of(out.get("txt").asText()), "secure");
        VerifyOptions.Builder hooks = VerifyOptions.builder().lookupTxt(n -> fresh).fetchHttpsKey(Fixtures::noNetwork);
        for (JsonNode f : out.get("files")) {
            String binding = f.get("binding").asText();
            byte[] unsigned = b64(embedded(binding).get("unsigned_base64").asText());
            byte[] mine = Sdpp.signEmbedded(unsigned, "example.org", "key1", KEY, SignOptions.builder().time(T)
                    .source("https://example.org/" + binding).filename(f.get("filename").asText()).build());
            assertArrayEquals(Files.readAllBytes(dir.resolve(f.get("fixed").asText())), mine, binding);
            byte[] theirs = Files.readAllBytes(dir.resolve(f.get("fresh").asText()));
            Report report = Sdpp.verify(theirs, hooks.filename(f.get("filename").asText()).build());
            assertEquals(binding, report.binding());
            assertEquals(List.of("Verified (DNSSEC)"), report.records().stream().map(Result::status).toList(), binding);
            assertArrayEquals(unsigned, Sdpp.stripEmbedded(theirs, f.get("filename").asText()));
        }
        byte[] text = Files.readAllBytes(dir.resolve("text"));
        assertTrue(Sdpp.isVerified(Sdpp.verify(text, hooks.filename(null)
                .sidecar(Files.readAllBytes(dir.resolve("text.sdpp"))).build())));
        assertArrayEquals(Files.readAllBytes(dir.resolve("fixed.sdpp")), Sdpp.signDetached(text, "example.org", "key1",
                KEY, SignOptions.builder().time(T).source("https://example.org/t").build()));
        SigningKey loaded = Sdpp.loadPrivateKey(out.get("locked").asText(), "pässword");
        assertEquals(out.get("fresh_pub").asText(), Base64.getEncoder().encodeToString(Sdpp.publicKey(loaded)));
    }

    @Test
    void timestampsInteroperate() throws Exception {
        Path dir = Fixtures.work("interop-timestamps");
        byte[] query = Sdpp.timestampRequest(SIDECAR);
        Files.write(dir.resolve("query.tsq"), query);
        run(dir, """
                from timestamp_fixture import issue_chain
                root, reply = issue_chain()
                open("root.pem", "wb").write(root)
                open("reply.tsr", "wb").write(reply(open("query.tsq", "rb").read()))
                """);
        String root = Files.readString(dir.resolve("root.pem"), StandardCharsets.US_ASCII);
        byte[] stamped = Sdpp.timestampAttach(SIDECAR, query, Files.readAllBytes(dir.resolve("reply.tsr")), root,
                TimestampOptions.defaults());
        Files.write(dir.resolve("stamped.sdpp"), stamped);
        Files.write(dir.resolve("content"), CONTENT);
        Files.writeString(dir.resolve("txt"), SECURE.txt().get(0));
        String out = run(dir, """
                import sdpp
                txt = open("txt").read()
                rep = sdpp.verify(open("content", "rb").read(), sidecar=open("stamped.sdpp", "rb").read(),
                                  tsa_roots=open("root.pem", "rb").read(), lookup_txt=lambda n: sdpp.Answer((txt,), "secure"))
                r = rep.records[0]
                print(r.status, r.time_evidence.status, r.time_evidence.trusted_time)
                """);
        assertEquals("Verified (DNSSEC) trusted 1795284060", out.substring(out.lastIndexOf("\n") + 1));
        Report mine = Sdpp.verify(CONTENT, VerifyOptions.builder().sidecar(stamped).tsaRoots(root)
                .lookupTxt(Fixtures::secure).build());
        assertEquals(1795284060L, mine.records().get(0).timeEvidence().trustedTime());
    }
}
