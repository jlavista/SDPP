using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Sdpp.Tests;

/// <summary>API.md "Conformance" 1: <c>sdpp-test-vectors-01.json</c> (vectors, key files, version envelopes).</summary>
public class VectorConformance
{
    [Fact]
    public void KeyRecordWitnesses()
    {
        var f = Fx.Load("sdpp-witness-cases-02.json");
        var expected = Sdpp.InspectKeyFile(Encoding.ASCII.GetBytes(f.S("https_record")));
        Assert.Equal(f.S("url"), expected.Url);
        foreach (var test in f.GetProperty("cases").EnumerateArray())
        {
            var rows = new List<Witness>();
            foreach (var capture in test.GetProperty("captures").EnumerateArray())
            {
                var c = f.GetProperty("captures").GetProperty(capture.GetString()!);
                if (c.S("url") != f.S("url") || c.GetProperty("status").GetInt32() != 200) continue;
                PublishedKey file;
                try { file = PublishedKey.Parse(Encoding.UTF8.GetBytes(c.S("body")), PublishedKey.Source.Archive); }
                catch (SdppFormatException) { continue; }
                rows.Add(new(c.S("id"), [new(c.GetProperty("at").GetInt64(), file == expected, c.S("url"))], [], ""));
            }
            var result = KeyWitness.Assess(rows.ToArray(), f.GetProperty("now").GetInt64(),
                new(MinWitnesses: test.GetProperty("minWitnesses").GetInt32()));
            Assert.Equal(test.GetProperty("onRecordSince").Deserialize<long?>(), result.OnRecordSince);
            Assert.Equal(test.GetProperty("recent").GetBoolean(), result.Recent);
            Assert.Equal(test.S("expected") == Sdpp.UnableToVerify, result.Conflict != null);
            if (test.TryGetProperty("firstSeen", out var first)) Assert.Equal(first.GetInt64(), result.FirstSeen);
        }
        foreach (var test in f.GetProperty("pointers").EnumerateArray())
        {
            var tail = string.Concat(test.GetProperty("values").EnumerateArray().Select(v => "; wit=" + v.GetString()));
            var line = Fx.Ref.S("record") + tail;
            if (test.GetProperty("valid").GetBoolean()) Assert.Equal(4, Sdpp.ParseRecord(line).Evidence.Count);
            else Assert.Throws<SdppFormatException>(() => Sdpp.ParseRecord(line));
        }
        foreach (var test in f.GetProperty("dns").EnumerateArray())
        {
            int calls = 0;
            Answer? Ask(string owner, string id)
            {
                var state = test.GetProperty("answers")[Array.IndexOf(Doh.ResolverNames, id)].GetString();
                return state switch
                {
                    "timeout" => null, "revoked" => new(["v=SDPP1; a=mldsa87; ph="], "insecure"),
                    "changed" => new([f.S("record")], "insecure"),
                    _ => new(Fx.Secure.Txt, state is "secure" or "indeterminate" ? state : "insecure")
                };
            }
            var report = Sdpp.Verify(Fx.Content, Fx.Sidecar, lookupProvider: Ask,
                witness: new(Get: (_, _, _) => { Interlocked.Increment(ref calls); throw new IOException("offline"); }));
            Assert.Equal(test.S("expected"), report.Records.Single().Status);
            Assert.Equal(test.GetProperty("witness").GetBoolean(), calls > 0);
            Assert.Equal(0, report.HttpsLookups);
        }
        var options = new WitnessOptions(MinWitnesses: 2, Threshold: 0, Get: (url, limit, at) =>
        {
            if (at != null)
            {
                Assert.EndsWith("id_/" + Fx.Ref.S("https_url"), url);
                Assert.Equal(512, limit);
                return Encoding.ASCII.GetBytes(Fx.Ref.S("https_body"));
            }
            var indexes = f.GetProperty("indexes");
            var index = url.StartsWith("https://arquivo.pt/") ? indexes.S("arquivo") : indexes.GetProperty("ia").GetRawText();
            return Encoding.UTF8.GetBytes(index.Replace("2026", "2016").Replace(f.S("url"), Fx.Ref.S("https_url")));
        });
        var sidecar = Sdpp.SignDetached(Fx.Content, "example.org", "key1", Fx.KeyOf("mldsa87-detached"),
            witnessPointers: ["perma:AB12-CD34"]);
        var verified = Sdpp.Verify(Fx.Content, sidecar, lookupProvider: (_, _) => new(Fx.Secure.Txt, "insecure"),
            witness: options, fetchHttpsKey: (_, _, _) => throw new InvalidOperationException("publisher"));
        Assert.Equal(Sdpp.VerifiedPublicRecord, verified.Records.Single().Status);
        Assert.True(verified.Summary().AllRecordsVerified);
        Assert.Equal("https://perma.cc/AB12-CD34", verified.Records.Single().Witnesses.Last().Links.Single());
    }

    [Theory]
    [InlineData("xn--ll-0ea", true)]
    [InlineData("xn--ab-0ea", false)]
    [InlineData("xn--a-vbb", false)]
    [InlineData("xn--9ca", true)]
    [InlineData("xn--a-zhc", false)]
    [InlineData("xn--4dbc", true)]
    [InlineData("xn--ngb6d445h", true)]
    [InlineData("xn--11b2ezcw70k", true)]
    [InlineData("xn--ab-m1t", false)]
    [InlineData("xn--fa-hia", true)]
    [InlineData("xn--ls8h", false)]
    public void IdnaWireLabels(string label, bool valid)
    {
        var domain = label + ".example";
        if (valid) Assert.Equal("k._sdpp." + domain, Sdpp.DnsName(domain, "k"));
        else Assert.Throws<SdppFormatException>(() => Sdpp.DnsName(domain, "k"));
    }

    [SkippableFact]
    public void ReferenceVectors()
    {
        var vectors = Fx.Vectors.GetProperty("vectors").EnumerateArray().ToList();
        Assert.Contains(vectors, v => v.S("id") == "mldsa87-detached");
        Assert.Equal(new[] { "mldsa65", "mldsa87" }, vectors.Select(v => v.S("algorithm")).Distinct().OrderBy(a => a, StringComparer.Ordinal));
        foreach (var v in vectors)
        {
            var id = v.S("id");
            var alg = v.S("algorithm");
            var seed = Convert.FromHexString(v.S("seed_hex"));
            var pub = Convert.FromBase64String(v.S("public_key_base64"));
            var fromPem = Sdpp.LoadPrivateKey(v.S("private_key_pem"));
            Assert.Equal(pub, new PrivateKey(alg, seed).PublicKey);
            Assert.Equal(pub, Sdpp.PublicKey(fromPem));
            Assert.Equal(seed, fromPem.Seed);
            Assert.Equal(alg, Sdpp.KeyAlgorithm(fromPem));
            Assert.Equal(alg, Sdpp.KeyAlgorithm(pub));
            var (domain, selector) = (v.S("domain"), v.S("selector"));
            Assert.Equal($"SDPP-Domain: {domain}\nSDPP-Selector: {selector}\n\n" + v.S("private_key_pem"),
                Sdpp.ExportPrivateKey(fromPem, domain, selector));
            Assert.Equal(v.S("key_fingerprint_base64"), Sdpp.KeyFingerprint(pub));

            Assert.Equal(v.S("dns_owner"), Sdpp.DnsName(domain, selector));
            Assert.Equal(v.S("dns_txt"), Sdpp.DnsTxtRecord(pub));
            var ph = Sdpp.KeyFingerprint(pub);
            Assert.Equal(v.S("https_url"), Sdpp.HttpsKeyUrl(domain, selector, ph));
            Assert.Equal(v.S("https_body"), Sdpp.HttpsKeyFile(pub, domain, selector));
            Assert.Equal(v.S("pub_url"), Sdpp.PublicKeyUrl(domain, selector, ph));
            Assert.Equal(v.S("pub_body"), Sdpp.PublicKeyFile(pub, domain, selector));
            foreach (var type in new[] { "https", "pub" })
            {
                var url = v.S(type + "_url");
                var file = Sdpp.ValidateKeyFile(Encoding.UTF8.GetBytes(v.S(type + "_body")), domain, selector, alg, ph,
                    url[(url.LastIndexOf('/') + 1)..]);
                Assert.Equal(url, file.Url);
            }

            var content = Convert.FromHexString(v.S("content_hex"));
            Assert.Equal(v.S("content_hash_base64"), Convert.ToBase64String(SHA512.HashData(content)));
            var line = v.S("record");
            var record = Sdpp.ParseRecord(line);
            var binding = v.S("binding");
            var input = Encoding.ASCII.GetBytes("SDPP1\0" + binding + "\0" + record.Unsigned);
            Assert.Equal(v.S("signing_input_hex"), Convert.ToHexString(input).ToLowerInvariant());
            Assert.Equal(Convert.FromBase64String(v.S("signature_base64")), record.Signature);
            Assert.Equal((alg, domain, selector, v.L("time"), v.Str("source")),
                (record.Algorithm, record.Domain, record.Selector, record.Time, record.Source));
            Assert.Equal(pub, record.PublicKey);
            Assert.Equal(SHA512.HashData(content), record.Digest);
            Assert.Empty(record.TimestampTokens);

            // Pure ML-DSA with an empty context over I = "SDPP1" 0x00 binding 0x00 R.
            using (var mldsa = MLDsa.ImportMLDsaPublicKey(alg == "mldsa87" ? MLDsaAlgorithm.MLDsa87 : MLDsaAlgorithm.MLDsa65, pub))
                Assert.True(mldsa.VerifyData(input, record.Signature), id);
            if (binding != "detached") continue;
            var offline = Sdpp.VerifyOffline(content, Fx.Line(line)).Single();
            Assert.True(offline.Valid, $"{id}: {offline.Reason}");
            Assert.Equal((domain, selector, (long?)v.L("time"), alg), (offline.Domain, offline.Selector, offline.Time, offline.Algorithm));

            // .NET signs hedged only: the record matches up to b=, and the new signature verifies.
            var signed = Sdpp.SignDetached(content, domain, selector, fromPem, v.Str("source"), v.L("time"));
            var mine = Sdpp.ParseSidecar(signed).Single();
            Assert.Equal(record.Unsigned, Sdpp.ParseRecord(mine).Unsigned);
            Assert.Equal(line.Length, mine.Length);
            Assert.True(Sdpp.VerifyOffline(content, signed).Single().Valid, id);
            Assert.Throws<SdppUnsupportedException>(() =>
                Sdpp.SignDetached(content, domain, selector, fromPem, v.Str("source"), v.L("time"), deterministic: true));
        }
    }

    [SkippableFact]
    public void KeyFiles()
    {
        var files = Fx.Vectors.Items("key_files").ToList();
        Assert.NotEmpty(files);
        Assert.Contains(files, k => k.S("expect") == "reject");
        foreach (var k in files)
        {
            var id = k.S("id");
            var pem = k.S("pem");
            var passphrase = k.Str("passphrase");
            if (k.S("expect") == "load")
            {
                var key = Sdpp.LoadPrivateKey(pem, passphrase);
                Assert.True(k.S("algorithm") == key.Algorithm, $"{id}: {key.Algorithm}");
                Assert.True(k.S("seed_hex") == Convert.ToHexString(key.Seed).ToLowerInvariant(), id);
                Assert.Equal(key.Seed, Sdpp.LoadPrivateKey(Encoding.ASCII.GetBytes(pem), passphrase).Seed);
            }
            else
            {
                var ex = Xunit.Record.Exception(() => Sdpp.LoadPrivateKey(pem, passphrase));
                Assert.True(ex is SdppFormatException, $"{id}: expected SdppFormatException, got {ex?.GetType().Name ?? "a key"}: {ex?.Message}");
            }
        }
    }

    /// <summary><c>sdpp-keyfile-vectors-00.json</c>: labeled key files, as bytes and as text.</summary>
    [Fact]
    public void LabeledKeyFiles()
    {
        var cases = Fx.Require(Fx.KeyFileVectors, "cases").GetProperty("cases").EnumerateArray().ToList();
        Assert.Contains(cases, c => c.S("expect") == "load");
        Assert.Contains(cases, c => c.S("expect") == "reject");
        foreach (var c in cases)
        {
            var (id, text, passphrase) = (c.S("id"), c.S("file"), c.Str("passphrase"));
            var data = Encoding.UTF8.GetBytes(text);
            if (c.S("expect") == "load")
            {
                var label = new KeyLabel(c.S("domain"), c.S("selector"), c.GetProperty("encrypted").GetBoolean());
                Assert.True(label == Sdpp.KeyFileLabel(data) && label == Sdpp.KeyFileLabel(text), id);
                foreach (var file in new[] { Sdpp.LoadKeyFile(data, passphrase), Sdpp.LoadKeyFile(text, passphrase) })
                {
                    Assert.True((label.Domain, label.Selector, c.S("algorithm"), c.S("seed_hex")) ==
                                (file.Domain, file.Selector, file.Key.Algorithm, Convert.ToHexString(file.Key.Seed).ToLowerInvariant()), id);
                }
                continue;
            }
            Assert.Equal("reject", c.S("expect"));
            foreach (var read in new Func<object>[]
                     {
                         () => Sdpp.KeyFileLabel(data), () => Sdpp.LoadKeyFile(data, passphrase),
                         () => Sdpp.KeyFileLabel(text), () => Sdpp.LoadKeyFile(text, passphrase),
                     })
            {
                var ex = Xunit.Record.Exception(read);
                Assert.True(ex is SdppFormatException && ex.Message.Contains(c.S("error_contains"), StringComparison.Ordinal),
                    $"{id}: expected an SdppFormatException with \"{c.S("error_contains")}\", got {ex?.GetType().Name ?? "a key"}: {ex?.Message}");
            }
        }
    }

    [SkippableFact]
    public void VersionEnvelopes()
    {
        var cases = Fx.Vectors.Items("version_envelopes").ToList();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var line = c.S("record");
            var expect = c.S("expect");
            var net = Net.Secure();
            var report = net.Verify(Fx.Content, Fx.Line(line));
            var result = report.Records.Single();
            Assert.True(expect == result.Status, $"{line}: {result.Status} ({result.Reason})");
            Assert.Null(result.Algorithm);
            Assert.Empty(net.Names);
            var ex = Xunit.Record.Exception(() => Sdpp.ParseRecord(line));
            Assert.True(expect == Sdpp.UnableToVerify ? ex is SdppUnsupportedVersionException : ex is SdppFormatException,
                $"{line}: {ex?.GetType().Name}");
        }
    }
}

/// <summary>API.md "Conformance" 2: <c>sdpp-negative-vectors-00.json</c>.</summary>
public class NegativeConformance
{
    internal static byte[]? Sidecar(JsonElement c)
    {
        if (c.TryGetProperty("generate", out var g))
        {
            var line = g.S("base_record");
            var fill = g.GetProperty("tst_fill").GetInt32();
            if (fill > 0) line += "; tst=" + new string('A', fill);
            return Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat(line + "\n", g.GetProperty("lines").GetInt32())));
        }
        return c.Str("sidecar_base64") is { } b64 ? Convert.FromBase64String(b64) : null;
    }

    [SkippableFact]
    public void NegativeVectors()
    {
        var cases = Fx.Require(Fx.NegativeVectors, "cases").GetProperty("cases").EnumerateArray().ToList();
        Assert.NotEmpty(cases);
        var failures = new List<string>();
        foreach (var c in cases)
        {
            var id = c.S("id");
            var content = Convert.FromBase64String(c.S("content_base64"));
            var algorithms = c.Has("algorithms") ? c.Items("algorithms").Select(a => a.GetString()!).ToArray() : null;
            var net = Net.FromCase(c);
            Report report;
            try { report = net.Verify(content, Sidecar(c), c.Str("filename"), algorithms: algorithms); }
            catch (Exception ex)
            {
                failures.Add($"{id}: threw {ex.GetType().Name}: {ex.Message}");
                continue;
            }
            var expect = c.Items("expect").Select(e => e.GetString()!).ToArray();
            if (!expect.SequenceEqual(report.Records.Select(r => r.Status)))
                failures.Add($"{id}: expected [{string.Join(", ", expect)}], got [{string.Join(", ", report.Records.Select(r => $"{r.Status} ({r.Reason})"))}]");
            var first = report.Records.FirstOrDefault()?.Reason ?? "";
            if (c.Str("expect_reason_contains") is { } reason && !first.Contains(reason, StringComparison.Ordinal))
                failures.Add($"{id}: reason '{first}' does not contain '{reason}'");
            var lookups = c.GetProperty("expect_key_lookups").GetInt32();
            if (report.KeyLookups != lookups || net.Names.Count != lookups)
                failures.Add($"{id}: {report.KeyLookups} key lookups reported and {net.Names.Count} made; expected {lookups}");
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }
}

/// <summary>API.md "Conformance" 3: <c>sdpp-dns-assurance-cases-01.json</c>.</summary>
public class DnsConformance
{
    [Fact]
    public void WireCases()
    {
        var root = Fx.Require(Fx.DnsCases, "wire_cases");
        var owner = DnsWireName.FromText(root.S("dns_owner"));
        var query = DnsMessage.Query(owner, DnsMessage.TXT);
        Assert.Equal(new byte[] { 0, 8, 0, 4, 0, 1, 0, 0 }, query[^8..]);
        var cases = root.GetProperty("wire_cases").EnumerateArray();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var wire = Convert.FromBase64String(c.S("wire_base64"));
            DnsMessage Read() => Doh.ReadResponse(query, owner, DnsMessage.TXT, wire);
            if (c.S("expect") == "error") Assert.Throws<SdppDiscoveryException>(() => Read());
            else
            {
                var answer = Doh.ReadTxt(owner, Read());
                Assert.Equal(c.S("expect"), answer.State);
                Assert.Single(answer.Txt);
            }
        }
    }

    [SkippableFact]
    public void AssuranceCases()
    {
        var root = Fx.Require(Fx.DnsCases, "cases");
        var vector = Fx.Vector(root.S("vector"));
        var owner = root.S("dns_owner");
        Assert.Equal(vector.S("dns_owner"), owner);
        var sidecar = Fx.Line(vector.S("record"));
        var publisher = vector.S("https_url");
        var failures = new List<string>();
        foreach (var c in root.GetProperty("cases").EnumerateArray())
        {
            var id = c.S("id");
            var state = c.S("dns_state");
            var txt = c.Items("dns_txt").Select(t => t.GetString()!).ToArray();
            var body = c.Str("https_body");
            var net = new Net
            {
                Dns = name => name != owner ? Fx.Empty
                    : state == "error" ? throw new SdppDiscoveryException("Simulated resolver failure")
                    : new Answer(txt, state),
                Https = (domain, selector, ph) => domain != vector.S("domain") || selector != vector.S("selector") ||
                    ph != vector.S("key_fingerprint_base64") || body is null
                    ? throw new SdppDiscoveryException("Simulated HTTPS failure") : Encoding.UTF8.GetBytes(body),
            };
            var content = Convert.FromHexString(c.Str("content_hex") ?? vector.S("content_hex"));
            var report = net.Verify(content, sidecar);
            var r = report.Records.Single();
            if (r.Status != c.S("expect")) failures.Add($"{id}: expected {c.S("expect")}, got {r.Status} ({r.Reason})");
            if (c.Str("expect_reason_contains") is { } reason && !r.Reason.Contains(reason, StringComparison.Ordinal))
                failures.Add($"{id}: reason '{r.Reason}' does not contain '{reason}'");
            var (keys, https) = (c.GetProperty("expect_key_lookups").GetInt32(), c.GetProperty("expect_https_lookups").GetInt32());
            if (report.KeyLookups != keys || net.Names.Count != keys || report.HttpsLookups != https || net.Fetches.Count != https)
                failures.Add($"{id}: {report.KeyLookups}/{net.Names.Count} key and {report.HttpsLookups}/{net.Fetches.Count} HTTPS lookups; expected {keys} and {https}");
            if (net.Names.Any(n => n != owner) || net.Fetches.Any(f => f != publisher))
                failures.Add($"{id}: looked up {string.Join(", ", net.Names.Concat(net.Fetches))}");
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    [SkippableFact]
    public void RedirectCases()
    {
        var cases = Fx.Require(Fx.DnsCases, "redirect_cases").GetProperty("redirect_cases").EnumerateArray().ToList();
        Assert.NotEmpty(cases);
        var failures = new List<string>();
        foreach (var c in cases)
        {
            var allowed = Sdpp.RedirectAllowed(c.S("domain"), c.S("selector"), c.S("ph"), c.GetProperty("status").GetInt32(), c.Str("location"));
            if (allowed != (c.S("expect") == "follow"))
                failures.Add($"{c.S("domain")} {c.GetProperty("status").GetInt32()} {c.Str("location")}: expected {c.S("expect")}");
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }
}

/// <summary>API.md "Conformance" 4: <c>sdpp-timestamp-example-00.json</c>.</summary>
public class TimestampConformance
{
    private static long? N(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt64() : null;

    private static void AssertEvidence(JsonElement expected, TimeEvidence got)
    {
        Assert.Equal(expected.S("status"), got.Status);
        Assert.Equal(expected.GetProperty("tokens").GetInt32(), got.Tokens);
        Assert.Equal(N(expected, "trusted_time"), got.TrustedTime);
        Assert.Equal(expected.GetProperty("accuracy_ms").GetDecimal(), got.AccuracyMs);
        Assert.Equal(expected.Str("authority"), got.Authority);
        Assert.Equal(N(expected, "renewed_time"), got.RenewedTime);
        Assert.Equal(expected.Str("renewed_authority"), got.RenewedAuthority);
        Assert.Equal(N(expected, "renew_before"), got.RenewBefore);
        Assert.Equal(expected.Items("proofs").Select(p => new TimestampEvidence(
            p.GetProperty("token").GetInt32(), p.GetProperty("renewal").GetBoolean(), p.L("time"), p.S("authority"),
            p.S("anchor_sha256"), p.S("trust_source"), p.Str("trust_version"))), got.Proofs);
        Assert.Equal(expected.Items("warnings").Count(), got.Warnings.Count);
    }

    [SkippableFact]
    public void TimestampTrust()
    {
        var f = Fx.Load("sdpp-timestamp-trust-00.json");
        var record = Sdpp.ParseRecord(f.S("record"));
        var token = Convert.FromBase64String(record.TimestampTokens.Single());
        foreach (var (roots, expected) in new[] { ("public", "expected_public"), (Sdpp.PublicTsaRootsPem, "expected_custom") })
        {
            var want = f.GetProperty(expected);
            var p = Sdpp.VerifyTimestamp(token, record.Signature, roots);
            Assert.Equal(want.S("authority"), p.Authority);
            Assert.Equal(want.S("anchor_sha256"), p.AnchorSha256);
            Assert.Equal(want.S("trust_source"), p.TrustSource);
            Assert.Equal(want.Str("trust_version"), p.TrustVersion);
        }
        Assert.Throws<SdppException>(() => Sdpp.VerifyTimestamp(token, record.Signature, ""));
    }

    [SkippableFact]
    public void TimestampExample()
    {
        var s = Fx.Stamp;
        TsaRoots root = s.S("tsa_root_pem");
        var signature = Convert.FromBase64String(Fx.Ref.S("signature_base64"));
        var direct = Convert.FromBase64String(s.S("direct_token_base64"));
        var renewal = Convert.FromBase64String(s.S("renewal_token_base64"));
        var backdated = Convert.FromBase64String(s.S("backdated_renewal_token_base64"));

        Assert.Equal(s.L("direct_time"), Sdpp.VerifyTimestamp(direct, signature, root).Time);
        Assert.Equal(s.L("renewal_time"), Sdpp.VerifyTimestamp(renewal, direct, root).Time);
        Assert.Equal(s.L("backdated_renewal_time"), Sdpp.VerifyTimestamp(backdated, direct, root).Time);
        Assert.True(s.L("backdated_renewal_time") < s.L("direct_time"));
        Assert.Throws<SdppEvidenceException>(() => Sdpp.VerifyTimestamp(direct, signature, "public"));
        Assert.Throws<SdppEvidenceException>(() => Sdpp.VerifyTimestamp(renewal, direct, "public"));
        Assert.Throws<SdppEvidenceException>(() => Sdpp.VerifyTimestamp(renewal, signature, root));
        var flipped = (byte[])signature.Clone();
        flipped[0] ^= 1;
        Assert.Throws<SdppEvidenceException>(() => Sdpp.VerifyTimestamp(direct, flipped, root));

        var net = Net.Secure();
        var stamped = Fx.Line(s.S("record_with_tokens"));
        Assert.Equal("trusted", net.Verify(Fx.Content, Fx.Line(s.S("record_with_joint_token")), roots: root).Records.Single().TimeEvidence!.Status);
        Assert.Equal("untrusted", net.Verify(Fx.Content, Fx.Line(s.S("record_with_tampered_token")), roots: root).Records.Single().TimeEvidence!.Status);
        Assert.Equal(new[] { s.S("direct_token_base64"), s.S("renewal_token_base64") }, Sdpp.ParseSidecar(stamped).Select(l => Sdpp.ParseRecord(l)).Single().TimestampTokens);
        var result = net.Verify(Fx.Content, stamped, roots: root).Records.Single();
        Assert.Equal(Sdpp.VerifiedDnssec, result.Status);
        AssertEvidence(s.GetProperty("expected_time_evidence"), result.TimeEvidence!);

        var back = net.Verify(Fx.Content, Fx.Line(s.S("record_with_backdated_renewal")), roots: root).Records.Single();
        Assert.Equal(Sdpp.VerifiedDnssec, back.Status);
        AssertEvidence(s.GetProperty("expected_backdated_time_evidence"), back.TimeEvidence!);

        var untrusted = net.Verify(Fx.Content, stamped, roots: "public").Records.Single();
        Assert.Equal((Sdpp.VerifiedDnssec, "untrusted", (long?)null), (untrusted.Status, untrusted.TimeEvidence!.Status, untrusted.TimeEvidence.TrustedTime));
        Assert.Equal("not checked", net.Verify(Fx.Content, stamped).Records.Single().TimeEvidence!.Status);

        // An ML-DSA-signed token establishes no trusted time outside Go.
        var pq = s.GetProperty("pq");
        TsaRoots pqRoot = pq.S("tsa_root_pem");
        var pqToken = Convert.FromBase64String(pq.S("token_base64"));
        var ex = Assert.Throws<SdppEvidenceException>(() => Sdpp.VerifyTimestamp(pqToken, signature, pqRoot));
        Assert.Contains("unsupported token algorithm", ex.Message);
        var pqResult = net.Verify(Fx.Content, Fx.Line(pq.S("record_with_token")), roots: pqRoot).Records.Single();
        Assert.Equal(Sdpp.VerifiedDnssec, pqResult.Status);
        Assert.Equal(("untrusted", (long?)null), (pqResult.TimeEvidence!.Status, pqResult.TimeEvidence.TrustedTime));
        Assert.Contains(pqResult.TimeEvidence.Warnings, w => w.Contains("unsupported token algorithm", StringComparison.Ordinal));
    }
}

/// <summary>API.md "Conformance" 5: <c>sdpp-embedded-vectors-00.json</c>.</summary>
public class EmbeddedConformance
{
    /// <summary>An offset inside <c>C</c> for each binding (the offsets the Go reference test flips).</summary>
    internal static int FlipOffset(string binding, byte[] unsigned, byte[] signed) => binding switch
    {
        "png" => 40,
        "jpeg" or "mp3" => signed.Length - 40,
        "webp" or "gif" => 24,
        "pdf" => 200,
        "mov" or "mp4" => unsigned.Length - 40,
        "webm" => 80,
        "docx" or "xlsx" or "pptx" => 100,
        "html" => signed.Length - 40,
        "js" => 20,
        "css" => 15,
        "json" => 12,
        _ => throw new ArgumentException(binding),
    };

    [SkippableFact]
    public void SupportedFormatsMatchVectors()
    {
        var bindings = Fx.EmbeddedCases.Where(c => !c.Has("expect") && c.S("id") == c.S("binding")).Select(c => c.S("binding"));
        Assert.Equal(Sdpp.SupportedFormats, bindings);
        Assert.Contains(Fx.EmbeddedCases, c => c.S("id") == "jpeg-multisegment" && c.Items("records").Count() == 7);
        var root = Fx.Load(Fx.EmbeddedVectors);
        Assert.Equal(Fx.Vector(root.S("vector")).S("dns_txt"), root.S("dns_txt"));
        Assert.Equal(Fx.Vector(root.S("vector")).S("dns_owner"), root.S("dns_owner"));
    }

    [SkippableFact]
    public void EmbeddedProfiles()
    {
        var profiles = Fx.Load(Fx.EmbeddedVectors).Items("profiles").ToArray();
        Assert.NotEmpty(profiles);
        foreach (var c in profiles)
        {
            var filename = c.S("filename");
            var input = Convert.FromBase64String(c.S("input_base64"));
            Assert.True(c.S("detect") == (Sdpp.DetectFormat(input, filename) ?? ""), c.S("id"));
            var res = Sdpp.SignFile(input, "example.org", "key1", Fx.Key, filename: filename);
            Assert.Equal(c.S("mode"), res.Mode);
            Assert.Equal(input, res.Sidecar is null ? Sdpp.StripEmbedded(res.File, filename) : res.File);
        }
    }

    [SkippableFact]
    public void EmbeddedCases()
    {
        var failures = new List<string>();
        var key = Fx.Key;
        var owner = Fx.Ref.S("dns_owner");
        foreach (var c in Fx.EmbeddedCases)
        {
            var id = c.S("id");
            var binding = c.S("binding");
            var filename = c.Str("filename");
            var signed = Convert.FromBase64String(c.S("signed_base64"));
            var net = Net.Secure();
            try
            {
                if (c.Has("expect"))
                {
                    var r = net.Verify(signed, null, filename);
                    if (r.Records.Count != 1 || r.Records[0].Status != c.S("expect"))
                        failures.Add($"{id}: expected {c.S("expect")}, got {string.Join(", ", r.Records.Select(x => $"{x.Status} ({x.Reason})"))}");
                    if (r.Binding != binding) failures.Add($"{id}: binding {r.Binding}, expected {binding}");
                    if (r.KeyLookups != 0 || net.Names.Count != 0) failures.Add($"{id}: {net.Names.Count} lookups");
                    if (Xunit.Record.Exception(() => Sdpp.ExtractEmbedded(signed, filename)) is not SdppFormatException)
                        failures.Add($"{id}: ExtractEmbedded did not raise a format error");
                    if (Xunit.Record.Exception(() => Sdpp.VerifyOffline(signed, null, filename)) is not SdppFormatException)
                        failures.Add($"{id}: VerifyOffline did not raise a format error");
                    continue;
                }
                var unsigned = Convert.FromBase64String(c.S("unsigned_base64"));
                var records = c.Items("records").Select(e => e.GetString()!).ToList();
                var payload = Encoding.ASCII.GetBytes(string.Concat(records.Select(l => l + "\n")));
                var report = net.Verify(signed, null, filename);
                if (report.Binding != binding || report.Records.Count != records.Count || !Sdpp.IsVerified(report)
                    || report.Records.Any(r => r.Status != Sdpp.VerifiedDnssec) || report.KeyLookups != 1 || net.Names.Count != 1)
                    failures.Add($"{id}: verify {report.Binding}, {report.KeyLookups} lookups: {string.Join(", ", report.Records.Select(r => $"{r.Status} ({r.Reason})"))}");
                if (c.S("content_sha512_base64") != Convert.ToBase64String(SHA512.HashData(unsigned))) failures.Add($"{id}: content_sha512_base64");
                var found = Sdpp.ExtractEmbedded(signed, filename);
                if (found is null || found.Format != binding || !found.Content.SequenceEqual(unsigned) || !(found.Payload ?? []).SequenceEqual(payload))
                    failures.Add($"{id}: ExtractEmbedded differs");
                if (Sdpp.DetectFormat(signed, filename) != binding || Sdpp.DetectFormat(unsigned, filename) != binding)
                    failures.Add($"{id}: DetectFormat");
                if (!Sdpp.StripEmbedded(signed, filename).SequenceEqual(unsigned)) failures.Add($"{id}: StripEmbedded");
                if (Xunit.Record.Exception(() => Sdpp.StripEmbedded(unsigned, filename)) is not SdppFormatException)
                    failures.Add($"{id}: StripEmbedded(unsigned) did not raise a format error");
                var offline = Sdpp.VerifyOffline(signed, null, filename);
                if (offline.Count != records.Count || offline.Any(o => !o.Valid || o.Algorithm != Fx.Ref.S("algorithm")))
                    failures.Add($"{id}: VerifyOffline {string.Join(", ", offline.Select(o => o.Reason))}");

                // Hedged re-signing (C# has no deterministic ML-DSA): the same length and the same text up to each b=.
                var again = unsigned;
                for (var i = 0; i < records.Count; i++)
                {
                    var rec = Sdpp.ParseRecord(records[i]);
                    if (!rec.PublicKey.SequenceEqual(Sdpp.PublicKey(key)) || rec.Time != Fx.T + i) failures.Add($"{id}: record {i + 1} key or time");
                    if (i == 0)
                    {
                        var res = Sdpp.SignFile(again, rec.Domain, rec.Selector, key, embed: true, source: rec.Source, time: rec.Time, filename: filename);
                        if (res.Mode != "embedded" || res.Format != binding || res.Sidecar is not null) failures.Add($"{id}: SignFile {res.Mode} {res.Format}");
                    }
                    again = Sdpp.SignEmbedded(again, rec.Domain, rec.Selector, key, rec.Source, rec.Time, filename: filename);
                }
                var mine = Sdpp.ExtractEmbedded(again, filename)!;
                if (again.Length != signed.Length || !mine.Content.SequenceEqual(unsigned)
                    || !Sdpp.ParseSidecar(mine.Payload!).Select(l => Sdpp.ParseRecord(l).Unsigned).SequenceEqual(records.Select(l => Sdpp.ParseRecord(l).Unsigned)))
                    failures.Add($"{id}: re-signing differs ({again.Length} vs {signed.Length} octets)");
                if (!Sdpp.VerifyOffline(again, null, filename).All(o => o.Valid)) failures.Add($"{id}: the re-signed file does not verify");

                var flipped = (byte[])signed.Clone();
                flipped[FlipOffset(binding, unsigned, signed)] ^= 1;
                var x = Xunit.Record.Exception(() => Sdpp.ExtractEmbedded(flipped, filename)) is null ? Sdpp.ExtractEmbedded(flipped, filename) : null;
                if (x is not null && (x.Content.SequenceEqual(unsigned) || !(x.Payload ?? []).SequenceEqual(payload)))
                    failures.Add($"{id}: the flipped byte is not in C");
                var bad = Net.Secure().Verify(flipped, null, filename);
                if (bad.Records.Count == 0 || bad.Records[0].Status != Sdpp.Invalid)
                    failures.Add($"{id}: flipped byte gives {string.Join(", ", bad.Records.Select(r => $"{r.Status} ({r.Reason})"))}");
            }
            catch (Exception ex) when (ex is not SkipException)
            {
                failures.Add($"{id}: {ex.GetType().Name}: {ex.Message}");
            }
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    /// <summary>The ZIP comment holds at most 65,535 octets: six mldsa87 records fit, a seventh does not, and
    /// <see cref="Sdpp.SignFile"/> then falls back to a sidecar without touching the file.</summary>
    internal static void AssertOfficeCapacity(byte[] signedOnce, string? filename)
    {
        var (key, domain, selector) = (Fx.Key, Fx.Ref.S("domain"), Fx.Ref.S("selector"));
        var file = signedOnce;
        for (var i = 1; i < 6; i++) file = Sdpp.SignEmbedded(file, domain, selector, key, time: Fx.T + i, filename: filename);
        var before = (byte[])file.Clone();
        Assert.ThrowsAny<SdppFormatException>(() => Sdpp.SignEmbedded(file, domain, selector, key, time: Fx.T + 6, filename: filename));
        Assert.Equal(before, file);
        var res = Sdpp.SignFile(file, domain, selector, key, time: Fx.T + 6, filename: filename);
        Assert.Equal(("detached", (string?)null), (res.Mode, res.Format));
        Assert.Equal(before, res.File);
        Assert.Equal(before, file);
        Assert.Equal(new[] { Sdpp.VerifiedDnssec }, Net.Secure().Verify(file, res.Sidecar, filename).Records.Select(r => r.Status));
        Assert.Equal(Enumerable.Repeat(Sdpp.VerifiedDnssec, 6), Net.Secure().Verify(file, null, filename).Records.Select(r => r.Status));
    }

    [SkippableFact]
    public void OfficeCapacity()
    {
        foreach (var c in Fx.EmbeddedCases.Where(c => c.S("id") is "docx" or "xlsx" or "pptx"))
            AssertOfficeCapacity(Convert.FromBase64String(c.S("signed_base64")), c.Str("filename"));
    }
}