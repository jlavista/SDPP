using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Sdpp;

/// <summary>Witness selection. <c>Threshold</c> is the age in seconds below which a public record is
/// <c>Recent</c>; it never changes the status. A custom <c>Get</c> transport must reject redirects and
/// require HTTP 200 and application/json for replays, and return decoded bytes.</summary>
public sealed record WitnessOptions(IReadOnlyList<string>? Ids = null, int MinWitnesses = 1, long Threshold = 2592000,
    Func<string, int, long?, byte[]>? Get = null)
{
    internal string[] Selection()
    {
        string[] ids = Ids?.ToArray() ?? ["ia", "arquivo", "perma"];
        if (MinWitnesses is < 1 or > 2 || Threshold < 0 || ids.Distinct().Count() != ids.Length ||
            ids.Any(id => id is not ("ia" or "arquivo" or "perma")))
            throw new SdppException("Invalid key record witness policy");
        return ids;
    }
}

public sealed record Observation(long At, bool Match, string Url);
public sealed record Witness(string Id, IReadOnlyList<Observation> Observations, IReadOnlyList<string> Links, string Note);
/// <summary>Dated copies of a key record. <c>Recent</c>: <c>OnRecordSince</c> is less than <c>Threshold</c> seconds old;
/// show a new-key warning with the result.</summary>
public sealed record WitnessReport(IReadOnlyList<Witness> Witnesses, long? FirstSeen, long? OnRecordSince, bool Recent,
    long? Conflict, long Threshold, int MinWitnesses);

internal static class KeyWitness
{
    private const int IndexBytes = 65536, MaxReplays = 8, IndexRows = MaxReplays + 1;
    private const string Oversize = "Witness index truncated: exceeds 65536 bytes";

    private static long? Date(string? stamp) =>
        DateTimeOffset.TryParseExact(stamp, "yyyyMMddHHmmss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal,
            out var date) ? date.ToUnixTimeSeconds() : null;

    internal static string Pointer(string value)
    {
        if (value is null || !Regex.IsMatch(value, @"\A[a-z0-9-]{1,16}:[A-Za-z0-9_.-]{1,128}\z"))
            throw new SdppFormatException("Malformed witness pointer");
        var parts = value.Split(':');
        if ((parts[0] == "perma" && !Regex.IsMatch(parts[1], @"\A[A-Z0-9]{4}-[A-Z0-9]{4}\z")) ||
            (parts[0] is "ia" or "arquivo" && Date(parts[1]) is null))
            throw new SdppFormatException("Invalid witness locator");
        return value;
    }

    internal static WitnessReport Assess(Witness[] rows, long now, WitnessOptions policy)
    {
        var all = rows.Where(w => w.Id is "ia" or "arquivo").SelectMany(w => w.Observations, (w, o) => (w.Id, o))
            .Where(x => x.o.At >= 0 && x.o.At <= now).ToArray();
        var boundary = all.Where(x => !x.o.Match).Max(x => (long?)x.o.At);
        var run = all.Where(x => x.o.At > (boundary ?? -1)).ToArray();
        var first = run.Min(x => (long?)x.o.At);
        var since = run.Select(x => x.Id).Distinct().Count() >= policy.MinWitnesses ? first : null;
        return new(rows, first, since, since > now - policy.Threshold, first is null ? boundary : null,
            policy.Threshold, policy.MinWitnesses);
    }

    private sealed record Capture(long At, PublishedKey File, string Link);
    private sealed record Entry(DateTime Expires, Capture[] Captures, string Note);
    private static readonly Dictionary<string, Entry> Cache = new();
    private static readonly Dictionary<string, DateTime> Backoff = new();
    private static readonly HttpClient Client = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false, UseCookies = false, UseProxy = true, ConnectTimeout = TimeSpan.FromSeconds(4)
    });

    private static byte[] Get(string id, string url, int limit, long? at, DateTime deadline)
    {
        lock (Cache)
            if (Backoff.GetValueOrDefault(id) > DateTime.UtcNow) throw new SdppDiscoveryException("Witness rate limited");
        var remaining = deadline - DateTime.UtcNow;
        if (remaining <= TimeSpan.Zero) throw new SdppDiscoveryException("Witness lookup timed out");
        using var cts = new CancellationTokenSource(remaining);
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Add("Accept-Encoding", "identity");
        using var res = Client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token).GetAwaiter().GetResult();
        if ((int)res.StatusCode == 429)
        {
            var retry = res.Headers.RetryAfter;
            var until = retry?.Date?.UtcDateTime ?? DateTime.UtcNow.Add(retry?.Delta ?? TimeSpan.FromMinutes(5));
            lock (Cache) Backoff[id] = until > DateTime.UtcNow.AddMinutes(1) ? until : DateTime.UtcNow.AddMinutes(1);
        }
        if (at != null && res.Headers.TryGetValues("Memento-Datetime", out var dates) &&
            (!DateTimeOffset.TryParseExact(string.Join(",", dates), "r", CultureInfo.InvariantCulture, DateTimeStyles.None,
                out var date) || date.ToUnixTimeSeconds() != at))
            throw new SdppDiscoveryException("Replay date differs from index");
        return Doh.ResponseBytes(res, at is null ? null : "application/json", limit, deadline, cts.Token,
            at is null ? Oversize : null, gzipWireLimit: at is null ? null : 8192);
    }

    private static (IEnumerable<(long At, string Stamp)> Stamps, bool Truncated) Dates(
        string id, string target, byte[] index, long now)
    {
        if (index.Length > IndexBytes) throw new SdppDiscoveryException(Oversize);
        var stamps = new Dictionary<long, string>();
        var count = 0;
        void Add(JsonElement stamp, JsonElement url, JsonElement status)
        {
            if (url.ValueKind != JsonValueKind.String || url.GetString() != target || status.ToString() != "200" ||
                stamp.ValueKind != JsonValueKind.String) return;
            var s = stamp.GetString()!;
            if (Date(s) is long at && at >= 0 && at <= now) stamps[at] = s;
        }
        if (id == "ia")
        {
            using var json = JsonDocument.Parse(index);
            var rows = json.RootElement;
            if (rows.ValueKind != JsonValueKind.Array || (rows.GetArrayLength() > 0 &&
                (rows[0].ValueKind != JsonValueKind.Array || !rows[0].EnumerateArray().Select(x => x.ToString())
                    .SequenceEqual(new[] { "timestamp", "original", "statuscode", "digest" }))))
                throw new SdppDiscoveryException("Unexpected Wayback index");
            count = rows.GetArrayLength() - 1;
            foreach (var row in rows.EnumerateArray().Skip(1))
                if (row.ValueKind == JsonValueKind.Array && row.GetArrayLength() == 4) Add(row[0], row[1], row[2]);
        }
        else
        {
            foreach (var line in new UTF8Encoding(false, true).GetString(index).Split('\n'))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                count++;
                using var json = JsonDocument.Parse(line);
                var row = json.RootElement;
                if (row.ValueKind == JsonValueKind.Object && row.TryGetProperty("timestamp", out var stamp) &&
                    row.TryGetProperty("url", out var url) && row.TryGetProperty("status", out var status)) Add(stamp, url, status);
            }
        }
        return (stamps.OrderByDescending(p => p.Key).Take(MaxReplays).Select(p => (p.Key, p.Value)), count >= IndexRows);
    }

    private static Entry Read(string id, PublishedKey expected, long now, WitnessOptions policy)
    {
        var target = expected.Url ?? throw new SdppDiscoveryException("A revocation has no lookup URL");
        var key = id + ":" + target + ":" + expected.Selector + ":" + expected.Ph;
        if (policy.Get == null)
            lock (Cache)
                if (Cache.TryGetValue(key, out var hit) && hit.Expires > DateTime.UtcNow) return hit;
        var deadline = DateTime.UtcNow.AddSeconds(8);
        byte[] Fetch(string url, int limit, long? at) =>
            policy.Get == null ? Get(id, url, limit, at, deadline) : policy.Get(url, limit, at);
        var url = Uri.EscapeDataString(target);
        var index = id == "ia"
            ? $"https://web.archive.org/cdx/search/cdx?url={url}&output=json&fl=timestamp,original,statuscode,digest&filter=statuscode:200&limit=-{IndexRows}"
            : $"https://arquivo.pt/wayback/cdx?url={url}&output=json&fields=timestamp,url,status,digest&filter==status:200&sort=reverse&limit={IndexRows}";
        var replay = id == "ia" ? "https://web.archive.org/web/" : "https://arquivo.pt/noFrame/replay/";
        var captures = new List<Capture>();
        var note = "";
        var truncated = false;
        try
        {
            var dates = Dates(id, target, Fetch(index, IndexBytes, null), now);
            truncated = dates.Truncated;
            foreach (var (at, stamp) in dates.Stamps)
            {
                var link = replay + stamp + "id_/" + target;
                var body = Fetch(link, Core.MaxHttpsBody, at);
                try { captures.Add(new Capture(at, PublishedKey.Parse(body, PublishedKey.Source.Archive), link)); }
                catch (SdppFormatException) { continue; }
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or IOException or InvalidDataException or
            TimeoutException or SdppDiscoveryException or JsonException or DecoderFallbackException)
        {
            note = "Capture unavailable: " + ex.Message;
        }
        var expires = DateTime.UtcNow.AddMinutes(note == "" ? 1440 : 5);
        if (truncated)
            note = (note == "" ? "" : note + "; ") + "Witness index truncated; older captures may be missing";
        var entry = new Entry(expires, captures.ToArray(), note);
        if (policy.Get == null)
        {
            lock (Cache)
            {
                if (Cache.Count >= 256) Cache.Remove(Cache.Keys.First());
                Cache[key] = entry;
            }
        }
        return entry;
    }

    internal static WitnessReport Check(Record record, PublishedKey expected, WitnessOptions policy)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var ids = policy.Selection();
        var rows = new Witness[ids.Length];
        Parallel.For(0, ids.Length, i =>
        {
            var id = ids[i];
            if (id == "perma")
            {
                var links = record.Evidence.Where(p => p.Key == "wit" && p.Value.StartsWith("perma:", StringComparison.Ordinal))
                    .Select(p => "https://perma.cc/" + p.Value[6..]).ToArray();
                rows[i] = new(id, [], links, "Link only; no anonymous raw replay");
                return;
            }
            var read = Read(id, expected, now, policy);
            rows[i] = new(id, read.Captures.Select(c => new Observation(c.At, c.File == expected, c.Link)).ToArray(), [],
                read.Captures.Length == 0 && read.Note == "" ? "No usable capture" : read.Note);
        });
        return Assess(rows, now, policy);
    }
}
