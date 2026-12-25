package net.sdpp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.ResolverStyle;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.regex.Pattern;

/** A key record witness. Only indexed raw replays count. */
public record Witness(String id, List<Observation> observations, List<String> links, String note) {
    public record Observation(long at, boolean match, String url) {}
    /** {@code recent}: {@code onRecordSince} is less than {@code threshold} seconds old; show a new-key warning. */
    public record Assessment(List<Witness> witnesses, Long firstSeen, Long onRecordSince, boolean recent, Long conflict,
                             long threshold, int minWitnesses) {}
    @FunctionalInterface
    public interface Get {
        byte[] fetch(String url, int limit, Long replayTime) throws IOException;
    }
    /** {@code threshold}: age in seconds below which a public record is recent. It never changes the status. */
    public record Policy(List<String> ids, int minWitnesses, long threshold, Get get) {
        public Policy {
            ids = List.copyOf(ids);
            if (minWitnesses < 1 || minWitnesses > 2 || threshold < 0 || ids.stream().distinct().count() != ids.size()
                    || !List.of("ia", "arquivo", "perma").containsAll(ids)) {
                throw new IllegalArgumentException("Invalid witness policy");
            }
        }
        public static Policy defaults() { return new Policy(List.of("ia", "arquivo", "perma"), 1, 2592000, null); }
    }

    private static final Pattern POINTER = Pattern.compile("([a-z0-9-]{1,16}):([A-Za-z0-9_.-]{1,128})");
    private static final DateTimeFormatter UTC14 = DateTimeFormatter.ofPattern("uuuuMMddHHmmss", Locale.ROOT)
            .withResolverStyle(ResolverStyle.STRICT);

    private static Long date(String stamp) {
        if (stamp == null || !stamp.matches("[0-9]{14}") || stamp.startsWith("0000")) return null;
        try {
            return LocalDateTime.parse(stamp, UTC14).toEpochSecond(ZoneOffset.UTC);
        } catch (DateTimeException e) {
            return null;
        }
    }

    static String pointer(String value) {
        var m = POINTER.matcher(value);
        if (!m.matches() || (m.group(1).equals("perma") && !m.group(2).matches("[A-Z0-9]{4}-[A-Z0-9]{4}"))
                || (!m.group(1).equals("perma") && List.of("ia", "arquivo").contains(m.group(1)) && date(m.group(2)) == null)) {
            throw new SdppFormatException("Invalid witness pointer");
        }
        return value;
    }

    static Assessment assess(List<Witness> rows, long now, Policy policy) {
        var indexed = rows.stream().filter(w -> w.id.equals("ia") || w.id.equals("arquivo")).toList();
        long boundary = indexed.stream().flatMap(w -> w.observations.stream())
                .filter(o -> !o.match && o.at >= 0 && o.at <= now).mapToLong(Observation::at).max().orElse(-1);
        var matching = new HashSet<String>();
        Long first = null;
        for (var w : indexed) {
            for (var o : w.observations) {
                if (o.at <= boundary || o.at > now) continue;
                if (first == null || o.at < first) first = o.at;
                matching.add(w.id);
            }
        }
        Long since = matching.size() >= policy.minWitnesses ? first : null;
        return new Assessment(List.copyOf(rows), first, since, since != null && since > now - policy.threshold,
                first == null && boundary >= 0 ? boundary : null, policy.threshold, policy.minWitnesses);
    }

    private record Capture(long at, String line, String url) {}
    private record Entry(long expires, List<Capture> captures, String note) {}
    private static final Map<String, Entry> CACHE = new LinkedHashMap<>();
    private static final Map<String, Long> BACKOFF = new LinkedHashMap<>();
    private static final ObjectMapper JSON = new ObjectMapper();

    private static class Transport {
        static final HttpClient HTTP = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(4)).build();
    }

    private static long httpDate(String value) {
        try {
            return ZonedDateTime.parse(value, DateTimeFormatter.RFC_1123_DATE_TIME).toEpochSecond();
        } catch (DateTimeException e) {
            return -1;
        }
    }

    private static byte[] get(String id, String url, int limit, Long at, long deadline) throws IOException {
        long now = Instant.now().getEpochSecond();
        synchronized (CACHE) {
            if (BACKOFF.getOrDefault(id, 0L) > now) throw new IOException("Witness rate limited");
        }
        long left = deadline - System.nanoTime();
        if (left <= 0) throw new IOException("Witness timed out");
        var request = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofNanos(left))
                .header("Accept-Encoding", "identity").GET().build();
        HttpResponse<byte[]> response;
        try {
            response = Transport.HTTP.send(request, info -> info.statusCode() == 200
                    ? HttpResponse.BodyHandlers.limiting(HttpResponse.BodyHandlers.ofByteArray(), limit).apply(info)
                    : HttpResponse.BodySubscribers.replacing(new byte[0]));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted reading witness", e);
        }
        if (response.statusCode() == 429) {
            String retry = response.headers().firstValue("Retry-After").orElse("300");
            long until = retry.matches("[0-9]{1,9}") ? now + Long.parseLong(retry) : httpDate(retry);
            synchronized (CACHE) {
                BACKOFF.put(id, Math.max(now + 60, until < 0 ? now + 300 : until));
            }
        }
        var date = response.headers().firstValue("Memento-Datetime");
        if (response.statusCode() != 200 || !response.headers().firstValue("Content-Encoding").orElse("identity").equalsIgnoreCase("identity")
                || (at != null && date.isPresent() && httpDate(date.get()) != at)) {
            throw new IOException("Unusable witness response (HTTP " + response.statusCode() + ")");
        }
        return response.body();
    }

    private static List<Map.Entry<Long, String>> dates(String id, String target, byte[] index, long now) throws IOException {
        var stamps = new TreeMap<Long, String>(Comparator.reverseOrder());
        boolean ia = id.equals("ia");
        var rows = new ArrayList<JsonNode>();
        if (ia) {
            var list = JSON.readTree(index);
            if (list == null || !list.isArray() || (!list.isEmpty() &&
                    !list.get(0).equals(JSON.valueToTree(List.of("timestamp", "original", "statuscode", "digest"))))) {
                throw new IOException("Unexpected Wayback index");
            }
            for (int i = 1; i < list.size(); i++) {
                if (list.get(i).isArray() && list.get(i).size() == 4) rows.add(list.get(i));
            }
        } else {
            for (String line : new String(index, StandardCharsets.UTF_8).split("\n")) {
                if (!line.isBlank()) rows.add(JSON.readTree(line));
            }
        }
        for (var row : rows) {
            String stamp = (ia ? row.path(0) : row.path("timestamp")).textValue();
            Long at = date(stamp);
            if (at != null && at >= 0 && at <= now && target.equals((ia ? row.path(1) : row.path("url")).textValue())
                    && "200".equals((ia ? row.path(2) : row.path("status")).asText())) stamps.put(at, stamp);
        }
        return stamps.entrySet().stream().limit(8).toList();
    }

    private static Entry read(String id, String target, long now, Policy policy) {
        String key = id + ":" + target;
        if (policy.get == null) {
            synchronized (CACHE) {
                var hit = CACHE.get(key);
                if (hit != null && hit.expires > now) return hit;
            }
        }
        long deadline = System.nanoTime() + Duration.ofSeconds(8).toNanos();
        Get fetch = policy.get != null ? policy.get : (url, limit, at) -> get(id, url, limit, at, deadline);
        String url = URLEncoder.encode(target, StandardCharsets.UTF_8);
        boolean ia = id.equals("ia");
        String index = ia
                ? "https://web.archive.org/cdx/search/cdx?url=" + url + "&output=json&fl=timestamp,original,statuscode,digest&filter=statuscode:200"
                : "https://arquivo.pt/wayback/cdx?url=" + url + "&output=json&fields=timestamp,url,status,digest&filter==status:200";
        String replay = ia ? "https://web.archive.org/web/" : "https://arquivo.pt/noFrame/replay/";
        var captures = new ArrayList<Capture>();
        String note = "";
        try {
            for (var item : dates(id, target, fetch.fetch(index, 65536, null), now)) {
                String link = replay + item.getValue() + "id_/" + target;
                byte[] body = fetch.fetch(link, 256, item.getKey());
                if (body.length > 256) continue;
                String line = new String(body, StandardCharsets.US_ASCII);
                if (line.endsWith("\n")) line = line.substring(0, line.length() - 1);
                try {
                    Core.keyRecord(List.of(line));
                } catch (SdppDiscoveryException e) {
                    continue;
                }
                captures.add(new Capture(item.getKey(), line, link));
            }
        } catch (IOException | SdppDiscoveryException e) {
            note = "Capture unavailable: " + e.getClass().getSimpleName();
        }
        var entry = new Entry(now + (note.isEmpty() ? 86400 : 300), List.copyOf(captures), note);
        if (policy.get == null) {
            synchronized (CACHE) {
                if (CACHE.size() >= 256) CACHE.remove(CACHE.keySet().iterator().next());
                CACHE.put(key, entry);
            }
        }
        return entry;
    }

    static Assessment check(Record record, String key, Policy policy) {
        long now = Instant.now().getEpochSecond();
        String target = Sdpp.httpsKeyUrl(record.domain(), record.selector());
        var jobs = policy.ids.stream().map(id -> CompletableFuture.supplyAsync(() -> {
            if (id.equals("perma")) {
                var links = record.evidence().stream().filter(p -> p.getKey().equals("wit") && p.getValue().startsWith("perma:"))
                        .map(p -> "https://perma.cc/" + p.getValue().substring(6)).toList();
                return new Witness(id, List.of(), links, "Link only; no anonymous raw replay");
            }
            var entry = read(id, target, now, policy);
            var rows = entry.captures.stream().map(c -> new Observation(c.at, c.line.equals(key), c.url)).toList();
            return new Witness(id, rows, List.of(), rows.isEmpty() && entry.note.isEmpty() ? "No usable capture" : entry.note);
        })).toList();
        return assess(jobs.stream().map(CompletableFuture::join).toList(), now, policy);
    }
}
