package com.contrastsecurity.runtimeanalyst;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import org.apache.http.HttpResponse;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.entity.StringEntity;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.util.EntityUtils;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Fetches every page of the observations list.
 *
 * The observations endpoint returns a small fixed page (10 at the time of writing)
 * whatever pageSize asks for, plus a {@code cursor} and {@code hasMore}. The next page
 * is requested by sending the same body with {@code ?cursor=<cursor>} on the URL.
 * Reading only the first page silently drops everything older than the newest page.
 */
final class ObservationsClient {

    /** Upper bound on pages, so a server that never clears hasMore cannot loop forever. */
    static final int MAX_PAGES = 10_000;

    private static final Pattern UUID = Pattern.compile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");

    /**
     * When --app is an application ID, ask the API for that application only. Filtering a busy
     * org client-side means paging through every observation in it first, which can exceed
     * MAX_PAGES before the requested application's observations are reached. Names are still
     * matched client-side, since the API filters by ID.
     */
    static String withAppFilter(String requestBody, String appFilter) {
        if (appFilter == null || !UUID.matcher(appFilter).matches()) {
            return requestBody;
        }
        String body = requestBody.trim();
        if (!body.startsWith("{")) {
            return requestBody;
        }
        return "{\"applicationIds\": [\"" + appFilter + "\"], " + body.substring(1);
    }

    private ObservationsClient() {
    }

    static JsonArray fetchAll(CloseableHttpClient httpClient, Gson gson, String baseUrl, String orgId,
                              String authHeader, String apiKey, String requestBody) throws IOException {
        String url = baseUrl + "/organizations/" + orgId + "/observations";
        JsonArray all = new JsonArray();
        String cursor = null;
        Set<String> seenCursors = new HashSet<>();
        int pages = 0;

        while (true) {
            String pageUrl = cursor == null ? url : url + "?cursor=" + URLEncoder.encode(cursor, StandardCharsets.UTF_8);
            HttpPost post = new HttpPost(pageUrl);
            post.setHeader("Authorization", authHeader);
            post.setHeader("API-Key", apiKey);
            post.setHeader("Content-Type", "application/json");
            post.setHeader("Accept", "application/json");
            post.setEntity(new StringEntity(requestBody, StandardCharsets.UTF_8));

            HttpResponse response = httpClient.execute(post);
            int statusCode = response.getStatusLine().getStatusCode();
            String responseBody = EntityUtils.toString(response.getEntity());
            if (statusCode != 200) {
                throw new IOException("API returned status " + statusCode + ": " + responseBody);
            }

            JsonObject json = gson.fromJson(responseBody, JsonObject.class);
            if (json == null || !json.has("observations")) {
                throw new IOException("Invalid API response");
            }
            for (JsonElement e : json.getAsJsonArray("observations")) {
                all.add(e);
            }
            pages++;

            boolean hasMore = json.has("hasMore") && !json.get("hasMore").isJsonNull() && json.get("hasMore").getAsBoolean();
            String next = json.has("cursor") && !json.get("cursor").isJsonNull() ? json.get("cursor").getAsString() : null;
            if (!hasMore || next == null || next.isEmpty()) {
                break;
            }
            if (!seenCursors.add(next)) {
                System.out.println("  Warning: the API returned a cursor it had already returned; stopping to avoid a loop");
                break;
            }
            if (pages >= MAX_PAGES) {
                System.out.println("  Warning: stopped after " + MAX_PAGES + " pages of observations; results may be incomplete");
                break;
            }
            cursor = next;
            if (pages % 25 == 0) {
                System.out.print("  Fetched " + all.size() + " observations so far...\r");
            }
        }
        if (pages > 1) {
            System.out.println("  Fetched " + all.size() + " observations over " + pages + " pages");
        }
        return all;
    }

    /**
     * Distinct mode: every distinct value (algorithm) plus a bounded sample of observations for each,
     * without paging through duplicates.
     *
     * Phase 1 asks for one page excluding every value seen so far, until a page brings nothing new.
     * That takes about one call per distinct value, and a value seen once in 100,000 observations is
     * still found, because everything more common has been excluded by then.
     * Phase 2 asks for each crypto value on its own and keeps up to samplesPerValue observations.
     *
     * @param bodyTemplate request body with %s where the "values" JSON array goes and %b for excludeValues
     * @param initialExclusions values to leave out entirely (Runtime Analyst's PQC list)
     * @param isWanted which observations count as findings (others are excluded but not returned)
     */
    static JsonArray fetchDistinct(CloseableHttpClient httpClient, Gson gson, String baseUrl, String orgId,
                                   String authHeader, String apiKey, String bodyTemplate, String appFilter,
                                   List<String> initialExclusions, java.util.function.Predicate<JsonObject> isWanted,
                                   int samplesPerValue) throws IOException {
        Set<String> excluded = new LinkedHashSet<>(initialExclusions);
        List<String> found = new ArrayList<>();
        int calls = 0;
        System.out.println("  Distinct mode: finding every distinct algorithm");
        while (calls < 1000) {
            JsonObject page = fetchPage(httpClient, gson, baseUrl, orgId, authHeader, apiKey,
                    withAppFilter(String.format(bodyTemplate, toJsonArray(excluded), true), appFilter), null);
            calls++;
            boolean anyNew = false;
            for (JsonElement e : page.getAsJsonArray("observations")) {
                JsonObject o = e.getAsJsonObject();
                String v = o.has("attackValue") && !o.get("attackValue").isJsonNull() ? o.get("attackValue").getAsString() : null;
                if (v == null || !excluded.add(v)) {
                    continue;
                }
                anyNew = true;
                if (isWanted.test(o)) {
                    found.add(v);
                }
            }
            if (!anyNew) {
                break;
            }
        }
        System.out.println("  Found " + found.size() + " distinct algorithms in " + calls + " calls: " + String.join(", ", found));

        JsonArray all = new JsonArray();
        for (String value : found) {
            String body = withAppFilter(String.format(bodyTemplate, toJsonArray(List.of(value)), false), appFilter);
            String cursor = null;
            Set<String> seenCursors = new HashSet<>();
            int kept = 0;
            while (kept < samplesPerValue) {
                JsonObject page = fetchPage(httpClient, gson, baseUrl, orgId, authHeader, apiKey, body, cursor);
                for (JsonElement e : page.getAsJsonArray("observations")) {
                    if (kept < samplesPerValue && isWanted.test(e.getAsJsonObject())) {
                        all.add(e);
                        kept++;
                    }
                }
                boolean hasMore = page.has("hasMore") && !page.get("hasMore").isJsonNull() && page.get("hasMore").getAsBoolean();
                String next = page.has("cursor") && !page.get("cursor").isJsonNull() ? page.get("cursor").getAsString() : null;
                if (!hasMore || next == null || next.isEmpty() || !seenCursors.add(next)) {
                    break;
                }
                cursor = next;
            }
        }
        System.out.println("  Sampled " + all.size() + " observations (up to " + samplesPerValue + " per algorithm). "
                + "Usage counts in this CBOM count the sample, not all traffic.");
        return all;
    }

    private static JsonObject fetchPage(CloseableHttpClient httpClient, Gson gson, String baseUrl, String orgId,
                                        String authHeader, String apiKey, String requestBody, String cursor) throws IOException {
        String url = baseUrl + "/organizations/" + orgId + "/observations";
        String pageUrl = cursor == null ? url : url + "?cursor=" + URLEncoder.encode(cursor, StandardCharsets.UTF_8);
        HttpPost post = new HttpPost(pageUrl);
        post.setHeader("Authorization", authHeader);
        post.setHeader("API-Key", apiKey);
        post.setHeader("Content-Type", "application/json");
        post.setHeader("Accept", "application/json");
        post.setEntity(new StringEntity(requestBody, StandardCharsets.UTF_8));
        HttpResponse response = httpClient.execute(post);
        int statusCode = response.getStatusLine().getStatusCode();
        String responseBody = EntityUtils.toString(response.getEntity());
        if (statusCode != 200) {
            throw new IOException("API returned status " + statusCode + ": " + responseBody);
        }
        JsonObject json = new Gson().fromJson(responseBody, JsonObject.class);
        if (json == null || !json.has("observations")) {
            throw new IOException("Invalid API response");
        }
        return json;
    }

    private static String toJsonArray(java.util.Collection<String> values) {
        JsonArray a = new JsonArray();
        values.forEach(a::add);
        return a.toString();
    }
}
