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

    private ObservationsClient() {
    }

    static JsonArray fetchAll(CloseableHttpClient httpClient, Gson gson, String baseUrl, String orgId,
                              String authHeader, String apiKey, String requestBody) throws IOException {
        String url = baseUrl + "/organizations/" + orgId + "/observations";
        JsonArray all = new JsonArray();
        String cursor = null;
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
            if (!hasMore || next == null || next.isEmpty() || next.equals(cursor)) {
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
}
