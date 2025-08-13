package com.agentic.security;

import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;

public class OssIndexClient {
    private static final String OSS_INDEX_URL = "https://ossindex.sonatype.org/api/v3/component-report";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    public static String query(String packageUrl) throws Exception {
        HttpClient http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(20))
                .build();

        Map<String, Object> payload = Map.of("coordinates", List.of(packageUrl));
        String json = MAPPER.writeValueAsString(payload);

        HttpRequest req = HttpRequest.newBuilder(URI.create(OSS_INDEX_URL))
                .header("Content-Type", "application/json")
                .timeout(Duration.ofSeconds(60))
                .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                .build();

        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 300) {
            throw new RuntimeException("OSS Index error: HTTP " + resp.statusCode() + " — " + resp.body());
        }
        return resp.body();
    }
}
