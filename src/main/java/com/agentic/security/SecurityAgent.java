package com.agentic.security;

import org.json.JSONArray;
import org.json.JSONObject;

import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.DocumentBuilder;
import org.w3c.dom.*;

import java.io.File;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;
import java.util.Scanner;

public class SecurityAgent {

    private static final String OSS_INDEX_URL = "https://ossindex.sonatype.org/api/v3/component-report";

    public static void main(String[] args) {
        try {
            // 1. Parse pom.xml to get dependencies
            List<String> coordinates = parsePomForDependencies("pom.xml");

            System.out.println("🔍 Found " + coordinates.size() + " dependencies in pom.xml");

            // 2. Build JSON request for OSS Index
            JSONObject requestBody = new JSONObject();
            requestBody.put("coordinates", coordinates);

            // 3. Send request
            HttpURLConnection conn = (HttpURLConnection) new URL(OSS_INDEX_URL).openConnection();
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setDoOutput(true);
            conn.getOutputStream().write(requestBody.toString().getBytes());

            // 4. Read response
            Scanner scanner = new Scanner(conn.getInputStream());
            StringBuilder responseStr = new StringBuilder();
            while (scanner.hasNext()) {
                responseStr.append(scanner.nextLine());
            }
            scanner.close();

            // 5. Parse response
            JSONArray response = new JSONArray(responseStr.toString());
            boolean hasHighSeverity = false;

            for (int i = 0; i < response.length(); i++) {
                JSONObject component = response.getJSONObject(i);
                String pkg = component.getString("coordinates");
                System.out.println("\n🔍 " + pkg);

                JSONArray vulnerabilities = component.optJSONArray("vulnerabilities");
                if (vulnerabilities == null)
                    continue;

                for (int j = 0; j < vulnerabilities.length(); j++) {
                    JSONObject vuln = vulnerabilities.getJSONObject(j);
                    String severity = vuln.optString("cvssScore", "0");
                    String cve = vuln.optString("id", "N/A");
                    String title = vuln.optString("title", "");
                    String moreInfo = vuln.optString("reference", "https://nvd.nist.gov");

                    double score = Double.parseDouble(severity);

                    System.out.println(" [" + (score >= 9 ? "CRITICAL" : score >= 7 ? "HIGH" : "MEDIUM") + "] " +
                            cve + " — " + title);
                    System.out.println("   CVSS Score: " + severity);
                    System.out.println("   More info: " + moreInfo);

                    if (score >= 7) {
                        hasHighSeverity = true;
                    }
                }
            }

            // 6. Fail build if high severity found
            if (hasHighSeverity) {
                System.out.println("\n❌ Build failed: vulnerabilities of severity >= HIGH found.");
                System.exit(1);
            } else {
                System.out.println("\n✅ No high severity vulnerabilities found.");
            }

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private static List<String> parsePomForDependencies(String pomFilePath) {
        List<String> coordinates = new ArrayList<>();
        try {
            File file = new File(pomFilePath);
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            DocumentBuilder db = dbf.newDocumentBuilder();
            Document doc = db.parse(file);
            doc.getDocumentElement().normalize();

            NodeList deps = doc.getElementsByTagName("dependency");

            for (int i = 0; i < deps.getLength(); i++) {
                Node node = deps.item(i);
                if (node.getNodeType() == Node.ELEMENT_NODE) {
                    Element dep = (Element) node;
                    String groupId = dep.getElementsByTagName("groupId").item(0).getTextContent();
                    String artifactId = dep.getElementsByTagName("artifactId").item(0).getTextContent();
                    String version = dep.getElementsByTagName("version").item(0).getTextContent();

                    coordinates.add("pkg:maven/" + groupId + "/" + artifactId + "@" + version);
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
        return coordinates;
    }
}
