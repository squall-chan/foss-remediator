package com.hkbank.remittance;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Black-box Golden Master Characterization Test Suite (Phase 2 Behavior Lock).
 * Protects all HTTP + H2 DB boundaries without refactoring the naive-MVC internals.
 */
@SpringBootTest
@AutoConfigureMockMvc
class RemittanceGoldenMasterTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void captureAndAssertAllBoundaryScenarios() throws Exception {
        List<Map<String, Object>> captures = new ArrayList<>();

        // 1. Quote HKD -> USD (default SnakeYAML corridor + Commons Text notification)
        captures.add(recordPost(
                "quote-hkd-to-usd-default",
                "/api/v1/remittances/quote",
                Map.of("customerName", "Alice Chan", "targetCurrency", "USD", "amountHkd", 10000),
                200
        ));

        // 2. Quote HKD -> CNY hitting minFeeHkd floor
        captures.add(recordPost(
                "quote-hkd-to-cny-min-fee",
                "/api/v1/remittances/quote",
                Map.of("customerName", "Bob Wong", "targetCurrency", "CNY", "amountHkd", 5000),
                200
        ));

        // 3. Direct FX rule YAML parsing (Track D supplemented edge-case coverage)
        captures.add(recordPost(
                "parse-custom-fx-rule-yaml",
                "/api/v1/fx-rules/parse",
                Map.of("yaml", "corridor: HKD-SGD\nfxRate: 0.1725\nfeePercent: 0.0040\nminFeeHkd: 40.00\n"),
                200
        ));

        // 4. Invalid blank YAML returns deterministic HTTP 400
        captures.add(recordPost(
                "parse-invalid-blank-yaml-returns-400",
                "/api/v1/fx-rules/parse",
                Map.of("yaml", "   "),
                400
        ));

        // 5. Create remittance (H2 JPA persistence + AttachmentService Commons IO FileUtils) and fetch by refId
        Map<String, Object> createdCapture = recordPost(
                "create-remittance-gbp",
                "/api/v1/remittances",
                Map.of("customerName", "Carol Lam", "targetCurrency", "GBP", "amountHkd", 20000, "attachmentBytes", 4096),
                201
        );
        captures.add(createdCapture);

        @SuppressWarnings("unchecked")
        Map<String, Object> createdBody = (Map<String, Object>) createdCapture.get("body");
        String refId = String.valueOf(createdBody.get("refId"));
        assertNotNull(refId);

        MvcResult getRes = mockMvc.perform(get("/api/v1/remittances/" + refId)).andReturn();
        assertEquals(200, getRes.getResponse().getStatus());
        Map<String, Object> getCapture = new LinkedHashMap<>();
        getCapture.put("scenario", "get-remittance-by-ref");
        getCapture.put("status", getRes.getResponse().getStatus());
        getCapture.put("body", objectMapper.readValue(getRes.getResponse().getContentAsString(), Map.class));
        captures.add(getCapture);

        // Normalize refId inside notificationText so Golden Master comparison is 100% deterministic
        String rawText = String.valueOf(createdBody.get("notificationText"));
        createdBody.put("notificationText", rawText.replace(refId, "<REF_ID>"));

        String outFile = System.getProperty(
                "foss.golden.out",
                ".foss-remediator/golden-master/capture.json"
        );
        Path outPath = Path.of(outFile);
        if (outPath.getParent() != null) {
            Files.createDirectories(outPath.getParent());
        }
        ObjectMapper pretty = objectMapper.copy().enable(SerializationFeature.INDENT_OUTPUT);
        Files.writeString(outPath, pretty.writeValueAsString(captures));
    }

    private Map<String, Object> recordPost(String scenario, String uri, Object payload, int expectedStatus) throws Exception {
        MvcResult result = mockMvc.perform(
                        post(uri)
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(payload)))
                .andReturn();
        assertEquals(expectedStatus, result.getResponse().getStatus(), "Unexpected status for " + scenario);
        Map<String, Object> rec = new LinkedHashMap<>();
        rec.put("scenario", scenario);
        rec.put("status", result.getResponse().getStatus());
        rec.put("body", objectMapper.readValue(result.getResponse().getContentAsString(), Map.class));
        return rec;
    }
}
