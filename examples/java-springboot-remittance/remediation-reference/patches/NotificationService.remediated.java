package com.hkbank.remittance.service;

import java.util.Map;
import org.apache.commons.text.StringSubstitutor;
import org.springframework.stereotype.Service;

/**
 * Track C Minor-First Remediation (CVE-2022-42889, commons-text 1.9 -> 1.12.0).
 * Same-major minor bump disables dangerous default lookups; map-only StringSubstitutor hardens call site.
 */
@Service
public class NotificationService {

    public String render(String template, Map<String, String> variables) {
        if (template == null || template.isBlank()) {
            return "";
        }
        String resolved = template;
        if (variables != null) {
            for (Map.Entry<String, String> entry : variables.entrySet()) {
                resolved = resolved.replace("{{" + entry.getKey() + "}}", entry.getValue());
            }
        }
        StringSubstitutor safeSubstitutor = new StringSubstitutor(variables != null ? variables : Map.of());
        return safeSubstitutor.replace(resolved);
    }
}
