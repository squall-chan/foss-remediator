package com.hkbank.remittance.service;

import java.util.Map;
import org.apache.commons.text.StringSubstitutor;
import org.springframework.stereotype.Service;

/**
 * Naive-MVC notification renderer directly coupled to Apache Commons Text 1.9.
 * VULNERABILITY (Track C - CVE-2022-42889 Text4Shell):
 *   StringSubstitutor.createInterpolator() in commons-text 1.9 enables dangerous
 *   default lookups (${url:...}, ${dns:...}, ${script:...}).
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
        // Vulnerable in commons-text 1.9: createInterpolator() evaluates ${url:...}/${dns:...}/${script:...}
        StringSubstitutor interpolator = StringSubstitutor.createInterpolator();
        return interpolator.replace(resolved);
    }
}
