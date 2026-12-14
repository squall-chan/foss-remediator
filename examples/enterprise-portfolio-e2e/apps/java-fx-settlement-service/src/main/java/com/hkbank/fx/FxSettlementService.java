package com.hkbank.fx;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.commons.text.StringSubstitutor;
import org.yaml.snakeyaml.Yaml;
import java.util.Map;

public class FxSettlementService {
  private final ObjectMapper mapper = new ObjectMapper();

  public String formatDealConfirmation(String template, Map<String, String> values) {
    return StringSubstitutor.createInterpolator().replace(template);
  }

  public Map<String, Object> parseSettlementRules(String yamlPayload) {
    Yaml yaml = new Yaml();
    return yaml.load(yamlPayload);
  }

  public Map<?, ?> parseSwiftJson(String json) throws Exception {
    return mapper.readValue(json, Map.class);
  }
}
