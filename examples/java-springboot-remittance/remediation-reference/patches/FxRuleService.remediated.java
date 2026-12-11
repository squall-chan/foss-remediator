package com.hkbank.remittance.service;

import com.hkbank.remittance.model.FxRuleConfig;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.Map;
import org.springframework.stereotype.Service;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.Constructor;

/**
 * Track D Surgical Remediation (CVE-2022-1471, SnakeYAML 1.33 -> 2.2).
 * Minimal 4-line call-site adaptation using LoaderOptions + strict TagInspector allow-list.
 * Zero MVC refactoring!
 */
@Service
public class FxRuleService {

    private static final Map<String, String> DEFAULT_CORRIDOR_YAML = Map.of(
            "USD", "corridor: HKD-USD\nfxRate: 0.1280\nfeePercent: 0.0050\nminFeeHkd: 45.00\n",
            "CNY", "corridor: HKD-CNY\nfxRate: 0.9250\nfeePercent: 0.0030\nminFeeHkd: 30.00\n",
            "GBP", "corridor: HKD-GBP\nfxRate: 0.1010\nfeePercent: 0.0060\nminFeeHkd: 60.00\n"
    );

    public FxRuleConfig parseRule(String yamlContent) {
        if (yamlContent == null || yamlContent.isBlank()) {
            throw new IllegalArgumentException("YAML rule payload must not be blank");
        }
        // Minimal-impact SnakeYAML 2.2 fix: strict LoaderOptions + explicit TagInspector allow-list
        LoaderOptions loaderOptions = new LoaderOptions();
        loaderOptions.setTagInspector(tag -> tag.getClassName().equals(FxRuleConfig.class.getName()));
        Yaml yaml = new Yaml(new Constructor(FxRuleConfig.class, loaderOptions));
        FxRuleConfig config = yaml.load(yamlContent);
        if (config == null || config.getCorridor() == null || config.getFxRate() == null) {
            throw new IllegalArgumentException("Invalid FX rule YAML: corridor and fxRate are required");
        }
        return config;
    }

    public FxRuleConfig loadDefaultCorridor(String targetCurrency) {
        String key = targetCurrency == null ? "USD" : targetCurrency.trim().toUpperCase();
        String yaml = DEFAULT_CORRIDOR_YAML.get(key);
        if (yaml == null) {
            throw new IllegalArgumentException("Unsupported currency corridor: " + key);
        }
        return parseRule(yaml);
    }

    public BigDecimal calculateFeeHkd(BigDecimal amountHkd, FxRuleConfig rule) {
        BigDecimal pctFee = amountHkd.multiply(rule.getFeePercent()).setScale(2, RoundingMode.HALF_UP);
        return pctFee.max(rule.getMinFeeHkd()).setScale(2, RoundingMode.HALF_UP);
    }

    public BigDecimal calculateNetTarget(BigDecimal amountHkd, BigDecimal feeHkd, FxRuleConfig rule) {
        BigDecimal principal = amountHkd.subtract(feeHkd).max(BigDecimal.ZERO);
        return principal.multiply(rule.getFxRate()).setScale(2, RoundingMode.HALF_UP);
    }
}
