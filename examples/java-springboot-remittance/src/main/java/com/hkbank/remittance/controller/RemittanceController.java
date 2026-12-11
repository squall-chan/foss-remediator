package com.hkbank.remittance.controller;

import com.hkbank.remittance.model.FxRuleConfig;
import com.hkbank.remittance.model.RemittanceOrder;
import com.hkbank.remittance.repository.RemittanceRepository;
import com.hkbank.remittance.service.AttachmentService;
import com.hkbank.remittance.service.FxRuleService;
import com.hkbank.remittance.service.NotificationService;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Classic naive-MVC fat controller mixing request parsing, business calculation,
 * direct JPA persistence, and FOSS library orchestration.
 */
@RestController
@RequestMapping("/api/v1")
public class RemittanceController {

    private final FxRuleService fxRuleService;
    private final NotificationService notificationService;
    private final AttachmentService attachmentService;
    private final RemittanceRepository remittanceRepository;

    public RemittanceController(
            FxRuleService fxRuleService,
            NotificationService notificationService,
            AttachmentService attachmentService,
            RemittanceRepository remittanceRepository) {
        this.fxRuleService = fxRuleService;
        this.notificationService = notificationService;
        this.attachmentService = attachmentService;
        this.remittanceRepository = remittanceRepository;
    }

    @PostMapping("/remittances/quote")
    public Map<String, Object> quote(@RequestBody Map<String, Object> req) {
        String customerName = String.valueOf(req.getOrDefault("customerName", "Valued Client"));
        String targetCurrency = String.valueOf(req.getOrDefault("targetCurrency", "USD")).toUpperCase();
        BigDecimal amountHkd = new BigDecimal(String.valueOf(req.get("amountHkd")));
        String customRuleYaml = req.get("customRuleYaml") != null ? String.valueOf(req.get("customRuleYaml")) : null;
        String template = String.valueOf(
                req.getOrDefault(
                        "notificationTemplate",
                        "Dear {{customerName}}, quote for {{amountHkd}} HKD -> {{netTarget}} {{currency}} (fee {{feeHkd}} HKD)."
                )
        );

        FxRuleConfig rule = (customRuleYaml != null && !customRuleYaml.isBlank())
                ? fxRuleService.parseRule(customRuleYaml)
                : fxRuleService.loadDefaultCorridor(targetCurrency);

        BigDecimal feeHkd = fxRuleService.calculateFeeHkd(amountHkd, rule);
        BigDecimal netTarget = fxRuleService.calculateNetTarget(amountHkd, feeHkd, rule);
        String preview = notificationService.render(template, Map.of(
                "customerName", customerName,
                "amountHkd", amountHkd.toPlainString(),
                "feeHkd", feeHkd.toPlainString(),
                "netTarget", netTarget.toPlainString(),
                "currency", targetCurrency
        ));

        Map<String, Object> res = new LinkedHashMap<>();
        res.put("corridor", rule.getCorridor());
        res.put("targetCurrency", targetCurrency);
        res.put("amountHkd", amountHkd);
        res.put("feeHkd", feeHkd);
        res.put("netTargetAmount", netTarget);
        res.put("notificationPreview", preview);
        return res;
    }

    @PostMapping("/remittances")
    public ResponseEntity<Map<String, Object>> create(@RequestBody Map<String, Object> req) {
        String customerName = String.valueOf(req.getOrDefault("customerName", "Valued Client"));
        String targetCurrency = String.valueOf(req.getOrDefault("targetCurrency", "USD")).toUpperCase();
        BigDecimal amountHkd = new BigDecimal(String.valueOf(req.get("amountHkd")));
        long attachmentBytes = Long.parseLong(String.valueOf(req.getOrDefault("attachmentBytes", "2048")));

        FxRuleConfig rule = fxRuleService.loadDefaultCorridor(targetCurrency);
        BigDecimal feeHkd = fxRuleService.calculateFeeHkd(amountHkd, rule);
        BigDecimal netTarget = fxRuleService.calculateNetTarget(amountHkd, feeHkd, rule);

        String refId = "REM-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase();
        String notification = notificationService.render(
                "Confirmed remittance {{refId}} for {{customerName}}: {{netTarget}} {{currency}}.",
                Map.of(
                        "refId", refId,
                        "customerName", customerName,
                        "netTarget", netTarget.toPlainString(),
                        "currency", targetCurrency
                )
        );

        RemittanceOrder order = new RemittanceOrder();
        order.setRefId(refId);
        order.setCustomerName(customerName);
        order.setTargetCurrency(targetCurrency);
        order.setAmountHkd(amountHkd);
        order.setFeeHkd(feeHkd);
        order.setNetTargetAmount(netTarget);
        order.setAttachmentBytes(attachmentBytes);
        order.setNotificationText(notification);
        order.setCreatedAt(Instant.now());
        remittanceRepository.save(order);

        Map<String, Object> res = new LinkedHashMap<>();
        res.put("id", order.getId());
        res.put("refId", order.getRefId());
        res.put("corridor", rule.getCorridor());
        res.put("feeHkd", order.getFeeHkd());
        res.put("netTargetAmount", order.getNetTargetAmount());
        res.put("attachmentSizeDisplay", attachmentService.formatAttachmentSize(order.getAttachmentBytes()));
        res.put("notificationText", order.getNotificationText());
        res.put("createdAt", order.getCreatedAt().toString());
        return ResponseEntity.status(HttpStatus.CREATED).body(res);
    }

    @GetMapping("/remittances/{refId}")
    public ResponseEntity<Map<String, Object>> getByRef(@PathVariable String refId) {
        return remittanceRepository.findByRefId(refId)
                .map(order -> {
                    Map<String, Object> res = new LinkedHashMap<>();
                    res.put("id", order.getId());
                    res.put("refId", order.getRefId());
                    res.put("customerName", order.getCustomerName());
                    res.put("targetCurrency", order.getTargetCurrency());
                    res.put("amountHkd", order.getAmountHkd());
                    res.put("feeHkd", order.getFeeHkd());
                    res.put("netTargetAmount", order.getNetTargetAmount());
                    res.put("attachmentSizeDisplay", attachmentService.formatAttachmentSize(order.getAttachmentBytes()));
                    res.put("createdAt", order.getCreatedAt().toString());
                    return ResponseEntity.ok(res);
                })
                .orElseGet(() -> ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(Map.of("error", "Remittance not found: " + refId)));
    }

    @PostMapping("/fx-rules/parse")
    public Map<String, Object> parseRule(@RequestBody Map<String, String> req) {
        FxRuleConfig cfg = fxRuleService.parseRule(req.get("yaml"));
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("corridor", cfg.getCorridor());
        res.put("fxRate", cfg.getFxRate());
        res.put("feePercent", cfg.getFeePercent());
        res.put("minFeeHkd", cfg.getMinFeeHkd());
        return res;
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, String>> handleBadRequest(IllegalArgumentException ex) {
        return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage()));
    }
}
