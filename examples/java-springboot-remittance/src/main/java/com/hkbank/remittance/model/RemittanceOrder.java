package com.hkbank.remittance.model;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.math.BigDecimal;
import java.time.Instant;

@Entity
@Table(name = "remittance_orders")
public class RemittanceOrder {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String refId;
    private String customerName;
    private String targetCurrency;
    private BigDecimal amountHkd;
    private BigDecimal feeHkd;
    private BigDecimal netTargetAmount;
    private long attachmentBytes;
    private String notificationText;
    private Instant createdAt;

    public RemittanceOrder() {
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }

    public String getRefId() { return refId; }
    public void setRefId(String refId) { this.refId = refId; }

    public String getCustomerName() { return customerName; }
    public void setCustomerName(String customerName) { this.customerName = customerName; }

    public String getTargetCurrency() { return targetCurrency; }
    public void setTargetCurrency(String targetCurrency) { this.targetCurrency = targetCurrency; }

    public BigDecimal getAmountHkd() { return amountHkd; }
    public void setAmountHkd(BigDecimal amountHkd) { this.amountHkd = amountHkd; }

    public BigDecimal getFeeHkd() { return feeHkd; }
    public void setFeeHkd(BigDecimal feeHkd) { this.feeHkd = feeHkd; }

    public BigDecimal getNetTargetAmount() { return netTargetAmount; }
    public void setNetTargetAmount(BigDecimal netTargetAmount) { this.netTargetAmount = netTargetAmount; }

    public long getAttachmentBytes() { return attachmentBytes; }
    public void setAttachmentBytes(long attachmentBytes) { this.attachmentBytes = attachmentBytes; }

    public String getNotificationText() { return notificationText; }
    public void setNotificationText(String notificationText) { this.notificationText = notificationText; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
