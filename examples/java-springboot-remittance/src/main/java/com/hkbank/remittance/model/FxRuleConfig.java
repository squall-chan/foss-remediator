package com.hkbank.remittance.model;

import java.math.BigDecimal;

public class FxRuleConfig {
    private String corridor;
    private BigDecimal fxRate;
    private BigDecimal feePercent;
    private BigDecimal minFeeHkd;

    public FxRuleConfig() {
    }

    public String getCorridor() {
        return corridor;
    }

    public void setCorridor(String corridor) {
        this.corridor = corridor;
    }

    public BigDecimal getFxRate() {
        return fxRate;
    }

    public void setFxRate(BigDecimal fxRate) {
        this.fxRate = fxRate;
    }

    public BigDecimal getFeePercent() {
        return feePercent;
    }

    public void setFeePercent(BigDecimal feePercent) {
        this.feePercent = feePercent;
    }

    public BigDecimal getMinFeeHkd() {
        return minFeeHkd;
    }

    public void setMinFeeHkd(BigDecimal minFeeHkd) {
        this.minFeeHkd = minFeeHkd;
    }
}
