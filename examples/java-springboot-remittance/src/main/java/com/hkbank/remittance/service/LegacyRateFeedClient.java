package com.hkbank.remittance.service;

import java.io.IOException;
import org.apache.commons.httpclient.HttpClient;
import org.apache.commons.httpclient.methods.GetMethod;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Legacy internal FX rate feed client using retired/EOL commons-httpclient:3.1.
 * Track E (CVE-2014-3577): Latest version of commons-httpclient IS 3.1 (no upstream fix exists).
 * Must generate a 5-option REMEDIATION_PLAN_PROPOSAL.md and pause for Architect/AppSec sign-off.
 */
@Service
public class LegacyRateFeedClient {

    private final String baseUrl;

    public LegacyRateFeedClient(@Value("${hkbank.rate-feed.base-url}") String baseUrl) {
        this.baseUrl = baseUrl;
    }

    public String fetchRawRateQuote(String currency) throws IOException {
        HttpClient client = new HttpClient();
        GetMethod method = new GetMethod(baseUrl + "/rates/" + currency);
        try {
            int status = client.executeMethod(method);
            if (status != 200) {
                throw new IOException("Rate feed returned HTTP " + status);
            }
            return method.getResponseBodyAsString();
        } finally {
            method.releaseConnection();
        }
    }
}
