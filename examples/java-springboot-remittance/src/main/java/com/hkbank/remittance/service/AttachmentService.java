package com.hkbank.remittance.service;

import org.apache.commons.io.FileUtils;
import org.springframework.stereotype.Service;

/**
 * Uses commons-io:2.6 ONLY for FileUtils.byteCountToDisplaySize().
 * Track A (CVE-2021-29425): Vulnerable FilenameUtils.normalize() is NEVER called anywhere in this app.
 */
@Service
public class AttachmentService {

    public String formatAttachmentSize(long bytes) {
        if (bytes < 0) {
            throw new IllegalArgumentException("Attachment size must be non-negative");
        }
        return FileUtils.byteCountToDisplaySize(bytes);
    }
}
