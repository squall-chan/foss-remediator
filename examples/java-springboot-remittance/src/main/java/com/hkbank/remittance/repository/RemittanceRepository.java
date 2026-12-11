package com.hkbank.remittance.repository;

import com.hkbank.remittance.model.RemittanceOrder;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RemittanceRepository extends JpaRepository<RemittanceOrder, Long> {
    Optional<RemittanceOrder> findByRefId(String refId);
}
