package com.mb.fhir_security_layer_integration.repository;

import com.mb.fhir_security_layer_integration.domain.PatientRecord;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * In-memory patient store seeded with records that exercise the authorization scenarios:
 * <ul>
 *   <li><b>Patient/100</b> — hospital-a, assigned to clinician 123 (the demo CLINICIAN).</li>
 *   <li><b>Patient/101</b> — hospital-a, assigned to a <em>different</em> clinician (456).</li>
 *   <li><b>Patient/200</b> — hospital-b (a different tenant), assigned to clinician 999.</li>
 * </ul>
 */
@Repository
public class InMemoryPatientRepository {

    private final Map<String, PatientRecord> patients = new LinkedHashMap<>();

    public InMemoryPatientRepository() {
        save(new PatientRecord("100", "Anderson", "Alice", "1980-05-12", "female",
                "hospital-a", "123", "111-22-3333", "Essential hypertension", "555-0100"));
        save(new PatientRecord("101", "Carter", "Carol", "1990-01-02", "female",
                "hospital-a", "456", "222-33-4444", "Type 2 diabetes", "555-0101"));
        save(new PatientRecord("200", "Brown", "Bob", "1975-09-30", "male",
                "hospital-b", "999", "333-44-5555", "Asthma", "555-0200"));
    }

    private void save(PatientRecord record) {
        patients.put(record.id(), record);
    }

    public Optional<PatientRecord> findById(String id) {
        return Optional.ofNullable(patients.get(id));
    }

    public Collection<PatientRecord> findAll() {
        return patients.values();
    }

    public List<PatientRecord> findByFamily(String family) {
        if (family == null || family.isBlank()) {
            return List.copyOf(patients.values());
        }
        return patients.values().stream()
                .filter(p -> p.family().equalsIgnoreCase(family))
                .toList();
    }
}
