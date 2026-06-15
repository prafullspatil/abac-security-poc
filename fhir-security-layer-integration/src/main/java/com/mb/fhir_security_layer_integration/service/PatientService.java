package com.mb.fhir_security_layer_integration.service;

import com.mb.fhir_security_layer_integration.domain.PatientRecord;
import com.mb.fhir_security_layer_integration.repository.InMemoryPatientRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

/**
 * Plain data-access service. Authorization is enforced by {@code @FhirAccess} on the controllers that
 * call it — but note the same annotation can be placed directly on service methods (the AOP aspect
 * applies to any Spring bean), which is the recommended pattern when multiple entry points share a
 * service.
 */
@Service
public class PatientService {

    private final InMemoryPatientRepository repository;

    public PatientService(InMemoryPatientRepository repository) {
        this.repository = repository;
    }

    public PatientRecord require(String id) {
        return repository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Patient/" + id + " not found"));
    }

    public List<PatientRecord> search(String family) {
        return repository.findByFamily(family);
    }
}
