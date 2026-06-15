package com.mb.fhir_security_layer_integration.fhir;

import ca.uhn.fhir.rest.annotation.IdParam;
import ca.uhn.fhir.rest.annotation.OptionalParam;
import ca.uhn.fhir.rest.annotation.Read;
import ca.uhn.fhir.rest.annotation.Search;
import ca.uhn.fhir.rest.param.StringParam;
import ca.uhn.fhir.rest.server.IResourceProvider;
import ca.uhn.fhir.rest.server.exceptions.ResourceNotFoundException;
import com.mb.fhir_security_layer_integration.domain.PatientRecord;
import com.mb.fhir_security_layer_integration.repository.InMemoryPatientRepository;
import org.hl7.fhir.instance.model.api.IBaseResource;
import org.hl7.fhir.r4.model.DateType;
import org.hl7.fhir.r4.model.Enumerations;
import org.hl7.fhir.r4.model.IdType;
import org.hl7.fhir.r4.model.Patient;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * HAPI FHIR {@link IResourceProvider} for {@code Patient}, backed by the in-memory repository. It
 * deliberately contains <em>no</em> security logic — authorization is enforced transparently by the
 * {@code HapiFhirAuthorizationInterceptor} registered on the {@code RestfulServer}, exactly as it
 * would be for Epic/Cerner-backed providers.
 */
@Component
public class InMemoryPatientResourceProvider implements IResourceProvider {

    private final InMemoryPatientRepository repository;

    public InMemoryPatientResourceProvider(InMemoryPatientRepository repository) {
        this.repository = repository;
    }

    @Override
    public Class<? extends IBaseResource> getResourceType() {
        return Patient.class;
    }

    @Read
    public Patient read(@IdParam IdType theId) {
        return repository.findById(theId.getIdPart())
                .map(this::toFhir)
                .orElseThrow(() -> new ResourceNotFoundException(theId));
    }

    @Search
    public List<Patient> search(@OptionalParam(name = Patient.SP_FAMILY) StringParam family) {
        List<PatientRecord> records = (family == null)
                ? List.copyOf(repository.findAll())
                : repository.findByFamily(family.getValue());
        return records.stream().map(this::toFhir).toList();
    }

    private Patient toFhir(PatientRecord record) {
        Patient patient = new Patient();
        patient.setId(record.id());
        patient.addName().setFamily(record.family()).addGiven(record.given());
        patient.setBirthDateElement(new DateType(record.birthDate()));
        if (record.gender() != null) {
            patient.setGender(Enumerations.AdministrativeGender.fromCode(record.gender()));
        }
        // Owning organization carried as an identifier so it is visible in the FHIR representation.
        patient.addIdentifier().setSystem("urn:fhir-security:organization").setValue(record.organization());
        return patient;
    }
}
