# FHIR Security Layer - Postman Collection

This folder contains the complete Postman collection and environment for testing all APIs.

## Files

| File | Description |
|------|-------------|
| `FHIR-Security-Layer.postman_collection.json` | Complete API collection with 50+ requests |
| `FHIR-Security-Layer.postman_environment.json` | Environment variables for local testing |

## Import Instructions

1. Open Postman
2. Click **Import** button (or Ctrl+O / Cmd+O)
3. Drag and drop both JSON files, or use **Upload Files**
4. Select the environment: Click the environment dropdown (top right) and select **FHIR Security Layer - Local**

## Quick Start

### 1. Start the Application

```bash
cd fhir-security-layer-integration
mvn spring-boot:run
```

### 2. Run Token Generation

1. Expand **2. Generate All Tokens** folder
2. Click **Run folder** (or run each request individually)
3. Tokens are automatically saved to environment variables

### 3. Run Tests

Run any folder or individual requests. Each request has:
- Pre-configured headers with token variables
- Test scripts that validate responses
- Example responses for reference

## Collection Structure

```
FHIR Security Layer API
├── 1. Health & Info
│   ├── Health Check
│   └── Application Info
├── 2. Generate All Tokens
│   ├── Generate CLINICIAN Token
│   ├── Generate DELEGATE Token
│   ├── Generate OPERATIONS Token
│   ├── Generate ADMIN Token
│   ├── Generate SUPER_ADMIN Token
│   └── Generate STATE_BOARD Token
├── 3. Patient API - CLINICIAN
│   ├── Get Assigned Patient (200 FULL)
│   ├── Get Non-Assigned Patient (403)
│   ├── Get Cross-Org Patient (403)
│   ├── Search Patients
│   ├── Search by Family Name
│   ├── Update Assigned Patient (200)
│   ├── Update Non-Assigned Patient (403)
│   └── Delete Patient (403)
├── 4. Patient API - DELEGATE
│   ├── Get Patient (200 LIMITED)
│   ├── Search Patients (LIMITED View)
│   ├── Cross-Org Patient (403)
│   └── Update Patient (403)
├── 5. Patient API - OPERATIONS
│   ├── Get Patient (403)
│   └── Search Patients (403)
├── 6. Patient API - ADMIN
│   ├── Get Patient (200 FULL)
│   ├── Update Patient (200)
│   └── Delete Patient (204)
├── 7. Patient API - SUPER_ADMIN
│   ├── Get Cross-Org Patient (200)
│   └── Delete Any Patient (204)
├── 8. Admin API
│   ├── OPERATIONS - Get Users (200)
│   ├── CLINICIAN - Get Users (403)
│   └── Access Summary Report (200)
├── 9. FHIR API
│   ├── CLINICIAN - Read FHIR Patient (200)
│   ├── CLINICIAN - Read Non-Assigned (403)
│   ├── DELEGATE - Read FHIR Patient (200)
│   ├── OPERATIONS - Read FHIR Patient (403)
│   ├── CLINICIAN - Search FHIR Patients (200)
│   ├── Search by Family Name
│   └── SUPER_ADMIN - Cross-Org FHIR (200)
├── 10. Authentication Tests
│   ├── No Token - REST API (401)
│   ├── No Token - FHIR API (401)
│   └── Invalid Token (401)
└── 11. Error Handling
    ├── Patient Not Found (404)
    └── FHIR Resource Not Found (404)
```

## Test Users

| User ID | Role | Organization | Permissions | Access Level |
|---------|------|--------------|-------------|--------------|
| 123 | CLINICIAN | hospital-a | PATIENT_READ, PATIENT_UPDATE | Full view, assigned patients only |
| 456 | DELEGATE | hospital-a | PATIENT_READ_LIMITED | Limited view (no SSN, diagnosis) |
| 777 | OPERATIONS | hospital-a | ADMIN_ACCESS | Admin APIs only, no patient access |
| 888 | ADMIN | hospital-a | PATIENT_READ, PATIENT_UPDATE, PATIENT_DELETE, ADMIN_ACCESS | Full access |
| 999 | SUPER_ADMIN | global | All + Policy Override | Cross-org access |
| 900 | STATE_BOARD | state-board | REGULATORY_READ | State-specific access |

## Test Data

| Patient ID | Name | Organization | Assigned To | Notes |
|------------|------|--------------|-------------|-------|
| 100 | Alice Anderson | hospital-a | Clinician 123 | SSN: 111-22-3333 |
| 101 | Carol Carter | hospital-a | Clinician 456 | SSN: 222-33-4444 |
| 200 | Bob Brown | hospital-b | Clinician 999 | Cross-org test |

## Expected Behaviors

### RBAC (Role-Based Access Control)
- Each role grants specific permissions
- Permissions control API access

### ABAC (Attribute-Based Access Control)
- **SameOrganizationRule**: Users can only access their organization's data
- **AssignedClinicianRule**: CLINICIANs can only access assigned patients

### View Obligations
- **FULL View**: All fields visible (SSN, diagnosis, phone)
- **LIMITED View**: Sensitive fields null (for DELEGATE role)

### SUPER_ADMIN Override
- Bypasses ABAC rules
- Can access any organization
- All actions still audited

## Running Collection Tests

### Run All Tests
1. Click collection name
2. Click **Run** button
3. Click **Run FHIR Security Layer API**

### Run Specific Folder
1. Hover over folder name
2. Click **...** menu
3. Select **Run folder**

## Environment Variables

| Variable | Description | Set By |
|----------|-------------|--------|
| `baseUrl` | Application URL | Manual (default: http://localhost:8080) |
| `clinicianToken` | CLINICIAN JWT | Token generation request |
| `delegateToken` | DELEGATE JWT | Token generation request |
| `operationsToken` | OPERATIONS JWT | Token generation request |
| `adminToken` | ADMIN JWT | Token generation request |
| `superAdminToken` | SUPER_ADMIN JWT | Token generation request |
| `stateBoardToken` | STATE_BOARD JWT | Token generation request |

## Troubleshooting

### Tokens Not Working
1. Check if application is running: `GET {{baseUrl}}/actuator/health`
2. Re-run token generation requests
3. Verify environment is selected

### 401 Unauthorized
- Token may have expired (1 hour TTL)
- Re-generate tokens

### 403 Forbidden
- Expected for unauthorized access
- Check role permissions and ABAC rules

### Connection Refused
- Start the application: `mvn spring-boot:run`
- Verify port 8080 is not in use
