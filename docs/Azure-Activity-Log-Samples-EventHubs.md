# Azure Activity Log Samples (Event Hubs Format)

This document provides **representative sample JSON payloads** for the **Azure Activity Log** as they appear when streamed to **Azure Event Hubs** (via diagnostic settings / log profiles).

> **Notes**
> - Activity Logs are **control-plane** events (create/update/delete resources, role assignments, etc.).
> - They are different from resource **diagnostic logs** (e.g. Key Vault `AuditEvent`).
> - When sent to Event Hubs, events are delivered as JSON with a top-level `"records"` array.
> - Schema is documented here: [Azure Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log-schema)
> - Official samples exist for Administrative category; others are realistic representations based on the documented schema.

**Categories covered**
- Administrative (most common)
- Key Vault specific control-plane operations
- Service Health / Resource Health (examples)
- Security / Policy (examples)

---

## Common Event Hubs Structure

```json
{
  "records": [
    { /* individual Activity Log record */ }
  ]
}
```

Sometimes an outer array of such objects appears depending on the consumer.

---

## 1. Administrative Category – Key Vault Examples

### Create / Update Key Vault (`Microsoft.KeyVault/vaults/write`)

```json
{
  "time": "2024-11-12T14:22:11.1234567Z",
  "resourceId": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/resourceGroups/RG-001/providers/Microsoft.KeyVault/vaults/mykeyvault",
  "operationName": "Microsoft.KeyVault/vaults/write",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.Created",
  "durationMs": 2450,
  "callerIpAddress": "20.45.67.89",
  "correlationId": "11112222-3333-4444-5555-666677778888",
  "identity": {
    "authorization": {
      "scope": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/resourceGroups/RG-001/providers/Microsoft.KeyVault/vaults/mykeyvault",
      "action": "Microsoft.KeyVault/vaults/write",
      "evidence": {
        "role": "Contributor",
        "roleAssignmentScope": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1",
        "roleAssignmentId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "roleDefinitionId": "b24988ac-6180-42a0-ab88-20f7382dd24c",
        "principalId": "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb",
        "principalType": "User"
      }
    },
    "claims": {
      "aud": "https://management.core.windows.net/",
      "iss": "https://sts.windows.net/bbbbcccc-1111-dddd-2222-eeee3333ffff/",
      "iat": "1731410000",
      "nbf": "1731410000",
      "exp": "1731413600",
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "admin@contoso.com",
      "appid": "00001111-aaaa-2222-bbbb-3333cccc4444",
      "http://schemas.microsoft.com/identity/claims/identityprovider": "https://sts.windows.net/bbbbcccc-1111-dddd-2222-eeee3333ffff/",
      "http://schemas.microsoft.com/claims/authnclassreference": "1"
    }
  },
  "level": "Information",
  "location": "australiaeast",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": "50d5cddb-8ca0-47ad-9b80-6cde2207f97c",
    "statusMessage": "{\"status\":\"Succeeded\"}"
  }
}
```

### Delete Key Vault (`Microsoft.KeyVault/vaults/delete`)

```json
{
  "time": "2024-11-12T15:01:33.9876543Z",
  "resourceId": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/resourceGroups/RG-001/providers/Microsoft.KeyVault/vaults/mykeyvault",
  "operationName": "Microsoft.KeyVault/vaults/delete",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded",
  "durationMs": 1820,
  "callerIpAddress": "20.45.67.89",
  "correlationId": "aaaa1111-bbbb-2222-cccc-3333dddd4444",
  "identity": {
    "authorization": {
      "scope": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/resourceGroups/RG-001/providers/Microsoft.KeyVault/vaults/mykeyvault",
      "action": "Microsoft.KeyVault/vaults/delete",
      "evidence": {
        "role": "Owner",
        "roleAssignmentScope": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1",
        "principalId": "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb",
        "principalType": "User"
      }
    },
    "claims": {
      "aud": "https://management.core.windows.net/",
      "iss": "https://sts.windows.net/bbbbcccc-1111-dddd-2222-eeee3333ffff/",
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "admin@contoso.com",
      "appid": "00001111-aaaa-2222-bbbb-3333cccc4444"
    }
  },
  "level": "Information",
  "location": "australiaeast",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": "abcdef12-3456-7890-abcd-ef1234567890"
  }
}
```

### Update Access Policy / RBAC change on Key Vault

```json
{
  "time": "2024-11-12T16:10:22.5556667Z",
  "resourceId": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/resourceGroups/RG-001/providers/Microsoft.KeyVault/vaults/mykeyvault",
  "operationName": "Microsoft.KeyVault/vaults/write",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded",
  "durationMs": 890,
  "callerIpAddress": "20.45.67.89",
  "correlationId": "eeee5555-ffff-6666-7777-88889999aaaa",
  "identity": {
    "authorization": {
      "scope": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/resourceGroups/RG-001/providers/Microsoft.KeyVault/vaults/mykeyvault",
      "action": "Microsoft.KeyVault/vaults/write",
      "evidence": {
        "role": "Key Vault Administrator",
        "principalId": "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb",
        "principalType": "User"
      }
    },
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "admin@contoso.com",
      "appid": "00001111-aaaa-2222-bbbb-3333cccc4444"
    }
  },
  "level": "Information",
  "location": "australiaeast",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": "11223344-5566-7788-99aa-bbccddeeff00"
  }
}
```

---

## 2. General Administrative Examples

### Create Network Security Group (classic official-style sample)

```json
{
  "time": "2019-01-21T22:14:26.9792776Z",
  "resourceId": "/subscriptions/s1/resourceGroups/MSSupportGroup/providers/Microsoft.Network/networkSecurityGroups/myNSG",
  "operationName": "Microsoft.Network/networkSecurityGroups/write",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.Created",
  "durationMs": 2826,
  "callerIpAddress": "111.111.111.11",
  "correlationId": "c776f9f4-36e5-4e0e-809b-c9b3c3fb62a8",
  "identity": {
    "authorization": {
      "scope": "/subscriptions/s1/resourceGroups/MSSupportGroup/providers/Microsoft.Network/networkSecurityGroups/myNSG",
      "action": "Microsoft.Network/networkSecurityGroups/write",
      "evidence": {
        "role": "Contributor",
        "roleAssignmentScope": "/subscriptions/s1",
        "roleAssignmentId": "123abc2a6c314b0ab03a891259123abc",
        "roleDefinitionId": "b24988ac-6180-42a0-ab88-20f7382dd24c",
        "principalId": "abcdef038c6444c18f1c31311fabcdef",
        "principalType": "User"
      }
    },
    "claims": {
      "aud": "https://management.core.windows.net/",
      "iss": "https://sts.windows.net/bbbbcccc-1111-dddd-2222-eeee3333ffff/",
      "iat": "1548110000",
      "nbf": "1548110000",
      "exp": "1548113600",
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "abcdef038c6444c18f1c31311fabcdef",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "user@contoso.com",
      "appid": "11112222-bbbb-3333-cccc-4444dddd5555",
      "appidacr": "2",
      "http://schemas.microsoft.com/identity/claims/scope": "user_impersonation",
      "http://schemas.microsoft.com/claims/authnclassreference": "1"
    }
  },
  "level": "Information",
  "location": "global",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": "50d5cddb-8ca0-47ad-9b80-6cde2207f97c"
  }
}
```

### Role Assignment (RBAC)

```json
{
  "time": "2024-11-12T17:30:00.1112223Z",
  "resourceId": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/providers/Microsoft.Authorization/roleAssignments/12345678-90ab-cdef-1234-567890abcdef",
  "operationName": "Microsoft.Authorization/roleAssignments/write",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded",
  "durationMs": 650,
  "callerIpAddress": "20.45.67.89",
  "correlationId": "bbbb2222-cccc-3333-dddd-4444eeee5555",
  "identity": {
    "authorization": {
      "scope": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1",
      "action": "Microsoft.Authorization/roleAssignments/write",
      "evidence": {
        "role": "User Access Administrator",
        "principalId": "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb",
        "principalType": "User"
      }
    },
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "admin@contoso.com",
      "appid": "00001111-aaaa-2222-bbbb-3333cccc4444"
    }
  },
  "level": "Information",
  "location": "global",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": "99887766-5544-3322-1100-ffeeddccbbaa"
  }
}
```

### Failed Operation Example

```json
{
  "time": "2024-11-12T18:00:00.4445556Z",
  "resourceId": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/resourceGroups/RG-001/providers/Microsoft.KeyVault/vaults/restricted-vault",
  "operationName": "Microsoft.KeyVault/vaults/write",
  "category": "Administrative",
  "resultType": "Failed",
  "resultSignature": "Failed.Conflict",
  "durationMs": 320,
  "callerIpAddress": "203.0.113.50",
  "correlationId": "cccc3333-dddd-4444-eeee-5555ffff6666",
  "identity": {
    "authorization": {
      "scope": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/resourceGroups/RG-001/providers/Microsoft.KeyVault/vaults/restricted-vault",
      "action": "Microsoft.KeyVault/vaults/write",
      "evidence": {
        "role": "Reader",
        "principalId": "cccccccc-dddd-eeee-ffff-aaaaaaaaaaaa",
        "principalType": "User"
      }
    },
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "cccccccc-dddd-eeee-ffff-aaaaaaaaaaaa",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "limited@contoso.com",
      "appid": "44445555-6666-7777-8888-9999aaaabbbb"
    }
  },
  "level": "Error",
  "location": "australiaeast",
  "properties": {
    "statusCode": "Conflict",
    "statusMessage": "The resource already exists or the caller does not have sufficient permissions.",
    "serviceRequestId": "deadbeef-1234-5678-90ab-cdef01234567"
  }
}
```

---

## 3. Service Health / Resource Health Examples

### Service Health Event

```json
{
  "time": "2024-11-12T09:15:00.0000000Z",
  "resourceId": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1",
  "operationName": "Microsoft.ResourceHealth/healthevent/action",
  "category": "ServiceHealth",
  "resultType": "Updated",
  "resultSignature": "Updated",
  "durationMs": 0,
  "callerIpAddress": "",
  "correlationId": "dddd4444-eeee-5555-ffff-666677778888",
  "identity": {},
  "level": "Warning",
  "location": "global",
  "properties": {
    "title": "Azure Key Vault - Degraded performance in Australia East",
    "service": "Key Vault",
    "region": "Australia East",
    "communication": "Starting at approximately 09:00 UTC, a subset of customers may experience elevated latency when accessing Key Vault in Australia East. Engineers are investigating.",
    "incidentType": "Incident",
    "trackingId": "KV-AUE-20241112"
  }
}
```

### Resource Health Event (Key Vault)

```json
{
  "time": "2024-11-12T10:00:00.1234567Z",
  "resourceId": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/resourceGroups/RG-001/providers/Microsoft.KeyVault/vaults/mykeyvault",
  "operationName": "Microsoft.Resourcehealth/healthevent/Updated/action",
  "category": "ResourceHealth",
  "resultType": "Updated",
  "level": "Information",
  "correlationId": "eeee5555-ffff-6666-7777-88889999aaaa",
  "properties": {
    "title": "This key vault is available",
    "details": "There are no known Azure platform problems affecting this key vault.",
    "currentHealthStatus": "Available",
    "previousHealthStatus": "Unavailable",
    "type": "Downtime",
    "cause": "PlatformInitiated"
  }
}
```

---

## 4. Security Category Example (Alert)

> **Not an official Microsoft sample.** The record below was supplied with these samples; its shape does
> not match Microsoft's documentation, and entraprint reads it only for compatibility (its `resourceId`
> is a vault). Microsoft documents no `KeyVault.SuspiciousAccess` alert type: every Defender for Key
> Vault alert type starts with `KV_` (for example `KV_SuspiciousIPAccess`), and their severities are
> Medium or Low ([Alerts for Azure Key Vault](https://learn.microsoft.com/azure/defender-for-cloud/alerts-azure-key-vault)).
> In the documented Activity Log record of an alert ([Alerts schemas, Azure Activity Log tab](https://learn.microsoft.com/azure/defender-for-cloud/alerts-schemas)):
> `resourceId` is the alert itself (`.../providers/Microsoft.Security/locations/<location>/alerts/<systemAlertId>`),
> `correlationId` and `operationId` are the alert id, `level` is always `Informational`, the status is
> `Active` (`subStatus` empty), the display name is `eventName` and the description is
> `description`; `properties` always holds `severity`, `compromisedEntity` ("the name of the compromised
> resource"), `remediationSteps` and `intent` (JSON-encoded string arrays), plus alert-specific keys such
> as `attackedResourceType`, and no `alertType` or `alertDisplayName`. The second record is that shape
> as the Event Hubs export maps it (`eventTimestamp` → `time`, `status` → `resultType`, `subStatus` →
> `resultSignature`, `description` → `resultDescription`, `category` → `properties.eventCategory`,
> `eventName` → `properties.eventName`: [Activity log schema, storage and Event Hubs](https://learn.microsoft.com/azure/azure-monitor/fundamentals/activity-log-schema));
> the caller's key names (`Client IP address`, `Client principal name`, `Object ID`) are [unverified]:
> Microsoft documents that a Key Vault alert names the caller's object id and UPN or IP address, not
> the keys.

```json
{
  "time": "2024-11-12T11:45:00.7778889Z",
  "resourceId": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/resourceGroups/RG-001/providers/Microsoft.KeyVault/vaults/mykeyvault",
  "operationName": "Microsoft.Security/locations/alerts/activate/action",
  "category": "Security",
  "resultType": "Active",
  "resultSignature": "Active",
  "durationMs": 0,
  "callerIpAddress": "",
  "correlationId": "ffff6666-7777-8888-9999-aaaabbbbcccc",
  "identity": {},
  "level": "Warning",
  "location": "australiaeast",
  "properties": {
    "alertDisplayName": "Suspicious access to Key Vault from unusual location",
    "alertType": "KeyVault.SuspiciousAccess",
    "severity": "Medium",
    "description": "A principal accessed secrets from an IP address not previously seen.",
    "compromisedEntity": "mykeyvault",
    "remediationSteps": "Review the caller identity and IP address. Consider enabling firewall or private endpoints."
  }
}
```

Microsoft's Activity Log alert record, with flat `properties` as the Event Hubs example of the Activity log
schema page has them (values illustrative; not an official sample either). The same page's mapping table
puts the REST record's `properties` under `properties.eventProperties` and gives the top-level `category`
as "Administrative" with the real one in `properties.eventCategory`: whether alerts arrive flat or nested
is unconfirmed, and entraprint reads both. `attackedResourceType` "Key Vault" is by analogy with the
documented "Kubernetes Service", not a documented value. That page's own Security sample has no
`resourceGroups` segment in the alert's `resourceId`; its status values include `Resolved` as well as
`Active`.

```json
{
  "time": "2024-11-12T11:45:00.7778889Z",
  "resourceId": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/resourceGroups/RG-001/providers/Microsoft.Security/locations/australiaeast/alerts/2517362339221111111_0a1b2c3d-1111-2222-3333-444455556666",
  "operationName": "Microsoft.Security/locations/alerts/activate/action",
  "category": "Security",
  "resultType": "Active",
  "resultSignature": "",
  "resultDescription": "A key vault was accessed from an IP address that Microsoft Threat Intelligence identifies as suspicious.",
  "durationMs": 0,
  "callerIpAddress": "",
  "correlationId": "2517362339221111111_0a1b2c3d-1111-2222-3333-444455556666",
  "identity": {},
  "level": "Informational",
  "location": "australiaeast",
  "properties": {
    "eventCategory": "Security",
    "eventName": "Access from a suspicious IP address to a key vault",
    "operationId": "2517362339221111111_0a1b2c3d-1111-2222-3333-444455556666",
    "severity": "Medium",
    "intent": "[\"CredentialAccess\"]",
    "compromisedEntity": "mykeyvault",
    "remediationSteps": "[\"Review the caller identity and IP address.\"]",
    "attackedResourceType": "Key Vault",
    "Client IP address": "203.0.113.50",
    "Client principal name": "user@contoso.com",
    "Object ID": "00aa00aa-bb11-cc22-dd33-44ee44ee44ee"
  }
}
```

---

## 5. Policy Category Example

```json
{
  "time": "2024-11-12T12:20:00.9990000Z",
  "resourceId": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/resourceGroups/RG-001/providers/Microsoft.KeyVault/vaults/mykeyvault",
  "operationName": "Microsoft.Authorization/policies/audit/action",
  "category": "Policy",
  "resultType": "Succeeded",
  "resultSignature": "Succeeded",
  "durationMs": 15,
  "callerIpAddress": "",
  "correlationId": "00001111-2222-3333-4444-555566667777",
  "identity": {},
  "level": "Information",
  "location": "global",
  "properties": {
    "policyDefinitionId": "/providers/Microsoft.Authorization/policyDefinitions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1",
    "policyAssignmentId": "/subscriptions/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/providers/Microsoft.Authorization/policyAssignments/KeyVault-SoftDelete",
    "policyDefinitionName": "Key vaults should have soft delete enabled",
    "complianceState": "NonCompliant",
    "resourceType": "Microsoft.KeyVault/vaults"
  }
}
```

---

## Key Fields Summary (Event Hubs / Storage schema)

| Field              | Description                                      |
|--------------------|--------------------------------------------------|
| `time`             | UTC timestamp of the event                       |
| `resourceId`       | Full ARM resource ID affected                    |
| `operationName`    | e.g. `Microsoft.KeyVault/vaults/write`           |
| `category`         | Administrative, ServiceHealth, Security, Policy… |
| `resultType`       | Success, Failed, Started, Active, Updated…       |
| `resultSignature`  | More detailed status                             |
| `durationMs`       | Operation duration                               |
| `callerIpAddress`  | Client IP (when available)                       |
| `correlationId`    | Groups related events                            |
| `identity`         | Authorization + claims (who did it)              |
| `level`            | Information, Warning, Error, Critical            |
| `location`         | Region or "global"                               |
| `properties`       | Operation-specific details                       |

---

## Useful Filters for SIEM / Analytics

- **Key Vault control plane**: `operationName startswith "Microsoft.KeyVault/"`
- **Failed operations**: `resultType == "Failed"`
- **RBAC changes**: `operationName contains "roleAssignments"`
- **High severity**: `level in ("Warning", "Error", "Critical")`
- **Specific caller**: filter on `identity.claims` or `callerIpAddress`

---

Generated December 2026 – for reference and testing Event Hubs consumers / SIEM pipelines.
