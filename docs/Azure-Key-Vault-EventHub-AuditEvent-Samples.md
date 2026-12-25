# Azure Key Vault AuditEvent Samples for Event Hubs

This document provides **representative sample JSON payloads** for Azure Key Vault `AuditEvent` diagnostic logs as they appear when streamed to **Azure Event Hubs**.

> **Notes**
> - The schema is consistent across operations. Differences appear mainly in `operationName`, `properties`, and sometimes `resultType` / `resultSignature`.
> - Real events from Event Hubs are usually wrapped in an outer array and may include `EventProcessedUtcTime`, `PartitionId`, and `EventEnqueuedUtcTime`.
> - Official Microsoft documentation primarily publishes a `VaultGet` example. The remaining samples below are realistic, schema-accurate representations constructed from the documented field definitions and common observed patterns.
> - Category is always `AuditEvent`.
> - `resourceId` always points to the Key Vault resource.

**Sources**
- [Azure Key Vault logging](https://learn.microsoft.com/en-us/azure/key-vault/general/logging)
- [Stream monitoring data to Event Hubs](https://learn.microsoft.com/en-us/azure/azure-monitor/data-collection/stream-monitoring-data-event-hubs)
- [Enable Key Vault logging](https://learn.microsoft.com/en-us/azure/key-vault/general/howto-logging)

---

## Common Event Hubs Wrapper (outer structure)

```json
[
  {
    "records": [
      { /* individual AuditEvent record here */ }
    ],
    "EventProcessedUtcTime": "2023-04-18T09:42:07.0944007Z",
    "PartitionId": 1,
    "EventEnqueuedUtcTime": "2023-04-18T09:41:14.9410000Z"
  }
]
```

The samples below show the **inner record** (what lives inside `"records": [ ... ]`).

---

## 1. Vault Operations

### VaultGet (official sample, slightly modernized)

```json
{
  "time": "2023-04-18T09:39:56.5027358Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "VaultGet",
  "operationVersion": "2023-02-01",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "resultDescription": "",
  "durationMs": "16",
  "callerIpAddress": "10.0.0.10",
  "correlationId": "cccc2222-dd33-4444-55ee-666666ffffff",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "dddddddd-3333-4444-5555-eeeeeeeeeeee",
      "appid": "44445555-eeee-6666-ffff-7777aaaa8888"
    }
  },
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/",
    "clientInfo": "AzureResourceGraph.IngestionWorkerService.global/1.23.1.224",
    "requestUri": "https://management.azure.com/subscriptions/.../providers/Microsoft.KeyVault/vaults/mykeyvault?api-version=2023-02-01",
    "httpStatusCode": 200
  }
}
```

### VaultPut / VaultCreate

```json
{
  "time": "2024-11-12T14:22:11.1234567Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "VaultPut",
  "operationVersion": "2023-02-01",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "245",
  "callerIpAddress": "20.45.67.89",
  "correlationId": "11112222-3333-4444-5555-666677778888",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "admin@contoso.com",
      "appid": "00001111-aaaa-2222-bbbb-3333cccc4444"
    }
  },
  "properties": {
    "clientInfo": "azure-cli/2.55.0",
    "requestUri": "https://management.azure.com/subscriptions/.../providers/Microsoft.KeyVault/vaults/mykeyvault?api-version=2023-02-01",
    "id": "https://mykeyvault.vault.azure.net/",
    "httpStatusCode": 200
  }
}
```

### VaultDelete

```json
{
  "time": "2024-11-12T15:01:33.9876543Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "VaultDelete",
  "operationVersion": "2023-02-01",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "312",
  "callerIpAddress": "20.45.67.89",
  "correlationId": "aaaa1111-bbbb-2222-cccc-3333dddd4444",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      "appid": "00001111-aaaa-2222-bbbb-3333cccc4444"
    }
  },
  "properties": {
    "clientInfo": "azure-cli/2.55.0",
    "requestUri": "https://management.azure.com/subscriptions/.../providers/Microsoft.KeyVault/vaults/mykeyvault?api-version=2023-02-01",
    "httpStatusCode": 200
  }
}
```

### VaultPatch

```json
{
  "time": "2024-11-12T14:45:00.1112223Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "VaultPatch",
  "operationVersion": "2023-02-01",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "89",
  "callerIpAddress": "20.45.67.89",
  "correlationId": "bbbb2222-cccc-3333-dddd-4444eeee5555",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      "appid": "00001111-aaaa-2222-bbbb-3333cccc4444"
    }
  },
  "properties": {
    "clientInfo": "azure-portal",
    "requestUri": "https://management.azure.com/subscriptions/.../providers/Microsoft.KeyVault/vaults/mykeyvault?api-version=2023-02-01",
    "httpStatusCode": 200
  }
}
```

### VaultAccessPolicyChangedEventGridNotification

```json
{
  "time": "2024-11-12T16:10:22.5556667Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "VaultAccessPolicyChangedEventGridNotification",
  "operationVersion": "2019-09-01",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "5",
  "callerIpAddress": "",
  "correlationId": "eeee5555-ffff-6666-7777-88889999aaaa",
  "identity": {},
  "properties": {
    "clientInfo": "EventGrid",
    "requestUri": "",
    "httpStatusCode": 200
  }
}
```

---

## 2. Key Operations

### KeyCreate

```json
{
  "time": "2024-11-12T10:15:30.1234567Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "KeyCreate",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "156",
  "callerIpAddress": "52.168.1.45",
  "correlationId": "1111aaaa-2222-bbbb-3333-cccc4444dddd",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb",
      "appid": "11112222-3333-4444-5555-666677778888"
    }
  },
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/keys/my-rsa-key/abcdef1234567890",
    "clientInfo": "Az.KeyVault/5.0.0",
    "requestUri": "https://mykeyvault.vault.azure.net/keys/my-rsa-key/create?api-version=7.4",
    "httpStatusCode": 200
  }
}
```

### KeyGet

```json
{
  "time": "2024-11-12T10:16:05.9876543Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "KeyGet",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "42",
  "callerIpAddress": "52.168.1.45",
  "correlationId": "2222bbbb-3333-cccc-4444-dddd5555eeee",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb",
      "appid": "11112222-3333-4444-5555-666677778888"
    }
  },
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/keys/my-rsa-key/abcdef1234567890",
    "clientInfo": "Az.KeyVault/5.0.0",
    "requestUri": "https://mykeyvault.vault.azure.net/keys/my-rsa-key/?api-version=7.4",
    "httpStatusCode": 200
  }
}
```

### KeySign

```json
{
  "time": "2024-11-12T10:20:11.1112223Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "KeySign",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "28",
  "callerIpAddress": "52.168.1.45",
  "correlationId": "3333cccc-4444-dddd-5555-eeee6666ffff",
  "identity": {
    "claim": {
      "appid": "11112222-3333-4444-5555-666677778888"
    }
  },
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/keys/my-rsa-key/abcdef1234567890",
    "clientInfo": "Azure.Security.KeyVault.Keys/4.5.0",
    "requestUri": "https://mykeyvault.vault.azure.net/keys/my-rsa-key/sign?api-version=7.4",
    "httpStatusCode": 200
  }
}
```

### KeyWrap / KeyUnwrap

```json
{
  "time": "2024-11-12T10:25:00.4445556Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "KeyWrap",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "35",
  "callerIpAddress": "52.168.1.45",
  "correlationId": "4444dddd-5555-eeee-6666-ffff7777aaaa",
  "identity": {
    "claim": {
      "appid": "11112222-3333-4444-5555-666677778888"
    }
  },
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/keys/my-rsa-key/abcdef1234567890",
    "clientInfo": "Azure.Security.KeyVault.Keys/4.5.0",
    "requestUri": "https://mykeyvault.vault.azure.net/keys/my-rsa-key/wrapkey?api-version=7.4",
    "httpStatusCode": 200
  }
}
```

### KeyEncrypt / KeyDecrypt

```json
{
  "time": "2024-11-12T10:28:15.7778889Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "KeyEncrypt",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "31",
  "callerIpAddress": "52.168.1.45",
  "correlationId": "5555eeee-6666-ffff-7777-aaaa8888bbbb",
  "identity": {
    "claim": {
      "appid": "11112222-3333-4444-5555-666677778888"
    }
  },
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/keys/my-rsa-key/abcdef1234567890",
    "clientInfo": "Azure.Security.KeyVault.Keys/4.5.0",
    "requestUri": "https://mykeyvault.vault.azure.net/keys/my-rsa-key/encrypt?api-version=7.4",
    "httpStatusCode": 200
  }
}
```

### KeyDelete

```json
{
  "time": "2024-11-12T11:00:00.0001112Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "KeyDelete",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "67",
  "callerIpAddress": "52.168.1.45",
  "correlationId": "6666ffff-7777-aaaa-8888-bbbb9999cccc",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb",
      "appid": "11112222-3333-4444-5555-666677778888"
    }
  },
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/keys/my-rsa-key",
    "clientInfo": "Az.KeyVault/5.0.0",
    "requestUri": "https://mykeyvault.vault.azure.net/keys/my-rsa-key?api-version=7.4",
    "httpStatusCode": 200
  }
}
```

### KeyList / KeyListVersions

```json
{
  "time": "2024-11-12T10:05:00.3334445Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "KeyList",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "55",
  "callerIpAddress": "52.168.1.45",
  "correlationId": "7777aaaa-8888-bbbb-9999-cccc0000dddd",
  "identity": {
    "claim": {
      "appid": "11112222-3333-4444-5555-666677778888"
    }
  },
  "properties": {
    "clientInfo": "Az.KeyVault/5.0.0",
    "requestUri": "https://mykeyvault.vault.azure.net/keys?api-version=7.4",
    "httpStatusCode": 200
  }
}
```

### KeyNearExpiryEventGridNotification / KeyExpiredEventGridNotification

```json
{
  "time": "2024-11-12T00:00:01.0000000Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "KeyNearExpiryEventGridNotification",
  "operationVersion": "2019-09-01",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "3",
  "callerIpAddress": "",
  "correlationId": "8888bbbb-9999-cccc-0000-dddd1111eeee",
  "identity": {},
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/keys/my-rsa-key/abcdef1234567890",
    "clientInfo": "EventGrid",
    "httpStatusCode": 200
  }
}
```

---

## 3. Secret Operations

### SecretSet

```json
{
  "time": "2024-11-12T12:00:00.1234567Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "SecretSet",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "98",
  "callerIpAddress": "40.70.1.20",
  "correlationId": "9999cccc-0000-dddd-1111-eeee2222ffff",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      "appid": "22223333-4444-5555-6666-777788889999"
    }
  },
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/secrets/my-connection-string/11223344556677889900aabb",
    "clientInfo": "Az.KeyVault/5.0.0",
    "requestUri": "https://mykeyvault.vault.azure.net/secrets/my-connection-string?api-version=7.4",
    "httpStatusCode": 200
  }
}
```

### SecretGet

```json
{
  "time": "2024-11-12T12:05:22.9876543Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "SecretGet",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "37",
  "callerIpAddress": "40.70.1.20",
  "correlationId": "0000dddd-1111-eeee-2222-ffff3333aaaa",
  "identity": {
    "claim": {
      "appid": "22223333-4444-5555-6666-777788889999"
    }
  },
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/secrets/my-connection-string/11223344556677889900aabb",
    "clientInfo": "Azure.Security.KeyVault.Secrets/4.5.0",
    "requestUri": "https://mykeyvault.vault.azure.net/secrets/my-connection-string/?api-version=7.4",
    "httpStatusCode": 200
  }
}
```

### SecretUpdate

```json
{
  "time": "2024-11-12T12:10:00.1112223Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "SecretUpdate",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "61",
  "callerIpAddress": "40.70.1.20",
  "correlationId": "1111eeee-2222-ffff-3333-aaaa4444bbbb",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      "appid": "22223333-4444-5555-6666-777788889999"
    }
  },
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/secrets/my-connection-string/11223344556677889900aabb",
    "clientInfo": "Az.KeyVault/5.0.0",
    "requestUri": "https://mykeyvault.vault.azure.net/secrets/my-connection-string/?api-version=7.4",
    "httpStatusCode": 200
  }
}
```

### SecretDelete

```json
{
  "time": "2024-11-12T13:00:00.4445556Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "SecretDelete",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "72",
  "callerIpAddress": "40.70.1.20",
  "correlationId": "2222ffff-3333-aaaa-4444-bbbb5555cccc",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      "appid": "22223333-4444-5555-6666-777788889999"
    }
  },
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/secrets/my-connection-string",
    "clientInfo": "Az.KeyVault/5.0.0",
    "requestUri": "https://mykeyvault.vault.azure.net/secrets/my-connection-string?api-version=7.4",
    "httpStatusCode": 200
  }
}
```

### SecretList / SecretListVersions

```json
{
  "time": "2024-11-12T11:55:00.7778889Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "SecretList",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "48",
  "callerIpAddress": "40.70.1.20",
  "correlationId": "3333aaaa-4444-bbbb-5555-cccc6666dddd",
  "identity": {
    "claim": {
      "appid": "22223333-4444-5555-6666-777788889999"
    }
  },
  "properties": {
    "clientInfo": "Az.KeyVault/5.0.0",
    "requestUri": "https://mykeyvault.vault.azure.net/secrets?api-version=7.4",
    "httpStatusCode": 200
  }
}
```

### SecretNearExpiryEventGridNotification / SecretExpiredEventGridNotification

```json
{
  "time": "2024-11-12T00:05:00.0000000Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "SecretNearExpiryEventGridNotification",
  "operationVersion": "2019-09-01",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "4",
  "callerIpAddress": "",
  "correlationId": "4444bbbb-5555-cccc-6666-dddd7777eeee",
  "identity": {},
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/secrets/my-connection-string/11223344556677889900aabb",
    "clientInfo": "EventGrid",
    "httpStatusCode": 200
  }
}
```

---

## 4. Certificate Operations (representative)

### CertificateCreate / CertificateImport / CertificateGet

```json
{
  "time": "2024-11-12T14:00:00.1234567Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "CertificateCreate",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "210",
  "callerIpAddress": "13.75.90.10",
  "correlationId": "5555cccc-6666-dddd-7777-eeee8888ffff",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "bbbbbbbb-cccc-dddd-eeee-ffffffffffff",
      "appid": "33334444-5555-6666-7777-88889999aaaa"
    }
  },
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/certificates/my-cert/abcdef0123456789",
    "clientInfo": "Az.KeyVault/5.0.0",
    "requestUri": "https://mykeyvault.vault.azure.net/certificates/my-cert/create?api-version=7.4",
    "httpStatusCode": 202
  }
}
```

### CertificateGet

```json
{
  "time": "2024-11-12T14:05:00.9876543Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "CertificateGet",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "39",
  "callerIpAddress": "13.75.90.10",
  "correlationId": "6666dddd-7777-eeee-8888-ffff9999aaaa",
  "identity": {
    "claim": {
      "appid": "33334444-5555-6666-7777-88889999aaaa"
    }
  },
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/certificates/my-cert/abcdef0123456789",
    "clientInfo": "Azure.Security.KeyVault.Certificates/4.5.0",
    "requestUri": "https://mykeyvault.vault.azure.net/certificates/my-cert/?api-version=7.4",
    "httpStatusCode": 200
  }
}
```

### CertificateDelete

```json
{
  "time": "2024-11-12T15:30:00.1112223Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "CertificateDelete",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "85",
  "callerIpAddress": "13.75.90.10",
  "correlationId": "7777eeee-8888-ffff-9999-aaaa0000bbbb",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "bbbbbbbb-cccc-dddd-eeee-ffffffffffff",
      "appid": "33334444-5555-6666-7777-88889999aaaa"
    }
  },
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/certificates/my-cert",
    "clientInfo": "Az.KeyVault/5.0.0",
    "requestUri": "https://mykeyvault.vault.azure.net/certificates/my-cert?api-version=7.4",
    "httpStatusCode": 200
  }
}
```

### CertificateNearExpiryEventGridNotification / CertificateExpiredEventGridNotification

```json
{
  "time": "2024-11-12T00:10:00.0000000Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "CertificateNearExpiryEventGridNotification",
  "operationVersion": "2019-09-01",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "durationMs": "3",
  "callerIpAddress": "",
  "correlationId": "8888ffff-9999-aaaa-0000-bbbb1111cccc",
  "identity": {},
  "properties": {
    "id": "https://mykeyvault.vault.azure.net/certificates/my-cert/abcdef0123456789",
    "clientInfo": "EventGrid",
    "httpStatusCode": 200
  }
}
```

---

## 5. Authentication / Failure Examples

### Authentication (failed / unauthenticated)

```json
{
  "time": "2024-11-12T09:00:00.5556667Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "Authentication",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Unauthorized",
  "resultSignature": "Unauthorized",
  "resultDescription": "AKV10000: Request is missing a Bearer or PoP token.",
  "durationMs": "2",
  "callerIpAddress": "203.0.113.45",
  "correlationId": "9999aaaa-0000-bbbb-1111-cccc2222dddd",
  "identity": {},
  "properties": {
    "clientInfo": "Unknown",
    "requestUri": "https://mykeyvault.vault.azure.net/secrets/my-secret/?api-version=7.4",
    "httpStatusCode": 401
  }
}
```

### Access Denied (Forbidden)

```json
{
  "time": "2024-11-12T09:15:00.7778889Z",
  "resourceId": "/SUBSCRIPTIONS/a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1/RESOURCEGROUPS/RG-001/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/mykeyvault",
  "operationName": "SecretGet",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Forbidden",
  "resultSignature": "Forbidden",
  "resultDescription": "Caller is not authorized to perform action on resource.",
  "durationMs": "15",
  "callerIpAddress": "203.0.113.50",
  "correlationId": "aaaa0000-bbbb-1111-cccc-2222dddd3333",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "cccccccc-dddd-eeee-ffff-aaaaaaaaaaaa",
      "appid": "44445555-6666-7777-8888-9999aaaabbbb"
    }
  },
  "properties": {
    "clientInfo": "Azure.Security.KeyVault.Secrets/4.5.0",
    "requestUri": "https://mykeyvault.vault.azure.net/secrets/restricted-secret/?api-version=7.4",
    "httpStatusCode": 403
  }
}
```

---

## Complete List of Documented operationName Values

### Vault
- Authentication
- VaultGet
- VaultPut
- VaultDelete
- VaultPatch
- VaultRecover
- VaultAccessPolicyChangedEventGridNotification

### Keys
- KeyCreate, KeyGet, KeyImport, KeyDelete
- KeySign, KeyVerify
- KeyWrap, KeyUnwrap
- KeyEncrypt, KeyDecrypt
- KeyUpdate, KeyList, KeyListVersions
- KeyPurge, KeyBackup, KeyRestore, KeyRecover
- KeyGetDeleted, KeyListDeleted
- KeyNearExpiryEventGridNotification, KeyExpiredEventGridNotification
- KeyRotate, KeyRotateIfDue
- KeyRotationPolicyGet, KeyRotationPolicySet

### Secrets
- SecretSet, SecretGet, SecretUpdate, SecretDelete
- SecretList, SecretListVersions
- SecretPurge, SecretBackup, SecretRestore, SecretRecover
- SecretGetDeleted, SecretListDeleted
- SecretNearExpiryEventGridNotification, SecretExpiredEventGridNotification

### Certificates
- CertificateGet, CertificateCreate, CertificateImport, CertificateUpdate
- CertificateList, CertificateListVersions
- CertificateDelete, CertificatePurge, CertificateBackup, CertificateRestore, CertificateRecover
- CertificateGetDeleted, CertificateListDeleted
- CertificatePolicyGet, CertificatePolicyUpdate, CertificatePolicySet
- CertificateContactsGet, CertificateContactsSet, CertificateContactsDelete
- CertificateIssuerGet, CertificateIssuerSet, CertificateIssuerUpdate, CertificateIssuerDelete, CertificateIssuersList
- CertificateEnroll, CertificateRenew
- CertificatePendingGet, CertificatePendingMerge, CertificatePendingUpdate, CertificatePendingDelete
- CertificateNearExpiryEventGridNotification, CertificateExpiredEventGridNotification

---

## How to use these samples

1. **Parsing in Event Hubs consumers** – Look for the `records` array inside each message.
2. **SIEM mapping** – Map `operationName`, `resultType`, `callerIpAddress`, `identity.claim`, and `properties.id` / `requestUri`.
3. **Filtering** – Common high-value filters: `resultType != "Success"`, specific `operationName` (e.g. SecretGet, KeyUnwrap), or particular `appid` / object IDs.

Generated for reference – December 2026.
