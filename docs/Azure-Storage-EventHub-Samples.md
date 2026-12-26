# Azure Storage resource logs: Event Hub samples

Supplied by the user (2026-12-26). Azure Storage diagnostic settings stream the categories
`StorageRead`, `StorageWrite` and `StorageDelete` per service (`blobServices`, `fileServices`,
`queueServices`, `tableServices`) to Event Hub in the usual `{"records": [...]}` wrapper.

These three records show SAS and account-key access (no caller principal). Records authorised with
Microsoft Entra ID (`identity.type` `OAuth`) carry the caller in `identity.requester`; see Microsoft's
Azure Storage resource log schema.

```json
{
  "records": [
    {
      "time": "2026-12-26T10:15:23.1234567Z",
      "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/blobServices/default",
      "category": "StorageRead",
      "operationName": "GetBlob",
      "operationVersion": "2023-11-03",
      "schemaVersion": "1.0",
      "statusCode": 200,
      "statusText": "Success",
      "durationMs": 18,
      "callerIpAddress": "198.51.100.42:53124",
      "correlationId": "38bb9b67-801e-0042-1234-abcdef000001",
      "identity": {
        "type": "SAS"
      },
      "properties": {
        "accountName": "stprodaudit01",
        "serviceType": "blob",
        "objectKey": "/stprodaudit01/reports/monthly-summary.csv",
        "metricResponseType": "Success",
        "serverLatencyMs": 12,
        "requestHeaderSize": 480,
        "requestBodySize": 0,
        "responseHeaderSize": 320,
        "responseBodySize": 18432,
        "tlsVersion": "TLS 1.2",
        "accessTier": "Hot",
        "url": "https://stprodaudit01.blob.core.windows.net/reports/monthly-summary.csv",
        "userAgentHeader": "Azure-Storage/12.24.0",
        "clientRequestId": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
      }
    },
    {
      "time": "2026-12-26T10:16:08.2345678Z",
      "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/blobServices/default",
      "category": "StorageWrite",
      "operationName": "PutBlob",
      "operationVersion": "2023-11-03",
      "schemaVersion": "1.0",
      "statusCode": 201,
      "statusText": "Success",
      "durationMs": 34,
      "callerIpAddress": "203.0.113.25:54218",
      "correlationId": "38bb9b67-801e-0042-1234-abcdef000002",
      "identity": {
        "type": "AccountKey"
      },
      "properties": {
        "accountName": "stprodaudit01",
        "serviceType": "blob",
        "objectKey": "/stprodaudit01/reports/new-report.csv",
        "metricResponseType": "Success",
        "serverLatencyMs": 27,
        "requestHeaderSize": 620,
        "requestBodySize": 4096,
        "responseHeaderSize": 280,
        "responseBodySize": 0,
        "tlsVersion": "TLS 1.2",
        "accessTier": "Hot",
        "url": "https://stprodaudit01.blob.core.windows.net/reports/new-report.csv",
        "userAgentHeader": "Azure-Storage/12.24.0",
        "clientRequestId": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
      }
    },
    {
      "time": "2026-12-26T10:17:42.3456789Z",
      "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/blobServices/default",
      "category": "StorageDelete",
      "operationName": "DeleteBlob",
      "operationVersion": "2023-11-03",
      "schemaVersion": "1.0",
      "statusCode": 202,
      "statusText": "Success",
      "durationMs": 11,
      "callerIpAddress": "198.51.100.42:53130",
      "correlationId": "38bb9b67-801e-0042-1234-abcdef000003",
      "identity": {
        "type": "SAS"
      },
      "properties": {
        "accountName": "stprodaudit01",
        "serviceType": "blob",
        "objectKey": "/stprodaudit01/reports/old-report.csv",
        "metricResponseType": "Success",
        "serverLatencyMs": 7,
        "requestHeaderSize": 510,
        "requestBodySize": 0,
        "responseHeaderSize": 240,
        "responseBodySize": 0,
        "tlsVersion": "TLS 1.2",
        "url": "https://stprodaudit01.blob.core.windows.net/reports/old-report.csv",
        "userAgentHeader": "Azure-Storage/12.24.0",
        "clientRequestId": "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
      }
    }
  ]
}
```
