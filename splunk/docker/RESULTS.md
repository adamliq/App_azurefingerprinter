# Replay results (25 hourly runs per search)

| id | detection | rows | names (first five) | errors / warnings |
|---|---|---|---|---|
| AUD-001 | Unauthorised user creation | 1 | svc-hr-connector |  |
| AUD-002 | Privileged user creation | 0 |  |  |
| AUD-003 | Suspicious guest invitation | 0 |  |  |
| AUD-004 | Guest converted to member | 0 |  |  |
| AUD-005 | Disabled account re-enabled | 0 |  |  |
| AUD-006 | Unauthorised account deletion | 1 | grace.thomas@contoso.com.au |  |
| AUD-007 | Mass account deletion | 1 | grace.thomas@contoso.com.au |  |
| AUD-008 | Deleted account restoration | 0 |  |  |
| AUD-009 | User principal name modification | 0 |  |  |
| AUD-010 | Suspicious password reset | 0 |  |  |
| AUD-011 | Bulk password resets | 0 |  |  |
| AUD-012 | Password policy weakening | 0 |  |  |
| AUD-013 | Unauthorised MFA registration | 1 | emily.ross@contoso.com.au |  |
| AUD-014 | Authentication method removal | 0 |  |  |
| AUD-015 | Default MFA method modification | 0 |  |  |
| AUD-016 | Suspicious phone number registration | 0 |  |  |
| AUD-017 | Unauthorised FIDO2 security key registration | 0 |  |  |
| AUD-018 | Temporary Access Pass creation | 2 | chris.walsh@contoso.com.au |  |
| AUD-019 | Authentication methods policy modification | 0 |  |  |
| AUD-020 | Self-service password reset policy modification | 0 |  |  |
| AUD-021 | Authentication strength policy weakening | 0 |  |  |
| AUD-022 | Suspicious MFA re-registration request | 0 |  |  |
| AUD-023 | Conditional Access policy deletion | 0 |  |  |
| AUD-024 | Conditional Access policy disabled | 0 |  |  |
| AUD-025 | Policy changed to report-only | 0 |  |  |
| AUD-026 | User exclusion added | 1 | jane.citizen@contoso.com.au |  |
| AUD-027 | Group exclusion added | 0 |  |  |
| AUD-028 | Application exclusion added | 0 |  |  |
| AUD-029 | Named location modification | 0 |  |  |
| AUD-030 | MFA requirement removed | 0 |  |  |
| AUD-031 | Device compliance requirement removed | 0 |  |  |
| AUD-032 | Session control weakening | 0 |  |  |
| AUD-033 | Sign-in risk policy weakening | 0 |  |  |
| AUD-034 | Workload identity Conditional Access modification | 0 |  |  |
| AUD-035 | Unauthorised application registration | 0 |  |  |
| AUD-036 | Unauthorised service principal creation | 0 |  |  |
| AUD-037 | Application secret addition | 0 |  |  |
| AUD-038 | Application certificate addition | 0 |  |  |
| AUD-039 | Application credential removal | 0 |  |  |
| AUD-040 | Application owner addition | 0 |  |  |
| AUD-041 | Service principal owner addition | 0 |  |  |
| AUD-042 | Redirect URI modification | 0 |  |  |
| AUD-043 | Application identifier URI modification | 0 |  |  |
| AUD-044 | Application changed to multitenant | 0 |  |  |
| AUD-045 | Suspicious OAuth consent | 1 | mia.martin@contoso.com.au |  |
| AUD-046 | Unauthorised administrator consent | 0 |  |  |
| AUD-047 | Delegated permission grant | 0 |  |  |
| AUD-048 | Application permission grant | 0 |  |  |
| AUD-049 | Federated identity credential addition | 0 |  |  |
| AUD-050 | Enterprise application SSO configuration modification | 0 |  |  |
| AUD-051 | Global Administrator assignment | 0 |  |  |
| AUD-052 | Privileged Role Administrator assignment | 0 |  |  |
| AUD-053 | Application Administrator assignment | 0 |  |  |
| AUD-054 | Authentication Administrator assignment | 0 |  |  |
| AUD-055 | Conditional Access Administrator assignment | 0 |  |  |
| AUD-056 | Suspicious PIM role activation | 0 |  |  |
| AUD-057 | Permanent privileged role assignment | 0 |  |  |
| AUD-058 | Privileged eligible assignment | 0 |  |  |
| AUD-059 | PIM approval policy modification | 0 |  |  |
| AUD-060 | Privileged group membership addition | 0 |  |  |
| AUD-061 | Privileged group ownership change | 0 |  |  |
| AUD-062 | Dynamic group membership rule modification | 0 |  |  |
| AUD-063 | Role-assignable group creation | 0 |  |  |
| AUD-064 | Custom directory role modification | 0 |  |  |
| AUD-065 | Federation configuration modification | 0 |  |  |
| AUD-066 | Unauthorised domain addition or verification | 0 |  |  |
| AUD-067 | Cross-tenant access policy modification | 0 |  |  |
| AUD-068 | External collaboration policy weakening | 0 |  |  |
| AUD-069 | Suspicious device registration | 2 | ruby.kelly@contoso.com.au, sienna.baker@contoso.com.au |  |
| AUD-070 | Unauthorised device ownership modification | 0 |  |  |
| COR-001 | Suspicious login followed by MFA registration | 1 | emily.ross@contoso.com.au |  |
| COR-002 | Password reset followed by unfamiliar authentication | 1 | emily.ross@contoso.com.au |  |
| COR-003 | Account creation followed by immediate authentication | 1 | svc-sync-7f3a@contoso.com.au |  |
| COR-004 | Account reactivation followed by authentication | 0 |  |  |
| COR-005 | Guest invitation followed by suspicious authentication | 0 |  |  |
| COR-006 | Privileged role assignment followed by authentication | 0 |  |  |
| COR-007 | Suspicious login followed by Conditional Access changes | 1 | jane.citizen@contoso.com.au |  |
| COR-008 | Suspicious login followed by application registration | 0 |  |  |
| COR-009 | Suspicious login followed by OAuth consent | 0 |  |  |
| COR-010 | Suspicious login followed by privileged group changes | 0 |  |  |
| COR-011 | New service principal followed by authentication | 0 |  |  |
| COR-012 | New application secret followed by credential usage | 0 |  |  |
| COR-013 | New certificate followed by certificate authentication | 0 |  |  |
| COR-014 | New federated credential followed by authentication | 0 |  |  |
| COR-015 | Application permission grant followed by authentication to the associated resource | 0 |  |  |
| COR-016 | Application ownership change followed by unusual authentication | 0 |  |  |
| COR-017 | Service principal authentication followed by directory changes | 2 | svc-hr-connector |  |
| COR-018 | Suspicious user and service principal using the same IP | 1 | 192.0.2.90 |  |
| COR-019 | Suspicious user authentication, application credential change and workload authentication | 0 |  |  |
| COR-020 | Suspicious user authentication, application permission grant and workload authentication | 0 |  |  |
| SIN-001 | Password spraying | 14 | AS13335, AS20473, AS24940, distributed (residential proxies) |  |
| SIN-002 | Brute-force authentication | 0 |  |  |
| SIN-003 | Credential stuffing | 1 | 192.0.2.140 |  |
| SIN-004 | Successful authentication following repeated failures | 0 |  |  |
| SIN-005 | Compromised privileged account | 0 |  |  |
| SIN-006 | Compromised guest account | 1 | 192.0.2.88, dan.kowalski@fabrikam-supplies.com |  |
| SIN-007 | Dormant account authentication | 0 |  |  |
| SIN-008 | Disabled account authentication attempts | 1 | svc-sync-7f3a@contoso.com.au |  |
| SIN-009 | Emergency access account usage | 0 |  |  |
| SIN-010 | Authentication from malicious IP | 0 |  |  |
| SIN-011 | Impossible travel | 2 | 192.0.2.77, 192.0.2.88, dan.kowalski@fabrikam-supplies.com, jane.citizen@contoso.com.au |  |
| SIN-012 | Authentication from a new country | 3 | ben.nguyen@contoso.com.au, dan.kowalski@fabrikam-supplies.com, jane.citizen@contoso.com.au |  |
| SIN-013 | Authentication from an anonymous proxy | 69 | 192.0.2.10, 192.0.2.11, 192.0.2.12, 192.0.2.140, 192.0.2.150 … |  |
| SIN-014 | Authentication from an unexpected ASN | 4 | ben.nguyen@contoso.com.au, dan.kowalski@fabrikam-supplies.com, emily.ross@contoso.com.au, jane.citizen@contoso.com.au |  |
| SIN-015 | Authentication from an unfamiliar device | 5 | emily.ross@contoso.com.au, james.king@contoso.com.au, jane.citizen@contoso.com.au, sienna.baker@contoso.com.au, sophie.davis@contoso.com.au |  |
| SIN-016 | Authentication from an unmanaged device | 1 | svc-sync-7f3a@contoso.com.au |  |
| SIN-017 | Authentication from a non-compliant device | 4 | james.king@contoso.com.au, sophie.davis@contoso.com.au |  |
| SIN-018 | Suspicious legacy authentication | 65 | adam.kelly@contoso.com.au, adam.lee@contoso.com.au, adam.nguyen@contoso.com.au, amelia.wilson@contoso.com.au, andrew.martin@contoso.com.au … |  |
| SIN-019 | MFA fatigue | 0 |  |  |
| SIN-020 | Suspicious session or token use | 33 | archie.patel@contoso.com.au, cooper.scott@contoso.com.au, ella.green@contoso.com.au, ethan.wright@contoso.com.au, evie.clarke@contoso.com.au … |  |
| SPI-001 | Compromised client secret | 2 | Acme Meeting Rooms, svc-payroll-sync |  |
| SPI-002 | Compromised application certificate | 0 |  |  |
| SPI-003 | Service principal authentication brute force | 1 | 192.0.2.222 |  |
| SPI-004 | Authentication from a new IP | 5 | 192.0.2.200, 192.0.2.222, 192.0.2.90, 20.61.111.45, 20.70.14.9 … |  |
| SPI-005 | Authentication from a new country | 3 | Acme Meeting Rooms, svc-hr-connector, svc-payroll-sync |  |
| SPI-006 | Authentication from an unexpected ASN | 3 | Acme Meeting Rooms, svc-hr-connector, svc-payroll-sync |  |
| SPI-007 | Dormant service principal authentication | 0 |  |  |
| SPI-008 | Service principal accessing a new resource | 6 | Acme Meeting Rooms, svc-monitoring, svc-payroll-sync |  |
| SPI-009 | Newly added application credential used | 1 | svc-payroll-sync |  |
| SPI-010 | Abnormal authentication volume | 0 |  |  |
