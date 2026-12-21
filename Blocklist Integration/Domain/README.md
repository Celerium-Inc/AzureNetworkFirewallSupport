# Domain blocklist

A second Function App that writes domain Deny rules onto the same Firewall Policy the IP blocklist already uses. It does not import, dot-source, or publish the IP project. Hosting code in `deploy.ps1` is copied on purpose.

Why the function is shaped this way, which settings differ from the IP function, and the Azure models it writes: [docs/Domain-Blocklist-Code-Reasoning.md](../../docs/Domain-Blocklist-Code-Reasoning.md).

`src/run.ps1` keeps the domain behavior first. Logging, the HTTPS check, resource polling, REST retries, cloud endpoints, and the token request are copied underneath the `DUPLICATED` banner.

## What one run writes

One filter collection, `Celerium-Domain-Deny`, priority 102, action Deny, merged into the existing `CeleriumRuleCollectionGroup`. The function does not create that group. If the group is missing, the run logs and returns. The group's priority is left as it is. Other collections already on the group, including Blackhole and Blocked-IP, are copied onto the PUT.

The rule type follows the Firewall Policy SKU (`properties.sku.tier`):

| Tier | Rule |
|------|------|
| Basic | `ApplicationRule`. HTTP 80 and HTTPS 443. `targetFqdns` is the feed domain and `*.domain`. |
| Standard, Premium | `NetworkRule`. TCP and UDP, destination ports `*`. `destinationFqdns` is the exact feed name. Wildcard forms are not written. |

Source addresses come from `DOMAIN_SOURCE_ADDRESSES` (default `*`). Azure wildcards do not match the apex name, so Basic writes both forms when `INCLUDE_WILDCARD_SUBDOMAINS` is true. Standard and Premium network rules write the exact feed name only. This policy tier rejects wildcard destination FQDNs, including `*.example.com` and `*.www.example.com`, and one rejected name fails the whole update. Basic matches the HTTP Host header and TLS SNI only. Standard and Premium FQDN network rules do not match unless DNS proxy is already enabled on the policy. The function logs that and still writes. It does not turn DNS proxy on.

Azure evaluates DNAT, then network rules, then application rules. An outbound allow for port 80 or 443 written as a network rule is never tested against a Basic application deny. A network allow with a lower priority number than 102 can also match before the Standard or Premium domain deny.

A Firewall Policy allows 2 MB of rules in one rule collection group, or 1 MB when the policy was created before July 2022. If the PUT body is over 1.9 MB, the function drops trailing rules, writes what fits, and logs how many were dropped. A feed that returns no domains still PUTs the group with an empty rules array, which clears a previous list.

The timer is `0 5-59/10 * * * *` (minutes 5, 15, 25, 35, 45, 55), five minutes after the IP function. The run budget is 540 seconds. If the group is not `Succeeded`, the run waits up to 360 seconds and does not PUT when that wait times out. A PUT that is still `Updating` when the wait ends is logged and left for the next run.

## Feed lines

The Hyperdark URL is `https://<host>/blocklist/<id>/domain`. `<id>` is the same account or sensor UUID used for the IP app, whose URL ends in `/ip`. `DOMAIN_BLKLIST_URL` is fetched when it is set. Otherwise `BLKLIST_URL` is fetched. That fallback clears `Celerium-Domain-Deny` when `BLKLIST_URL` is the IP app's `/ip` URL, because every line is then rejected and the PUT writes no rules. Pass `-DomainBlocklistUrl` ending in `/domain`. With `ENFORCE_HTTPS_ONLY` true, the URL must be HTTPS.

A line is trimmed, lowercased, and one trailing dot is removed. It is kept when every label is 1–63 characters of `a-z`, `0-9`, or `-`, does not start or end with `-`, the name is at most 253 characters, there are at least two labels, and the last label contains a letter. Punycode (`xn--`) is kept. Blanks, `#` comments, `*`, `:`, `/`, spaces, and IPv4 addresses are dropped. Names are deduped after lowercasing. Reading stops at `MAX_TOTAL_DOMAINS`.

## App settings

`deploy.ps1` writes:

| Setting | Value |
|---------|--------|
| `AzureWebJobsStorage` | Storage connection string |
| `SUBSCRIPTION_ID` | Current context subscription |
| `RESOURCE_GROUP` | `-ResourceGroupName` |
| `POLICY_NAME` | `-FirewallPolicyName` |
| `TENANT_ID`, `CLIENT_ID`, `CLIENT_SECRET` | The service principal |
| `BLKLIST_URL` | `-BlocklistUrl` |
| `DOMAIN_BLKLIST_URL` | Only when `-DomainBlocklistUrl` was passed |
| `ENFORCE_HTTPS_ONLY` | `true` |
| `RULE_COLLECTION_GROUP_NAME` | `CeleriumRuleCollectionGroup` |
| `AZURE_CLOUD`, `AZURE_CLOUD_ENVIRONMENT` | `-AzureCloud` |
| `APPLICATIONINSIGHTS_CONNECTION_STRING`, `APPINSIGHTS_INSTRUMENTATIONKEY` | The insights component the script created |
| `FUNCTIONS_EXTENSION_VERSION` | `~4` |
| `AZURE_AUTHORITY_HOST`, `AZURE_ARM_ENDPOINT` | Only when those parameters were passed |

`run.ps1` also reads these, with defaults, and deploy does not set them: `MAX_TOTAL_DOMAINS` 10000, `MAX_DOMAINS_PER_RULE` 1000, `DOMAIN_COLLECTION_PRIORITY` 102, `DOMAIN_RULE_COLLECTION_NAME` `Celerium-Domain-Deny`, `DOMAIN_SOURCE_ADDRESSES` `*`, `INCLUDE_WILDCARD_SUBDOMAINS` true, `LOG_VERBOSITY` 2.

The IP function copies a collection named `Celerium-Domain-Deny` through its own PUT. Renaming `DOMAIN_RULE_COLLECTION_NAME` without the same change in the IP function makes the next IP run drop the domain collection. Cleanup removes `Celerium-Domain-Deny` by that literal name.

## Deploy

Required: `-ResourceGroupName`, `-Location`, `-FunctionAppName`, `-FirewallPolicyName`, `-TenantId`, `-ClientId`, `-ClientSecret`, `-BlocklistUrl`.

Optional: `-DomainBlocklistUrl`, `-AzureCloud`, `-AuthorityHost`, `-ArmEndpoint`, `-HostingPlan`, `-FlexInstanceMemoryMB`, `-AppServicePlanName`, `-AppServicePlanResourceGroup`, `-StorageAccountName`, `-StorageAccountResourceGroup`, `-VNetName`, `-VNetResourceGroup`, `-IntegrationSubnetName`, `-PrivateEndpointSubnetName`.

There is no `-FirewallName`. Hosting (`Auto`, `Classic`, `FlexConsumption`), secure storage, and the `ManagedBy=AzureNetworkFirewallSupport` tag follow the IP installer. The script publishes `src/` to `wwwroot/blocklist-domain/` and fails if `blocklist-domain` is not registered afterwards.

## Cleanup

Required: `-ResourceGroupName`, `-FunctionAppName`, `-FirewallPolicyName`. Optional: `-AzureCloud`.

It removes this Function App, the `Celerium-Domain-Deny` collection, the `<FunctionAppName>-plan` plan, and storage tagged `ManagedBy=AzureNetworkFirewallSupport`. A missing collection is success. It does not delete `CeleriumRuleCollectionGroup` or `fw-blocklist-*` IP Groups. IP cleanup deletes that whole group, which removes the domain collection with it.
