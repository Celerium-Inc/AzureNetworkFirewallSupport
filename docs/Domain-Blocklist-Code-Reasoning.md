# Domain blocklist: code reasoning and how it differs from IP

This is the reasoning behind `Blocklist Integration/Domain`. Deploy steps and the setting list stay in [Blocklist Integration/Domain/README.md](../Blocklist%20Integration/Domain/README.md). The project layout stays in [Azure-Firewall-Domain-Blocking.md](Azure-Firewall-Domain-Blocking.md). What each function reads and writes, in order, stays in [Azure-Integrations-Guide.md](Azure-Integrations-Guide.md).

Line numbers below are `Blocklist Integration/Domain/src/run.ps1` unless the IP file is named.

## Why this is a second Function App

The IP function already replaces one rule collection group on every run, and that replacement is most of a 540-second budget. A domain list does not fit in an IP Group. Putting both writers in one process would make one timer own two policy updates, and a failure in one would take down the other.

They still target the same Firewall Policy, because that policy is the customer's firewall. The domain list is the `Celerium-Domain-Deny` collection inside `CeleriumRuleCollectionGroup`, priority 102. The domain function copies every other collection on that group, including Blackhole and Blocked-IP, and replaces only `Celerium-Domain-Deny`. The IP function's PUT rebuilds Blackhole and Blocked-IP, so it also copies `Celerium-Domain-Deny` through unchanged. Without that copy, the next IP run would delete the domain collection. The domain function does not create the group. If the group is missing, the run returns.

The domain folder does not dot-source the IP folder. Logging, the HTTPS check, resource polling, REST retries, cloud endpoints, and the token request are copied under the `DUPLICATED` banner at line 307. `deploy.ps1` copies the hosting installer the same way. The two projects are allowed to look alike. A change to one does not move the other.

## Why each step in `run.ps1` is there

### Feed URL

Hyperdark serves both lists from one base URL. The id is an account UUID or a sensor UUID. The last path segment picks the list:

| Function | URL |
|---|---|
| IP | `https://<host>/blocklist/<id>/ip` |
| Domain | `https://<host>/blocklist/<id>/domain` |

`GET /blocklist/{id}` with no type returns both. `GET /blocklist/{id}/ip` and `GET /blocklist/{id}/domain` are the typed routes (`scoreboard.go`, type `ip` or `domain`). The Azure functions do not append `/ip` or `/domain`. Each app setting has to be the full URL, already ending in the right segment, and both URLs use the same host and the same id.

`DOMAIN_BLKLIST_URL` wins when it is set (line 9). Otherwise the domain function reads `BLKLIST_URL`. That fallback is only safe when `BLKLIST_URL` is already the `/domain` URL. The IP app's `BLKLIST_URL` ends in `/ip`. If the domain app is left pointing at that URL, every line fails `ConvertTo-NormalizedDomain`, the accepted count is 0, and the PUT writes an empty rules array, which clears `Celerium-Domain-Deny`. Pass `-DomainBlocklistUrl` ending in `/domain`. Do not reuse the IP app's URL.

The line filters stay in place as a second check. The IP function still drops anything that is not one IPv4 address. The domain function still drops anything `ConvertTo-NormalizedDomain` rejects. On the typed URLs those filters should drop nothing of the other kind, because Hyperdark already split the list.

`ENFORCE_HTTPS_ONLY` defaults to true, and deploy writes `true`. `Test-SecureUrl` rejects anything that does not start with `https://` before the request is opened.

### What a line has to look like

`ConvertTo-NormalizedDomain` (lines 27–50) is the whole accept/reject list. Each check exists because Azure would reject the PUT, or because the line is an IP the other function already owns.

| Check | Why |
|---|---|
| Trim, lowercase, strip one trailing dot | DNS names are case-insensitive, and a trailing dot is the DNS root. The feed and a hand-edited list should land on one string. |
| Reject `*`, `:`, `/`, and spaces | The function adds `*.domain` itself. A feed wildcard, a URL, an IPv6 address, or a CIDR must not be copied into `targetFqdns`. |
| Reject length over 253, a label outside 1–63, a label that starts or ends with `-`, or a label outside `[a-z0-9-]` | Those names are not legal DNS labels. Azure rejects them and the whole rule collection group update fails. |
| Reject fewer than two labels, and a last label with no letter | A single token is not a domain. A numeric last label is an IPv4 address that failed the regex, or something else that is not a TLD. |
| Reject a match of `^\d{1,3}(\.\d{1,3}){3}$` | That line belongs to the IP function. |
| Allow `xn--` | Punycode is normal letters, digits, and hyphens, so internationalized names pass without a special case. |

Blanks and `#` comments are dropped before normalization. Dedupe uses an ordinal `HashSet` after lowercasing, so `Example.com` and `example.com` become one entry. Reading stops at `MAX_TOTAL_DOMAINS` (default 10,000) so a huge feed cannot blow the rule collection group size limit on its own.

### Chunks, and why the wildcard is a second FQDN

`Split-DomainsIntoChunks` cuts the list into sequential slices of `MAX_DOMAINS_PER_RULE` (default 1,000). Each slice becomes one `ApplicationRule` named `blocked-domains-001`, `blocked-domains-002`, and so on. Azure has no IP Group equivalent for a customer FQDN list, so the names have to sit on the rule. One rule with tens of thousands of FQDNs makes a body Azure will not accept, and a failure is the whole group. Chunks keep a single bad rule from being the only shape the PUT can take, and they give the size guard something to drop.

`New-DomainApplicationRule` writes the apex and, when `INCLUDE_WILDCARD_SUBDOMAINS` is true (the default), `*.domain`. An Azure Firewall wildcard matches subdomains and does not match the apex, so blocking `example.com` does not block `a.example.com`, and blocking `*.example.com` does not block `example.com`. Both forms are required for "this name and everything under it" on a Basic application rule. Standard and Premium network rules write the exact feed name only. Wildcard destination FQDNs, including `*.example.com`, are rejected on that policy tier and one rejected name fails the whole update. The protocols on every Basic rule are HTTP 80 and HTTPS 443. Application rules match the HTTP Host header and TLS SNI. Other ports are outside what this rule can see.

`sourceAddresses` is `*`. The blocklist is a tenant-wide deny, same idea as the IP function's `sourceAddresses = *`.

### PowerShell array unrolling, and `ConvertTo-Json`

Two PowerShell behaviors would corrupt the body if they were left alone.

`Get-BlocklistDomains` and `Split-DomainsIntoChunks` return with the unary comma (`,$array`). Without it, a one-element array is unrolled into the element. The caller would then count one domain as one chunk, or one chunk as one domain. The comment at lines 207–208 says the same thing: wrapping the call in `@()` counts the array as one item instead of its elements.

`ConvertTo-Json` writes a one-element array as a bare JSON string. `sourceAddresses` is always `@("*")`, so it would be serialized as `"sourceAddresses":"*"` and Azure would reject the rule. `targetFqdns` has the same problem when a chunk holds one domain and wildcards are off. `ConvertTo-FirewallJson` (lines 105–115) rewrites those two fields back into JSON arrays. It does not try to fix every field, only the two that are one element often enough to matter.

### The 1.9 MB guard

A Firewall Policy allows about 2 MB of rules in one rule collection group, and 1 MB when the policy was created before July 2022. `New-DomainRuleCollectionBody` serializes the group, counts UTF-8 bytes, and while the body is over 1,900,000 bytes it drops the last rule and serializes again. It logs how many rules were dropped. The guard is inside the function because deploy cannot know the feed size. Defaults of 10,000 domains times two FQDN forms are on the order of half a megabyte, so the guard is for a larger feed or a policy that is still on the 1 MB limit. Dropping trailing rules means the first N domains are enforced and the rest are absent until the feed shrinks or the cap is lowered. That is logged at Warning.

An empty feed still builds the group and PUTs it with no rules (lines 213–216). The PUT replaces the group, so an empty rules array clears a previous deny list. Leaving the old rules in place after the feed went empty would keep blocking names that are no longer on the list.

### Waiting, retries, and the 540-second budget

`host.json` sets `functionTimeout` to 10 minutes. The script stops itself at 540 seconds so a retry still has time to notice it should quit. The retry loop also refuses to start an attempt when fewer than 90 seconds remain (lines 248–252).

Before the PUT, the function GETs the group. A 404 means this run will create it. Any other error is thrown. If the group exists and `provisioningState` is not `Succeeded`, the run waits up to 360 seconds. If that wait times out, the run returns without a PUT. Writing over a group that is still `Updating` is what produces `FirewallPolicyRuleCollectionGroupUpdateNotAllowedWhenUpdatingOrDeleting`.

The PUT itself has three attempts. The delay is `floor(10 * 1.5^(attempt-1))` seconds. That specific error waits `min(30 * attempt, 60)` seconds and tries again, because the other writer is usually the IP function updating the same policy. A wait that ends while the state is still `Updating` is logged and treated as success: Azure finishes the update, and the next run will not PUT until it sees `Succeeded`.

The timer in `function.json` is `0 5-59/10 * * * *` (minutes 5, 15, 25, 35, 45, 55). The IP timer is `0 */10 * * * *` (minutes 0, 10, 20, 30, 40, 50). The five-minute offset is the first defense against both functions starting a policy update together. The retry above is the second. `function.json` also sets an exclusive singleton lock and `maxConcurrentCalls` 1, so a slow run does not overlap the next one of the same function. `host.json` sets `extensions.timer.schedule.maxConcurrentRuns` to 1 for the same reason.

## Configurations that differ from the IP function

`src/host.json`, `src/profile.ps1`, and `src/requirements.psd1` are the same in both projects. `profile.ps1` is a no-op so the platform template does not call `Connect-AzAccount -Identity`. Runtime auth is the service principal. `requirements.psd1` installs no modules. `managedDependency` is false. Deploy still enables a system-assigned managed identity on the Function App for Defender for Cloud. The function code does not use it.

| | Domain | IP |
|---|---|---|
| Function name | `blocklist-domain`, published to `wwwroot/blocklist-domain/` | `blocklist`, published to `wwwroot/blocklist/` |
| Timer | `0 5-59/10 * * * *` | `0 */10 * * * *` |
| Feed URL | `https://<host>/blocklist/<id>/domain`, in `DOMAIN_BLKLIST_URL` (else `BLKLIST_URL` only when that value already ends in `/domain`) | `https://<host>/blocklist/<id>/ip`, in `BLKLIST_URL` |
| Lines kept | Names accepted by `ConvertTo-NormalizedDomain` | IPv4, each octet 0–255. CIDR, comments, domains, and IPv6 are dropped |
| Cap | `MAX_TOTAL_DOMAINS` 10000, `MAX_DOMAINS_PER_RULE` 1000 | `MAX_TOTAL_IPS` 50000, `MAX_IPS_PER_GROUP` 5000, `MAX_IP_GROUPS` 10 |
| Where the list is stored | `Celerium-Domain-Deny` inside `CeleriumRuleCollectionGroup`. Basic uses `targetFqdns`. Standard and Premium use `destinationFqdns` | `Microsoft.Network/ipGroups` named `fw-blocklist-001` onward, then referenced |
| Policy group | `CeleriumRuleCollectionGroup`. The domain run does not change the group's priority | `CeleriumRuleCollectionGroup`, priority 100 (`GROUP_RULE_PRIORITY`) |
| Collections in that group | Adds or replaces `Celerium-Domain-Deny`, filter, `Deny`, priority 102. Copies the other collections through | `Blackhole` (NAT, `Dnat`, priority 100) and `Blocked-IP` (filter, `Deny`, priority 101). Copies `Celerium-Domain-Deny` through when it is already there |
| Rule model | Basic: `ApplicationRule`, HTTP 80, HTTPS 443. Standard and Premium: `NetworkRule`, TCP and UDP, destination ports `*` | `NetworkRule` `blocked-IPs-outbound`. `ipProtocols` `Any`, destination ports `*`, `destinationIpGroups` |
| Customer rules inside the group | Copied through. The domain PUT replaces only `Celerium-Domain-Deny` | `Blackhole` rules are read and copied onto the new body. Customers add DNAT rules there |
| Extra resources deleted when the list shrinks | None. The next PUT replaces the group | IP Groups past the current count are deleted |
| Empty feed | PUT with `rules: []`, which clears the deny | Blocked-IP is written with an empty rules array when there are no groups |
| Body repair | `ConvertTo-FirewallJson` forces one-element address, port, protocol, and FQDN fields to stay arrays | `Repair-FirewallJsonArrays` does the same on the IP PUT so a copied domain collection is not unwrapped |
| Size guard | Drop trailing rules above 1,900,000 UTF-8 bytes | IP Group size and group count caps, not a byte guard on the rule body |
| API version on the policy PUT | `2024-07-01` for the group and for `Wait-ForResourceState` | Policy GET and PUT hardcode `2024-07-01`. `$script:apiVersion` is `2024-01-01` and is the default for `Invoke-AzureRestMethod`. IP Group calls use `2024-07-01` as well |
| `FIREWALL_NAME` | Not a parameter and not an app setting. The function addresses the policy, not the firewall resource | Required `-FirewallName`, written as `FIREWALL_NAME`. `run.ps1` loads it and does not use it on the update path |
| Group name setting | `RULE_COLLECTION_GROUP_NAME`, default `CeleriumRuleCollectionGroup` | `RULE_COLLECTION_GROUP_NAME` |
| Cleanup | Deletes this Function App and the `Celerium-Domain-Deny` collection. A missing collection is success. Does not delete the group or `fw-blocklist-*` | Deletes `CeleriumRuleCollectionGroup` and every `fw-blocklist-*` IP Group. That group delete also removes `Celerium-Domain-Deny` |
| Deploy parameter the other does not have | `-DomainBlocklistUrl` | `-FirewallName` |

Settings both deploys write the same way: `AzureWebJobsStorage`, `SUBSCRIPTION_ID`, `RESOURCE_GROUP`, `POLICY_NAME`, `TENANT_ID`, `CLIENT_ID`, `CLIENT_SECRET`, `BLKLIST_URL`, `ENFORCE_HTTPS_ONLY=true`, `AZURE_CLOUD`, `AZURE_CLOUD_ENVIRONMENT`, Application Insights, `FUNCTIONS_EXTENSION_VERSION=~4`. `AZURE_AUTHORITY_HOST` and `AZURE_ARM_ENDPOINT` only when those parameters were passed. Hosting (`Auto`, `Classic`, `FlexConsumption`), secure storage, and the `ManagedBy=AzureNetworkFirewallSupport` tag are the copied installer, not a domain-specific choice.

`run.ps1` reads these with defaults, and domain deploy does not set them: `MAX_TOTAL_DOMAINS`, `MAX_DOMAINS_PER_RULE`, `DOMAIN_COLLECTION_PRIORITY` 102, `DOMAIN_RULE_COLLECTION_NAME` `Celerium-Domain-Deny`, `DOMAIN_SOURCE_ADDRESSES` `*`, `INCLUDE_WILDCARD_SUBDOMAINS`, `LOG_VERBOSITY`. The IP function preserves the literal collection name `Celerium-Domain-Deny`. Changing `DOMAIN_RULE_COLLECTION_NAME` without the same change in the IP function makes the next IP run drop the domain collection. Cleanup removes that same literal name.

The collection priority 102 sits after Blocked-IP at 101. That orders two network denies. It does not put a Basic application rule ahead of network rules. Azure processes threat intelligence, then DNAT, then network rules, then application rules. A network allow on port 80 or 443 is a match, and a Basic `Celerium-Domain-Deny` application rule is never evaluated for that flow. A network allow whose collection priority is lower than 102 is a match before the Standard or Premium domain deny. `Blocked-IP` does not close either gap: it matches destination IP Groups, not Host, SNI, or destination FQDN.

## Azure functions, models, and links

### Functions in this repo

| Function | Project | Trigger | What it writes |
|---|---|---|---|
| `blocklist-domain` | [Domain/src/run.ps1](../Blocklist%20Integration/Domain/src/run.ps1), [function.json](../Blocklist%20Integration/Domain/src/function.json) | Timer, minutes 5, 15, 25, 35, 45, 55 | `Celerium-Domain-Deny` inside `CeleriumRuleCollectionGroup` |
| `blocklist` | [IP/src/run.ps1](../Blocklist%20Integration/IP/src/run.ps1), [function.json](../Blocklist%20Integration/IP/src/function.json) | Timer, every 10 minutes on the hour | `fw-blocklist-*` IP Groups and `CeleriumRuleCollectionGroup` |

Timer binding, singleton, and the 10-minute host timeout: [Azure Functions timer trigger](https://learn.microsoft.com/en-us/azure/azure-functions/functions-bindings-timer). PowerShell worker, `host.json`, and `profile.ps1`: [Azure Functions PowerShell developer reference](https://learn.microsoft.com/en-us/azure/azure-functions/functions-reference-powershell).

### Domain PUT

`Update-DomainRuleCollectionGroup` sends:

`PUT {AZURE_ARM_ENDPOINT}/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/{RESOURCE_GROUP}/providers/Microsoft.Network/firewallPolicies/{POLICY_NAME}/ruleCollectionGroups/{RULE_COLLECTION_GROUP_NAME}?api-version=2024-07-01`

The run reads `properties.sku.tier` from the policy first, and uses a top-level `sku.tier` only when that value is empty. `Basic` selects application rules. `Standard` and `Premium` select network rules. Any other tier throws and does not PUT.

The body keeps the group's current priority and every collection except `Celerium-Domain-Deny`, then writes that collection:

| JSON field | Value the function sends | Model |
|---|---|---|
| `properties.priority` | The priority already on the group | Not changed by the domain run |
| `Celerium-Domain-Deny` `ruleCollectionType` | `FirewallPolicyFilterRuleCollection` | Filter collection, not a NAT collection |
| `action.type` | `Deny` | |
| `name` | `Celerium-Domain-Deny`, or `DOMAIN_RULE_COLLECTION_NAME` | The IP function preserves the literal default name |
| `priority` | 102, or `DOMAIN_COLLECTION_PRIORITY` | Priority inside this group |
| Basic `rules[].ruleType` | `ApplicationRule` | [Application rules](https://learn.microsoft.com/en-us/azure/firewall/policy-rule-sets#application-rules). HTTP 80 and HTTPS 443 only |
| Basic `rules[].targetFqdns` | Apex, and `*.apex` when wildcards are on | [FQDN wildcards](https://learn.microsoft.com/en-us/azure/firewall/policy-rule-sets#fqdns-and-wildcards) do not match the apex |
| Standard and Premium `rules[].ruleType` | `NetworkRule` | TCP and UDP, `destinationPorts` `*`, exact `destinationFqdns` only |
| `rules[].sourceAddresses` | `DOMAIN_SOURCE_ADDRESSES`, default `["*"]` | Must stay a JSON array |
| `rules[].name` | `blocked-domains-001` and up | |

REST operation for that PUT: [Firewall Policy Rule Collection Groups - Create Or Update (2024-07-01)](https://learn.microsoft.com/en-us/rest/api/virtualnetwork/firewall-policy-rule-collection-groups/create-or-update?view=rest-virtualnetwork-2024-07-01).

ARM shape of the same resource: [Microsoft.Network/firewallPolicies/ruleCollectionGroups](https://learn.microsoft.com/en-us/azure/templates/microsoft.network/firewallpolicies/rulecollectiongroups).

Processing order that makes a network allow skip a Basic application deny, and an earlier network allow skip the Standard or Premium FQDN deny: [Azure Firewall rule processing](https://learn.microsoft.com/en-us/azure/firewall/rule-processing).

Group size the 1.9 MB guard is aimed at: [Azure Firewall limits](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits#azure-firewall-limits). Policies created before July 2022 are on the 1 MB group limit.

### IP PUT, for the fields the domain function does not send

The IP function writes two resource types. The domain function writes neither of these.

IP Groups:

`PUT {arm}/subscriptions/{id}/resourceGroups/{rg}/providers/Microsoft.Network/ipGroups/fw-blocklist-00N?api-version=2024-07-01`

[IP Groups](https://learn.microsoft.com/en-us/azure/firewall/ip-groups) and the REST operation [Ip Groups - Create Or Update (2024-07-01)](https://learn.microsoft.com/en-us/rest/api/virtualnetwork/ip-groups/create-or-update?view=rest-virtualnetwork-2024-07-01).

Rule collection group `CeleriumRuleCollectionGroup`, same REST operation as the domain group, with a different body:

| JSON field | Value the IP function sends | Model |
|---|---|---|
| `properties.priority` | 100 | Same property as the domain group. Different number so both groups can exist |
| First collection `ruleCollectionType` | `FirewallPolicyNatRuleCollection` | NAT, not filter |
| First collection `action.type` | `Dnat` | Name `Blackhole`, priority 100. Rules copied from the existing group |
| Second collection `ruleCollectionType` | `FirewallPolicyFilterRuleCollection` | Name `Blocked-IP`, `Deny`, priority 101 |
| `rules[].ruleType` | `NetworkRule` | [Network rules](https://learn.microsoft.com/en-us/azure/firewall/policy-rule-sets#network-rules) |
| `rules[].destinationIpGroups` | Resource ids of `fw-blocklist-*` | Not `targetFqdns` |
| `rules[].ipProtocols` / `destinationPorts` | `Any` / `*` | Not HTTP 80 and HTTPS 443 |

### Token

Both functions POST client credentials to `{AZURE_AUTHORITY_HOST}/{TENANT_ID}/oauth2/v2.0/token` with `scope={AZURE_ARM_ENDPOINT}/.default`. Public cloud defaults are `https://login.microsoftonline.com` and `https://management.azure.com`. Azure Government defaults are `https://login.microsoftonline.us` and `https://management.usgovcloudapi.net`. [OAuth 2.0 client credentials](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow).

The service principal needs rights to create and update the policy's rule collection groups. The IP principal also needs rights on `Microsoft.Network/ipGroups` in the resource group. The domain principal does not.
