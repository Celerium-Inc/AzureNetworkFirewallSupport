# Agent guide

Azure Functions that maintain a customer's Azure Firewall Policy, plus a separate function that forwards Event Hub logs to syslog. PowerShell only. Runtime auth is a service principal (`CLIENT_ID` / `CLIENT_SECRET`). A system-assigned managed identity is for hosting, not for the firewall calls.

## Layout

| Path | What it is |
|---|---|
| `Blocklist Integration/IP/` | Timer function. IP Groups `fw-blocklist-*` and rule collection group `CeleriumRuleCollectionGroup` (Blackhole DNAT priority 100, Blocked-IP priority 101). |
| `Blocklist Integration/Domain/` | Separate Function App. Writes collection `Celerium-Domain-Deny` at priority 102 into that same group. |
| `Event Hub Syslog Forwarder/` | Separate Function App. Event Hub to syslog. Not part of the blocklist. |
| `docs/Domain-Blocklist-Code-Reasoning.md` | Why the domain function is shaped the way it is. |
| `docs/Azure-Integrations-Guide.md` | Empty. Leave it empty. |
| `docs/Azure-Firewall-Domain-Blocking.md` | Empty. Leave it empty. |

Each function has `deploy.ps1`, `cleanup.ps1`, and `src/run.ps1`. Domain and IP do not import, dot-source, or publish each other. Hosting code in `deploy.ps1` is copied on purpose. A change to one does not move the other.

## Domain `run.ps1`

Unique behavior stays above the `DUPLICATED` banner. Copied helpers (log, HTTPS check, resource wait, REST retry, cloud endpoints, token) stay below it.

PowerShell defines a function only after execution reaches it. The timer entry point stays at the bottom of the file, after `Write-FunctionLog` and the other helpers.

The domain run does not create `CeleriumRuleCollectionGroup`. If the group is missing, log and return. Do not create `CeleriumDomainRuleCollectionGroup`. That group was never created in Azure.

Policy tier is `properties.sku.tier` on the firewall policy GET (`api-version=2024-07-01`). Use a top-level `sku.tier` only when the properties value is empty. The firewall resource has a top-level sku. The policy usually does not.

| Tier | What to write |
|---|---|
| Basic | `ApplicationRule`, HTTP 80 and HTTPS 443, `targetFqdns`. When `INCLUDE_WILDCARD_SUBDOMAINS` is true, write the feed name and `*.name`. |
| Standard, Premium | `NetworkRule`, TCP and UDP, destination ports `*`, `destinationFqdns` set to the exact feed name. Do not write wildcard destination FQDNs. This tier rejects them, including `*.example.com` and `*.www.example.com`, and one rejected name fails the whole PUT. |
| Anything else | Throw. Do not PUT. |

DNS proxy: if a network rule is required and `properties.dnsSettings.enableProxy` is not true, log a warning and still write. Do not turn DNS proxy on.

The domain PUT copies every collection whose name is not `Celerium-Domain-Deny`, then adds that collection. Leave the group's priority unchanged. An empty feed still writes the collection with `rules: []`.

The IP PUT rebuilds Blackhole and Blocked-IP. It must copy an existing collection named literally `Celerium-Domain-Deny` through unchanged. It does not fetch domains. Renaming the domain collection without the same change in the IP function makes the next IP run drop it.

`ConvertTo-Json` turns a one-element array into a bare string. `sourceAddresses`, `targetFqdns`, `destinationFqdns`, `destinationIpGroups`, `destinationPorts`, `ipProtocols`, and `destinationAddresses` must be repaired back into JSON arrays. Functions that return one array use the unary comma (`return ,$array`). Do not wrap those calls in `@()`.

Domain timer is `0 5-59/10 * * * *`, five minutes after the IP timer. Do not change the IP group's priority.

Feed URLs are complete. IP ends in `/ip`. Domain ends in `/domain`. `DOMAIN_BLKLIST_URL` wins. Otherwise the domain function uses `BLKLIST_URL`. Pointing the domain app at the `/ip` URL clears `Celerium-Domain-Deny`.

## Deploy and cleanup

`deploy.ps1` must `Set-AzContext` to the subscription from `Get-AzContext` before it reads the resource group. `Get-AzContext` can display a subscription that the next resource cmdlet does not query, especially for a managed identity.

`az functionapp deployment source config-zip` must receive `--subscription` with that same subscription id. Azure CLI does not follow the Az PowerShell context.

Domain cleanup removes the Function App and the `Celerium-Domain-Deny` collection only. It does not delete `CeleriumRuleCollectionGroup` or `fw-blocklist-*` IP Groups. IP cleanup deletes the whole group, which removes the domain collection too.

`Set-AzFirewallPolicyRuleCollectionGroup` is `-FirewallPolicyObject` on current Az.Network and `-AzureFirewallPolicy` on older builds. Check the installed command and pass the parameter it has.

IP Group deletion can fail with `IpGroupsHasFirewallPolicyReferences` after the rule collection group is already gone. Wait for the policy to finish updating and release the reference. Do not stop after a short retry.

## Secrets and docs

Do not commit client secrets, tokens, or connection strings. Do not paste them into docs or logs that get shared.

Do not fill `docs/Azure-Integrations-Guide.md` or `docs/Azure-Firewall-Domain-Blocking.md`. Those files are empty on purpose. Behavior changes belong in the function README and, for domain, `docs/Domain-Blocklist-Code-Reasoning.md`.
