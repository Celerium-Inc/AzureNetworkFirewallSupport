# Domain blocklist function. Unique behavior is this file above the DUPLICATED banner.
# Helpers below that banner are copied from the IP function and are not imported from it.

param($Timer)

$subscriptionId = $env:SUBSCRIPTION_ID
$resourceGroup = $env:RESOURCE_GROUP
$policyName = $env:POLICY_NAME
$blocklistUrl = if ($env:DOMAIN_BLKLIST_URL) { $env:DOMAIN_BLKLIST_URL } else { $env:BLKLIST_URL }

$maxTotalDomains = if ($env:MAX_TOTAL_DOMAINS) { [int]$env:MAX_TOTAL_DOMAINS } else { 10000 }
$maxDomainsPerRule = if ($env:MAX_DOMAINS_PER_RULE) { [int]$env:MAX_DOMAINS_PER_RULE } else { 1000 }
$ruleCollectionGroupName = if ($env:RULE_COLLECTION_GROUP_NAME) { $env:RULE_COLLECTION_GROUP_NAME } else { "CeleriumRuleCollectionGroup" }
$domainRuleCollectionName = if ($env:DOMAIN_RULE_COLLECTION_NAME) { $env:DOMAIN_RULE_COLLECTION_NAME } else { "Celerium-Domain-Deny" }
$domainCollectionPriority = if ($env:DOMAIN_COLLECTION_PRIORITY) { [int]$env:DOMAIN_COLLECTION_PRIORITY } else { 102 }
if ($env:DOMAIN_SOURCE_ADDRESSES) {
    $domainSourceAddresses = @($env:DOMAIN_SOURCE_ADDRESSES -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}
else {
    $domainSourceAddresses = @('*')
}
$includeWildcardSubdomains = if ($env:INCLUDE_WILDCARD_SUBDOMAINS) { [System.Convert]::ToBoolean($env:INCLUDE_WILDCARD_SUBDOMAINS) } else { $true }
$enforceHttpsOnly = if ($env:ENFORCE_HTTPS_ONLY) { [System.Convert]::ToBoolean($env:ENFORCE_HTTPS_ONLY) } else { $true }

$global:LogVerbosity = if ($env:LOG_VERBOSITY) { [int]$env:LOG_VERBOSITY } else { 2 }
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$script:apiVersion = "2024-07-01"
$script:ipv4Regex = [regex]'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
$script:maxRuleCollectionBytes = 1900000

# Returns the canonical domain, or $null when the line is not one.
function ConvertTo-NormalizedDomain {
    param([string]$Value)

    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $name = $Value.Trim().ToLowerInvariant()
    if ($name.EndsWith('.')) {
        $name = $name.Substring(0, $name.Length - 1)
    }
    if ([string]::IsNullOrWhiteSpace($name)) { return $null }
    if ($name.Contains('*') -or $name.Contains(':') -or $name.Contains('/') -or $name.Contains(' ')) { return $null }
    if ($name.Length -gt 253) { return $null }
    if ($script:ipv4Regex.IsMatch($name)) { return $null }

    $labels = $name.Split('.')
    if ($labels.Count -lt 2) { return $null }
    foreach ($label in $labels) {
        if ($label.Length -lt 1 -or $label.Length -gt 63) { return $null }
        if ($label.StartsWith('-') -or $label.EndsWith('-')) { return $null }
        if ($label -notmatch '^[a-z0-9-]+$') { return $null }
    }
    if ($labels[-1] -notmatch '[a-z]') { return $null }
    return $name
}

function Get-BlocklistDomains {
    param([string]$Url)

    if (-not (Test-SecureUrl -Url $Url)) {
        throw "Insecure URL detected. When ENFORCE_HTTPS_ONLY is enabled, only HTTPS URLs are allowed."
    }

    $request = [System.Net.WebRequest]::Create($Url)
    $response = $request.GetResponse()
    $reader = [System.IO.StreamReader]::new($response.GetResponseStream())
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $domains = [System.Collections.Generic.List[string]]::new()

    try {
        while (-not $reader.EndOfStream -and $domains.Count -lt $maxTotalDomains) {
            $line = $reader.ReadLine()
            if ($null -eq $line) { continue }
            $trimmed = $line.Trim()
            if ($trimmed.Length -eq 0 -or $trimmed.StartsWith('#')) { continue }
            $domain = ConvertTo-NormalizedDomain -Value $trimmed
            if ($domain -and $seen.Add($domain)) {
                $domains.Add($domain)
            }
        }
    }
    finally {
        $reader.Close()
        $response.Close()
    }

    return ,$domains.ToArray()
}

function Split-DomainsIntoChunks {
    param(
        [string[]]$Domains,
        [int]$ChunkSize
    )

    $chunks = [System.Collections.Generic.List[object]]::new()
    if (-not $Domains -or $Domains.Count -eq 0) {
        return ,$chunks.ToArray()
    }

    for ($i = 0; $i -lt $Domains.Count; $i += $ChunkSize) {
        $take = [Math]::Min($ChunkSize, $Domains.Count - $i)
        $slice = @($Domains | Select-Object -Skip $i -First $take)
        $chunks.Add([string[]]$slice)
    }

    return ,$chunks.ToArray()
}

function ConvertTo-FirewallJson {
    param($Body)

    $json = $Body | ConvertTo-Json -Depth 30 -Compress
    # ConvertTo-Json writes a one-element array as a bare string. These fields must stay arrays.
    foreach ($field in @('sourceAddresses', 'targetFqdns', 'destinationFqdns', 'destinationIpGroups', 'destinationPorts', 'ipProtocols', 'destinationAddresses')) {
        $pattern = '"' + $field + '":"((?:\\.|[^"\\])*)"'
        $json = [regex]::Replace($json, $pattern, '"' + $field + '":["$1"]')
    }
    return $json
}

function Get-DomainFqdns {
    param(
        [string[]]$Domains,
        [ValidateSet('Application', 'Network')]
        [string]$Kind
    )

    $fqdns = [System.Collections.Generic.List[string]]::new()
    foreach ($domain in $Domains) {
        $fqdns.Add($domain)
        # Network destination FQDNs reject wildcards on this policy tier, including
        # *.example.com. One rejected name fails the whole update, so only application
        # rules receive the wildcard form.
        if ($Kind -eq 'Application' -and $includeWildcardSubdomains) {
            $fqdns.Add("*.$domain")
        }
    }

    return ,$fqdns.ToArray()
}

function New-DomainRule {
    param(
        [int]$Index,
        [string[]]$Domains,
        [ValidateSet('Application', 'Network')]
        [string]$Kind
    )

    $fqdns = Get-DomainFqdns -Domains $Domains -Kind $Kind
    $name = "blocked-domains-{0:D3}" -f ($Index + 1)
    if ($Kind -eq 'Application') {
        return @{
            ruleType        = "ApplicationRule"
            name            = $name
            sourceAddresses = [string[]]$domainSourceAddresses
            protocols       = @(
                @{ protocolType = "Http"; port = 80 },
                @{ protocolType = "Https"; port = 443 }
            )
            targetFqdns     = [string[]]$fqdns
        }
    }

    return @{
        ruleType         = "NetworkRule"
        name             = $name
        ipProtocols      = @("TCP", "UDP")
        sourceAddresses  = [string[]]$domainSourceAddresses
        destinationFqdns = [string[]]$fqdns
        destinationPorts = @("*")
    }
}

function New-MergedRuleCollectionJson {
    param(
        $ExistingGroup,
        [object[]]$Chunks,
        [ValidateSet('Application', 'Network')]
        [string]$Kind
    )

    $rules = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $Chunks.Count; $i++) {
        $rules.Add((New-DomainRule -Index $i -Domains $Chunks[$i] -Kind $Kind))
    }

    $kept = [System.Collections.Generic.List[object]]::new()
    if ($ExistingGroup.properties.ruleCollections) {
        foreach ($collection in @($ExistingGroup.properties.ruleCollections)) {
            if ($collection.name -ne $domainRuleCollectionName) {
                $kept.Add($collection)
            }
        }
    }

    $dropped = 0
    while ($true) {
        $domainCollection = @{
            ruleCollectionType = "FirewallPolicyFilterRuleCollection"
            action             = @{ type = "Deny" }
            name               = $domainRuleCollectionName
            priority           = $domainCollectionPriority
            rules              = @($rules.ToArray())
        }
        $collections = [System.Collections.Generic.List[object]]::new()
        foreach ($collection in $kept) { $collections.Add($collection) }
        $collections.Add($domainCollection)
        $body = @{
            properties = @{
                priority        = $ExistingGroup.properties.priority
                ruleCollections = $collections.ToArray()
            }
        }
        $json = ConvertTo-FirewallJson -Body $body
        $bytes = [System.Text.Encoding]::UTF8.GetByteCount($json)
        if ($bytes -le $script:maxRuleCollectionBytes -or $rules.Count -eq 0) {
            if ($dropped -gt 0) {
                Write-FunctionLog "Domain rule collection was $bytes bytes after dropping $dropped trailing rule(s) to stay under $($script:maxRuleCollectionBytes) bytes." -Level "Warning"
            }
            return $json
        }
        $rules.RemoveAt($rules.Count - 1)
        $dropped++
    }
}

function Get-DomainRuleKind {
    param([string]$Tier)

    switch ($Tier) {
        'Basic' { return 'Application' }
        'Standard' { return 'Network' }
        'Premium' { return 'Network' }
        default {
            throw "Firewall Policy '$policyName' tier is '$Tier'. Domain blocking supports Basic, Standard, and Premium."
        }
    }
}

function Update-DomainRuleCollectionGroup {
    param(
        [string]$Token,
        [string]$JsonBody
    )

    $url = "$($script:armEndpoint)/subscriptions/$subscriptionId/resourceGroups/$resourceGroup/providers/Microsoft.Network/firewallPolicies/$policyName/ruleCollectionGroups/${ruleCollectionGroupName}?api-version=$($script:apiVersion)"
    return Invoke-RestMethod -Method Put -Uri $url `
        -Headers @{
            "Authorization" = "Bearer $Token"
            "Content-Type"  = "application/json"
        } `
        -Body $JsonBody `
        -ContentType "application/json"
}

function Invoke-DomainUpdate {
    param([string]$Token)

    $startTime = Get-Date
    $maxTotalTimeSeconds = 540

    if ([string]::IsNullOrWhiteSpace($blocklistUrl)) {
        throw "BLKLIST_URL (or DOMAIN_BLKLIST_URL) is not set."
    }

    Write-FunctionLog "Fetching domains from $blocklistUrl"
    # These two functions return with the unary comma so a single array stays one object.
    # Wrapping the call in @() would count that array as one item instead of its elements.
    $domains = Get-BlocklistDomains -Url $blocklistUrl
    Write-FunctionLog "Accepted $($domains.Count) domains (cap $maxTotalDomains)"

    $chunks = Split-DomainsIntoChunks -Domains $domains -ChunkSize $maxDomainsPerRule
    if ($domains.Count -eq 0) {
        $chunks = @()
        Write-FunctionLog "No domains to block. The domain rule collection will be written with no rules." -Level "Warning"
    }
    Write-FunctionLog "Split into $($chunks.Count) rule(s) of at most $maxDomainsPerRule domains"

    $policyUrl = "$($script:armEndpoint)/subscriptions/$subscriptionId/resourceGroups/$resourceGroup/providers/Microsoft.Network/firewallPolicies/${policyName}?api-version=$($script:apiVersion)"
    $policy = Invoke-RestMethod -Method Get -Uri $policyUrl -Headers @{ Authorization = "Bearer $Token" }
    # 2024-07-01 returns the policy tier at properties.sku.tier. The firewall
    # resource has a top-level sku; this policy usually does not.
    $tier = [string]$policy.properties.sku.tier
    if ([string]::IsNullOrWhiteSpace($tier)) {
        $tier = [string]$policy.sku.tier
    }
    $kind = Get-DomainRuleKind -Tier $tier
    if ($kind -eq 'Network' -and -not $policy.properties.dnsSettings.enableProxy) {
        Write-FunctionLog "DNS proxy is not enabled on policy $policyName. FQDN network rules do not match until it is enabled." -Level "Warning"
    }
    if ($kind -eq 'Network' -and $includeWildcardSubdomains) {
        Write-FunctionLog "Network rules write exact feed names only. This policy tier rejects wildcard destination FQDNs."
    }
    Write-FunctionLog "Policy tier $tier uses $kind rules in collection $domainRuleCollectionName"

    $groupUrl = "$($script:armEndpoint)/subscriptions/$subscriptionId/resourceGroups/$resourceGroup/providers/Microsoft.Network/firewallPolicies/$policyName/ruleCollectionGroups/$ruleCollectionGroupName"
    try {
        $existing = Invoke-RestMethod -Method Get -Uri "${groupUrl}?api-version=$($script:apiVersion)" -Headers @{ Authorization = "Bearer $Token" }
        $state = $existing.properties.provisioningState
        Write-FunctionLog "$ruleCollectionGroupName exists in state: $state"
        if ($state -ne "Succeeded") {
            $waited = Wait-ForResourceState -ResourceId $existing.id -Token $Token -DesiredState "Succeeded" -MaxWaitTimeSeconds 360
            if ($waited.timeoutOccurred) {
                Write-FunctionLog "$ruleCollectionGroupName is still updating. This run will not PUT over it." -Level "Warning"
                return
            }
            $existing = Invoke-RestMethod -Method Get -Uri "${groupUrl}?api-version=$($script:apiVersion)" -Headers @{ Authorization = "Bearer $Token" }
        }
    }
    catch {
        $status = $_.Exception.Response.StatusCode.value__
        if ($status -eq 404) {
            Write-FunctionLog "$ruleCollectionGroupName is not on this policy yet. This run will not create it." -Level "Warning"
            return
        }
        throw
    }

    $json = New-MergedRuleCollectionJson -ExistingGroup $existing -Chunks $chunks -Kind $kind
    $maxRetries = 3
    $baseRetryDelay = 10
    $success = $false

    for ($attemptNo = 1; $attemptNo -le $maxRetries; $attemptNo++) {
        $elapsedSeconds = ((Get-Date) - $startTime).TotalSeconds
        $remainingSeconds = $maxTotalTimeSeconds - $elapsedSeconds
        if ($remainingSeconds -lt 90) {
            Write-FunctionLog "Only $([math]::Floor($remainingSeconds)) seconds left in the 540-second budget. Stopping rule collection retries." -Level "Warning"
            break
        }

        try {
            if ($attemptNo -gt 1) {
                $delay = [math]::Floor($baseRetryDelay * [math]::Pow(1.5, ($attemptNo - 1)))
                Write-FunctionLog "Retrying domain rule collection update (attempt $attemptNo of $maxRetries, waiting $delay seconds)..." -Level "Warning"
                Start-Sleep -Seconds $delay
            }

            $result = Update-DomainRuleCollectionGroup -Token $Token -JsonBody $json
            $status = Wait-ForResourceState -ResourceId $result.id -Token $Token -MaxWaitTimeSeconds 360 -InitialRetryIntervalSeconds 10 -BackoffMultiplier 1.3
            if ($status.timeoutOccurred -and $status.properties.provisioningState -eq "Updating") {
                Write-FunctionLog "Domain rule collection update is still in progress. Azure will finish it. The next run waits for Succeeded before writing." -Level "Warning"
            }
            $success = $true
            break
        }
        catch {
            $errorMessage = $_.ToString()
            if ($errorMessage -like "*Timed out waiting for resource to reach state*" -and $errorMessage -like "*Last known state: Updating*") {
                Write-FunctionLog "Domain rule collection update timed out while still Updating. The next run will check it." -Level "Warning"
                $success = $true
                break
            }
            if ($errorMessage -like "*FirewallPolicyRuleCollectionGroupUpdateNotAllowedWhenUpdatingOrDeleting*") {
                $waitTime = [Math]::Min(60, 30 * $attemptNo)
                Write-FunctionLog "Policy update is still in progress. Waiting $waitTime seconds." -Level "Warning"
                Start-Sleep -Seconds $waitTime
                continue
            }
            Write-FunctionLog "Error updating domain rule collection (attempt $attemptNo): $errorMessage" -Level "Error"
            if ($attemptNo -eq $maxRetries) { throw }
        }
    }

    $durationSeconds = [math]::Floor(((Get-Date) - $startTime).TotalSeconds)
    Write-FunctionLog "Domain update finished. domains=$($domains.Count) rules=$($chunks.Count) seconds=$durationSeconds completed=$success"
}

# The timer entry point is at the bottom of this file. PowerShell defines a
# function only after execution reaches it, and the helpers live below.

# =============================================================================
# DUPLICATED FROM Blocklist Integration/IP/src/run.ps1
# Logging, the HTTPS check, waiting for a resource, REST retries, the cloud
# endpoints, and the client-credentials token. Not imported. Kept below the
# domain behavior so that part can be read on its own.
# =============================================================================

function Initialize-AzureCloudEndpoints {
    $script:authorityHost = if ($env:AZURE_AUTHORITY_HOST) { $env:AZURE_AUTHORITY_HOST } else { $null }
    $script:armEndpoint = if ($env:AZURE_ARM_ENDPOINT) { $env:AZURE_ARM_ENDPOINT } else { $null }
    if (-not $script:authorityHost -or -not $script:armEndpoint) {
        $cloudInput = if ($env:AZURE_CLOUD) { $env:AZURE_CLOUD } elseif ($env:AZURE_CLOUD_ENVIRONMENT) { $env:AZURE_CLOUD_ENVIRONMENT } else { "AzurePublicCloud" }
        $cloud = $cloudInput.ToLower()
        switch ($cloud) {
            "azureusgovernment" {
                $script:authorityHost = "https://login.microsoftonline.us"
                $script:armEndpoint = "https://management.usgovcloudapi.net"
            }
            "azure" {
                $script:authorityHost = "https://login.microsoftonline.com"
                $script:armEndpoint = "https://management.azure.com"
            }
            default {
                $script:authorityHost = "https://login.microsoftonline.com"
                $script:armEndpoint = "https://management.azure.com"
            }
        }
    }
}

function Get-ArmAccessToken {
    Write-FunctionLog "Getting Azure access token..."
    $tokenUrl = "$($script:authorityHost)/$($env:TENANT_ID)/oauth2/v2.0/token"
    $tokenBody = @{
        grant_type    = "client_credentials"
        client_id     = $env:CLIENT_ID
        client_secret = $env:CLIENT_SECRET
        scope         = "$($script:armEndpoint)/.default"
    }

    try {
        $tokenResponse = Invoke-RestMethod -Method Post -Uri $tokenUrl -Body $tokenBody -ContentType "application/x-www-form-urlencoded"
        if (-not $tokenResponse.access_token) {
            throw "Failed to get valid access token - empty or null access_token"
        }
    }
    catch {
        Write-FunctionLog "Error authenticating with Azure: $_" -Level "Error"
        throw "Authentication failed: $_"
    }

    Write-FunctionLog "Successfully obtained access token"
    return $tokenResponse.access_token
}
# Logging function with verbosity levels
function Write-FunctionLog {
    param(
        [string]$Message,
        [ValidateSet("Information", "Warning", "Error", "Verbose")]
        [string]$Level = "Information"
    )

    try {
        # Only write verbose logs if verbosity level is high enough
        $shouldWrite = switch ($Level) {
            "Verbose" { $global:LogVerbosity -ge 2 }
            default { $true }  # Always write Info/Warning/Error
        }

        if ($shouldWrite) {
            $color = switch ($Level) {
                "Error" { "Red" }
                "Warning" { "Yellow" }
                "Verbose" { "Cyan" }
                default { "White" }
            }
            Write-Host "$(Get-Date -Format "yyyy-MM-dd HH:mm:ss") [$Level] $Message" -ForegroundColor $color
        }
    }
    catch {
        $errorRecord = $_
        $errorMessage = $errorRecord.Exception.Message

        # Fallback to basic Write-Host if something goes wrong
        Write-Host "$(Get-Date -Format "yyyy-MM-dd HH:mm:ss") [ERROR] Logging failed: $errorMessage"
        Write-Host "Original message: $Message"
    }
}

# Validate URL is HTTPS when enforceHttpsOnly is enabled
function Test-SecureUrl {
    param([string]$Url)
    
    if ($enforceHttpsOnly -and -not $Url.StartsWith("https://")) {
        Write-FunctionLog "URL must use HTTPS when ENFORCE_HTTPS_ONLY is enabled: $Url" -Level "Error"
        return $false
    }
    
    return $true
}

# Improve Wait-ForResourceState with more PowerShell-friendly code
function Wait-ForResourceState {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ResourceId,
        [Parameter(Mandatory = $true)]
        [string]$Token,
        [Parameter(Mandatory = $false)]
        [string]$DesiredState = "Succeeded",
        [Parameter(Mandatory = $false)]
        [int]$MaxWaitTimeSeconds = 360,
        [Parameter(Mandatory = $false)]
        [int]$InitialDelaySeconds = 2,
        [Parameter(Mandatory = $false)]
        [int]$InitialRetryIntervalSeconds = 10,
        [Parameter(Mandatory = $false)]
        [double]$BackoffMultiplier = 1.5,
        [Parameter(Mandatory = $false)]
        [int]$MaxRetryIntervalSeconds = 30
    )

    Write-FunctionLog "Waiting for resource $ResourceId to reach state '$DesiredState'..." -Level "Information"
    
    # Initial delay before first check
    if ($InitialDelaySeconds -gt 0) {
        Write-FunctionLog "Initial delay: $InitialDelaySeconds seconds..." -Level "Verbose"
        Start-Sleep -Seconds $InitialDelaySeconds
    }
    
    $startTime = Get-Date
    $headers = @{
        "Authorization" = "Bearer $Token"
        "Content-Type" = "application/json"
    }
    
    # Initialize variables for tracking and reporting
    $lastReportTime = $startTime
    $reportIntervalSeconds = 30
    $retryIntervalSeconds = $InitialRetryIntervalSeconds
    $attempt = 1
    $lastState = $null
    $consecutiveErrors = 0
    $maxConsecutiveErrors = 3
    
    do {
        try {
            # Calculate elapsed time - use simple math operations
            $elapsedTime = Get-Date
            $elapsedSeconds = ($elapsedTime - $startTime).TotalSeconds
            $remainingSeconds = $MaxWaitTimeSeconds - $elapsedSeconds
            
            # Check if we've exceeded the timeout
            if ($remainingSeconds -le 0) {
                # If we have a last state and it's still "Updating", return a special object instead of throwing
                if ($lastState -eq "Updating") {
                    $elapsedSecondsDisplay = [math]::Floor($elapsedSeconds)
                    Write-FunctionLog "Resource is still updating after $elapsedSecondsDisplay seconds. Returning current state without error." -Level "Warning"
                    return @{
                        id = $ResourceId
                        properties = @{
                            provisioningState = $lastState
                        }
                        timeoutOccurred = $true
                    }
                }
                throw "Timed out waiting for resource to reach state '$DesiredState'. Last known state: $lastState"
            }
            
            # Make API request to check resource state
            Write-FunctionLog "Checking resource state (Attempt $attempt)..." -Level "Verbose"
            $apiUrl = "$script:armEndpoint$ResourceId`?api-version=2024-07-01"
            $status = Invoke-RestMethod -Method Get -Uri $apiUrl -Headers $headers -ErrorAction Stop
            
            # Reset error counter on success
            $consecutiveErrors = 0
            $currentState = $status.properties.provisioningState
            
            # Only log if state has changed
            if ($currentState -ne $lastState) {
                Write-FunctionLog "Resource state changed to: $currentState" -Level "Information"
                $lastState = $currentState
            }
            
            # Check if we've reached the desired state
            if ($currentState -eq $DesiredState) {
                $totalTime = [math]::Floor(((Get-Date) - $startTime).TotalSeconds)
                Write-FunctionLog "Resource reached desired state: $DesiredState (took ${totalTime}s)" -Level "Information"
                return $status
            }
            elseif ($currentState -eq "Failed") {
                $errorDetails = "Unknown error"
                if ($status.properties.error) {
                    $errorDetails = $status.properties.error | ConvertTo-Json -Compress -Depth 3
                }
                throw "Resource provisioning failed. Details: $errorDetails"
            }
            
            # Report progress periodically
            $currentTime = Get-Date
            $timeSinceLastReport = ($currentTime - $lastReportTime).TotalSeconds
            if ($timeSinceLastReport -ge $reportIntervalSeconds) {
                $elapsedSecondsDisplay = [math]::Floor(($currentTime - $startTime).TotalSeconds)
                $remainingSecondsDisplay = [math]::Floor($remainingSeconds)
                Write-FunctionLog "Still waiting for resource... State: $currentState, Elapsed: ${elapsedSecondsDisplay}s, Remaining: ${remainingSecondsDisplay}s" -Level "Information"
                $lastReportTime = $currentTime
            }
            else {
                Write-FunctionLog "Current state: $currentState, Next check in $retryIntervalSeconds seconds..." -Level "Verbose"
            }
            
            # Sleep before next check with exponential backoff
            Start-Sleep -Seconds $retryIntervalSeconds
            
            # Increase retry interval with exponential backoff, but cap at maximum
            # Simplify the math expression
            $newInterval = [math]::Floor($retryIntervalSeconds * $BackoffMultiplier)
            if ($newInterval -gt $MaxRetryIntervalSeconds) {
                $retryIntervalSeconds = $MaxRetryIntervalSeconds
            } else {
                $retryIntervalSeconds = $newInterval
            }
            
            $attempt++
        }
        catch {
            $consecutiveErrors++
            $errorMessage = $_.Exception.Message
            
            # Handle special cases
            if ($_.Exception.Response -and $_.Exception.Response.StatusCode.value__ -eq 404) {
                Write-FunctionLog "Resource not found. It may be being created or deleted." -Level "Warning"
            }
            elseif ($_.Exception.Response -and $_.Exception.Response.StatusCode.value__ -eq 429) {
                Write-FunctionLog "Rate limited by Azure API. Increasing wait time." -Level "Warning"
                # Double the wait time for rate limiting but don't exceed max * 2
                $doubledDelay = $retryIntervalSeconds * 2
                $maxAllowed = $MaxRetryIntervalSeconds * 2
                if ($doubledDelay -gt $maxAllowed) {
                    $retryIntervalSeconds = $maxAllowed
                } else {
                    $retryIntervalSeconds = $doubledDelay
                }
            }
            else {
                Write-FunctionLog "Error checking resource state: $errorMessage" -Level "Warning"
            }
            
            # If we've had too many consecutive errors, abort
            if ($consecutiveErrors -ge $maxConsecutiveErrors) {
                throw "Aborting after $consecutiveErrors consecutive errors. Last error: $errorMessage"
            }
            
            # Calculate elapsed time
            $elapsedTime = Get-Date
            $elapsedSeconds = ($elapsedTime - $startTime).TotalSeconds
            $remainingSeconds = $MaxWaitTimeSeconds - $elapsedSeconds
            
            if ($remainingSeconds -le 0) {
                $elapsedSecondsDisplay = [math]::Floor($elapsedSeconds)
                # If we know the last state was "Updating", return more gracefully
                if ($lastState -eq "Updating") {
                    Write-FunctionLog "Resource is still updating after timeout. Returning current state without failing." -Level "Warning"
                    return @{
                        id = $ResourceId
                        properties = @{
                            provisioningState = $lastState
                        }
                        timeoutOccurred = $true
                    }
                }
                throw "Timed out waiting for resource to reach state '$DesiredState' after ${elapsedSecondsDisplay} seconds"
            }
            
            # Calculate wait time with simpler math
            $errorWaitTime = $retryIntervalSeconds * 2
            $quarterRemaining = [math]::Floor($remainingSeconds / 4)
            if ($errorWaitTime -gt $quarterRemaining) {
                $errorWaitTime = $quarterRemaining
            }
            
            Write-FunctionLog "Waiting $errorWaitTime seconds before retrying..." -Level "Warning"
            Start-Sleep -Seconds $errorWaitTime
            
            $attempt++
        }
    } while ($true)
}

# Make Azure REST API calls with retry logic
function Invoke-AzureRestMethod {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Uri,
        [Parameter(Mandatory = $true)]
        [string]$Method,
        [Parameter(Mandatory = $true)]
        [hashtable]$Headers,
        [Parameter(Mandatory = $false)]
        [string]$Body,
        [Parameter(Mandatory = $false)]
        [int]$MaxRetries = 3,
        [Parameter(Mandatory = $false)]
        [int]$RetryDelay = 5,
        [Parameter(Mandatory = $false)]
        [string]$ApiVersion = $script:apiVersion
    )

    $attempt = 1
    while ($attempt -le $MaxRetries) {
        try {
            Write-FunctionLog "API Request Attempt $attempt of $MaxRetries to $Uri" -Level "Verbose"

            if ($attempt -gt 1) {
                $delay = $RetryDelay * [Math]::Pow(2, ($attempt - 1))
                Write-FunctionLog "Waiting $delay seconds before retry..." -Level "Warning"
                Start-Sleep -Seconds $delay
            }

            if ($Body) {
                $result = Invoke-RestMethod -Method $Method -Uri "$Uri`?api-version=$ApiVersion" -Headers $Headers -Body $Body -ContentType "application/json"
            }
            else {
                $result = Invoke-RestMethod -Method $Method -Uri "$Uri`?api-version=$ApiVersion" -Headers $Headers
            }

            return $result
        }
        catch {
            # Safely extract error information with null checks
            $statusCode = if ($_.Exception -and $_.Exception.Response -and $_.Exception.Response.StatusCode) { 
                $_.Exception.Response.StatusCode.value__ 
            } else { 
                "Unknown" 
            }
            
            $errorMessage = if ($_.ErrorDetails -and $_.ErrorDetails.Message) { 
                $_.ErrorDetails.Message 
            } elseif ($_.Exception -and $_.Exception.Message) { 
                $_.Exception.Message 
            } else { 
                "Unknown error" 
            }

            Write-FunctionLog "API request failed (Attempt $attempt): Status $statusCode - $errorMessage" -Level "Warning"

            if ($attempt -eq $MaxRetries) {
                Write-FunctionLog "Max retries reached. Failing operation." -Level "Error"
                throw
            }

            $attempt++
        }
    }
}

# Runs after every function above is defined. The Functions worker executes
# this file from top to bottom, so this cannot sit above Write-FunctionLog.
try {
    Initialize-AzureCloudEndpoints
    Write-FunctionLog "Domain function starting"
    if ($Timer.IsPastDue) {
        Write-FunctionLog "Timer function is running late!" -Level "Warning"
    }
    $token = Get-ArmAccessToken
    Invoke-DomainUpdate -Token $token
    Write-FunctionLog "Domain function completed successfully"
}
catch {
    Write-FunctionLog "Error: $_" -Level "Error"
    throw
}

