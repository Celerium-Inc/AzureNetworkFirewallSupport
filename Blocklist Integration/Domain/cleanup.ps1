# Cleanup for the domain blocklist Function App.
# UNIQUE: removes the Celerium-Domain-Deny collection from CeleriumRuleCollectionGroup.
# It does not delete that group or any IP Groups.
# Helpers and Function App / plan / storage removal below are copied from
# Blocklist Integration/IP/cleanup.ps1.

param(
    [Parameter(Mandatory = $true)]
    [string]$ResourceGroupName,
    
    [Parameter(Mandatory = $true)]
    [string]$FunctionAppName,

    [Parameter(Mandatory = $true)]
    [string]$FirewallPolicyName,

    [Parameter(Mandatory = $false)]
    [ValidateSet("AzurePublicCloud","AzureUSGovernment")]
    [string]$AzureCloud = "AzurePublicCloud"
)

# Error handling
$ErrorActionPreference = 'Stop'

$script:SecureStorageManagedByTag = "AzureNetworkFirewallSupport"
$script:SecureStorageGroupIds = @("blob", "file", "queue", "table")

function Get-ResourceManagedByTag {
    param($Resource)

    if (-not $Resource) {
        return $null
    }

    if ($Resource.Tags -and $Resource.Tags.ContainsKey("ManagedBy")) {
        return [string]$Resource.Tags["ManagedBy"]
    }
    if ($Resource.Tag -and $Resource.Tag.ContainsKey("ManagedBy")) {
        return [string]$Resource.Tag["ManagedBy"]
    }

    return $null
}

function Test-IsDeployOwnedResource {
    param($Resource)

    return (Get-ResourceManagedByTag -Resource $Resource) -eq $script:SecureStorageManagedByTag
}

function Remove-DeployOwnedStorageResources {
    param(
        [string]$ResourceGroupName,
        [string]$StorageAccountName
    )

    $result = @{
        PrivateEndpointsRemoved = New-Object System.Collections.Generic.List[string]
        StorageDeleted          = $false
        StoragePreserved        = $false
        Failures                = New-Object System.Collections.Generic.List[string]
    }

    $foundCustomerPrivateEndpoint = $false
    foreach ($groupId in $script:SecureStorageGroupIds) {
        $peName = "$StorageAccountName-$groupId-pe"
        try {
            $privateEndpoint = Get-AzPrivateEndpoint -Name $peName -ResourceGroupName $ResourceGroupName -ErrorAction SilentlyContinue
            if (-not $privateEndpoint) {
                continue
            }

            if (-not (Test-IsDeployOwnedResource -Resource $privateEndpoint)) {
                Write-Host "Preserving customer-owned private endpoint $peName" -ForegroundColor Yellow
                $foundCustomerPrivateEndpoint = $true
                continue
            }

            Write-Host "Removing private endpoint $peName..."
            Remove-AzPrivateEndpoint -Name $peName -ResourceGroupName $ResourceGroupName -Force -ErrorAction Stop
            $result.PrivateEndpointsRemoved.Add($peName) | Out-Null
            Write-Host "Private endpoint $peName removed" -ForegroundColor Green
        }
        catch {
            Write-Host "Error removing private endpoint $peName : $_" -ForegroundColor Red
            $result.Failures.Add("Private endpoint '$peName'") | Out-Null
        }
    }

    try {
        $storageAccount = Get-AzStorageAccount -ResourceGroupName $ResourceGroupName -Name $StorageAccountName -ErrorAction SilentlyContinue
        if (-not $storageAccount) {
            Write-Host "Storage account $StorageAccountName was already absent"
            return $result
        }

        $isDeployOwned = Test-IsDeployOwnedResource -Resource $storageAccount
        if (-not $isDeployOwned -and $foundCustomerPrivateEndpoint) {
            Write-Host "Preserving customer-owned storage account $StorageAccountName" -ForegroundColor Yellow
            $result.StoragePreserved = $true
            return $result
        }

        Write-Host "Removing storage account $StorageAccountName..."
        Remove-AzStorageAccount -ResourceGroupName $ResourceGroupName -Name $StorageAccountName -Force -ErrorAction Stop
        $result.StorageDeleted = $true
        Write-Host "Storage account $StorageAccountName removed" -ForegroundColor Green
    }
    catch {
        Write-Host "Error removing storage account $StorageAccountName : $_" -ForegroundColor Red
        $result.Failures.Add("Storage Account '$StorageAccountName'") | Out-Null
    }

    return $result
}

# Helper function to generate valid storage account name
function Get-ValidStorageAccountName {
    param([string]$FunctionAppName)
    
    # Remove any special characters and convert to lowercase
    $name = $FunctionAppName.ToLower() -replace '[^a-z0-9]', ''
    
    # Append 'storage' to make it more descriptive
    $name = "${name}storage"
    
    # Ensure the name is no longer than 24 characters
    if ($name.Length -gt 24) {
        $name = $name.Substring(0, 24)
    }
    
    return $name
}

function Test-IsResourceNotFoundError {
    param(
        [Parameter(Mandatory = $true)]
        [System.Management.Automation.ErrorRecord]$ErrorRecord
    )

    $message = $ErrorRecord.ToString()
    return $message -match '(?i)(ResourceNotFound|NotFound|could not be found|was not found|does not exist|status code 404|\(404\))'
}

function Invoke-DeletionWithRetry {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ResourceDescription,

        [Parameter(Mandatory = $true)]
        [scriptblock]$DeleteAction,

        [int]$MaxAttempts = 6,
        [int]$RetryDelaySeconds = 10
    )

    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try {
            & $DeleteAction | Out-Null
            return $true
        }
        catch {
            if (Test-IsResourceNotFoundError -ErrorRecord $_) {
                Write-Host "$ResourceDescription was already absent" -ForegroundColor Yellow
                return $true
            }

            if ($attempt -eq $MaxAttempts) {
                Write-Host "Error requesting deletion of $ResourceDescription after $attempt attempts: $_" -ForegroundColor Red
                return $false
            }

            Write-Host "$ResourceDescription is not ready for deletion; retrying in ${RetryDelaySeconds}s (attempt $attempt of $MaxAttempts)..." -ForegroundColor Yellow
            Start-Sleep -Seconds $RetryDelaySeconds
        }
    }

    return $false
}

function Wait-UntilResourceAbsent {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ResourceDescription,

        [Parameter(Mandatory = $true)]
        [scriptblock]$GetAction,

        [int]$TimeoutSeconds = 600,
        [int]$PollIntervalSeconds = 10
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $pollAttempt = 0

    while ((Get-Date) -lt $deadline) {
        $pollAttempt++
        try {
            $resource = & $GetAction
            if (-not $resource) {
                return $true
            }
        }
        catch {
            if (Test-IsResourceNotFoundError -ErrorRecord $_) {
                return $true
            }

            Write-Host "Could not verify deletion of $ResourceDescription yet: $_" -ForegroundColor Yellow
        }

        Write-Host "Waiting for $ResourceDescription deletion to complete (check $pollAttempt)..." -ForegroundColor Gray
        Start-Sleep -Seconds $PollIntervalSeconds
    }

    Write-Host "Timed out after ${TimeoutSeconds}s waiting for $ResourceDescription to be removed." -ForegroundColor Red
    return $false
}

function Get-ResourceProvisioningState {
    param(
        [Parameter(Mandatory = $true)]
        $Resource
    )

    if ($Resource.ProvisioningState) {
        return [string]$Resource.ProvisioningState
    }
    if ($Resource.Properties -and $Resource.Properties.ProvisioningState) {
        return [string]$Resource.Properties.ProvisioningState
    }

    return $null
}

function Remove-DomainFilterCollectionWhenReady {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ResourceGroupName,

        [Parameter(Mandatory = $true)]
        [string]$FirewallPolicyName,

        [Parameter(Mandatory = $true)]
        [string]$RuleCollectionGroupName,

        [Parameter(Mandatory = $true)]
        [string]$CollectionName,

        [int]$TimeoutSeconds = 900,
        [int]$PollIntervalSeconds = 15
    )

    $resourceDescription = "filter collection '$CollectionName' in '$RuleCollectionGroupName'"
    $lastUpdateRequest = $null
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $pollAttempt = 0

    while ((Get-Date) -lt $deadline) {
        $pollAttempt++

        try {
            $firewallPolicy = Get-AzFirewallPolicy `
                -ResourceGroupName $ResourceGroupName `
                -Name $FirewallPolicyName `
                -ErrorAction Stop
        }
        catch {
            if (Test-IsResourceNotFoundError -ErrorRecord $_) {
                Write-Host "Firewall Policy '$FirewallPolicyName' is absent; the rule collection group is already absent" -ForegroundColor Yellow
                return $true
            }
            throw
        }

        try {
            $ruleCollectionGroup = Get-AzFirewallPolicyRuleCollectionGroup `
                -Name $RuleCollectionGroupName `
                -ResourceGroupName $ResourceGroupName `
                -AzureFirewallPolicyName $FirewallPolicyName `
                -ErrorAction Stop
        }
        catch {
            if (Test-IsResourceNotFoundError -ErrorRecord $_) {
                Write-Host "$resourceDescription was already absent" -ForegroundColor Yellow
                return $true
            }
            throw
        }

        $policyState = Get-ResourceProvisioningState -Resource $firewallPolicy
        $groupState = Get-ResourceProvisioningState -Resource $ruleCollectionGroup

        if ($policyState -eq "Failed" -or $groupState -eq "Failed") {
            throw "Cannot update $resourceDescription because provisioning failed (Policy: '$policyState', Rule Collection Group: '$groupState'). Resolve the failed Azure operation and rerun cleanup."
        }

        $policyReady = $policyState -eq "Succeeded"
        # Az often omits the child provisioning state, and the log prints that as Unknown.
        # A blank or Unknown group is ready once the parent policy is Succeeded.
        $groupReady = [string]::IsNullOrWhiteSpace($groupState) -or $groupState -in @('Succeeded', 'Unknown')
        $collections = @()
        if ($ruleCollectionGroup.RuleCollection) {
            $collections = @($ruleCollectionGroup.RuleCollection)
        }
        elseif ($ruleCollectionGroup.Properties -and $ruleCollectionGroup.Properties.RuleCollection) {
            $collections = @($ruleCollectionGroup.Properties.RuleCollection)
        }
        $kept = @($collections | Where-Object {
            $collectionNameOnObject = if ($_.Name) { $_.Name } else { $_.name }
            $collectionNameOnObject -ne $CollectionName
        })

        if ($kept.Count -eq $collections.Count) {
            Write-Host "$resourceDescription was already absent" -ForegroundColor Yellow
            return $true
        }

        $secondsSinceRequest = if ($lastUpdateRequest) { ((Get-Date) - $lastUpdateRequest).TotalSeconds } else { $null }
        $readyForAnotherRequest = $null -eq $secondsSinceRequest -or $secondsSinceRequest -ge 60
        if ($policyReady -and $groupReady -and $readyForAnotherRequest) {
            $priority = $ruleCollectionGroup.Priority
            if (-not $priority -and $ruleCollectionGroup.Properties) {
                $priority = $ruleCollectionGroup.Properties.Priority
            }
            try {
                # Az.Network renamed -AzureFirewallPolicy to -FirewallPolicyObject.
                # Some builds kept the old name and dropped the alias.
                $setCommand = Get-Command Set-AzFirewallPolicyRuleCollectionGroup -ErrorAction Stop
                $policyParameter = $null
                foreach ($candidate in @('FirewallPolicyObject', 'AzureFirewallPolicy')) {
                    if ($setCommand.Parameters.ContainsKey($candidate)) {
                        $policyParameter = $candidate
                        break
                    }
                }
                if (-not $policyParameter) {
                    throw "Set-AzFirewallPolicyRuleCollectionGroup has no FirewallPolicyObject or AzureFirewallPolicy parameter."
                }
                $setParams = @{
                    Name           = $RuleCollectionGroupName
                    Priority       = $priority
                    RuleCollection = $kept
                    ErrorAction    = 'Stop'
                }
                $setParams[$policyParameter] = $firewallPolicy
                Set-AzFirewallPolicyRuleCollectionGroup @setParams | Out-Null
                $lastUpdateRequest = Get-Date
                Write-Host "Requested removal of $resourceDescription. Waiting until Azure reports it gone."
            }
            catch {
                $errorMessage = $_.ToString()
                $isUpdatingOrDeleting = $errorMessage -match '(?i)(UpdateNotAllowedWhenUpdatingOrDeleting|can not be (updated|deleted) because it is in (Updating|Deleting) state)'
                if (-not $isUpdatingOrDeleting) {
                    throw
                }

                Write-Host "$resourceDescription changed state before the update could start; waiting for the Azure operation to finish..." -ForegroundColor Yellow
            }
        }
        elseif ($policyReady -and $groupReady -and $lastUpdateRequest) {
            Write-Host "Removal was requested. $resourceDescription is still present." -ForegroundColor Yellow
        }
        else {
            $displayPolicyState = if ($policyState) { $policyState } else { "Unknown" }
            $displayGroupState = if ($groupState) { $groupState } else { "Unknown" }
            Write-Host "$resourceDescription is not ready (Policy: $displayPolicyState, Rule Collection Group: $displayGroupState)." -ForegroundColor Yellow
        }

        $remainingSeconds = [Math]::Max(0, [int][Math]::Ceiling(($deadline - (Get-Date)).TotalSeconds))
        if ($remainingSeconds -le 0) {
            break
        }

        $sleepSeconds = [Math]::Min($PollIntervalSeconds, $remainingSeconds)
        Write-Host "Retrying firewall cleanup in ${sleepSeconds}s (check $pollAttempt; up to ${TimeoutSeconds}s total)..." -ForegroundColor Gray
        Start-Sleep -Seconds $sleepSeconds
    }

    Write-Host "Timed out after ${TimeoutSeconds}s waiting to remove $resourceDescription." -ForegroundColor Red
    return $false
}

$cleanupFailures = [System.Collections.Generic.List[string]]::new()

Write-Host "Starting cleanup process..."
Write-Host "Resource Group: $ResourceGroupName"
Write-Host "Function App: $FunctionAppName"
Write-Host "Firewall Policy: $FirewallPolicyName"

# Generate storage account name
$StorageAccountName = Get-ValidStorageAccountName -FunctionAppName $FunctionAppName
Write-Host "Storage Account: $StorageAccountName"

# Generate Application Insights name
$AppInsightsName = "$FunctionAppName-insights"
Write-Host "Application Insights: $AppInsightsName"

# Derive the App Service Plan created by the default deployment
$DefaultAppServicePlanName = "$FunctionAppName-plan"
Write-Host "Default App Service Plan: $DefaultAppServicePlanName"

$RuleCollectionGroupName = "CeleriumRuleCollectionGroup"
$DomainCollectionName = "Celerium-Domain-Deny"
Write-Host "Firewall Rule Collection Group: $RuleCollectionGroupName"
Write-Host "Domain collection: $DomainCollectionName"

# Prompt for confirmation
$confirmation = Read-Host "Are you sure you want to delete these resources, including the Celerium-Domain-Deny collection and default App Service Plan? (y/n)"
if ($confirmation -ne 'y') {
    Write-Host "Cleanup cancelled by user"
    exit 0
}

# Function to ensure we have a valid Azure context (environment-aware)
function Ensure-AzureConnection {
    try {
        $targetAzEnv = switch ($AzureCloud) {
            "AzureUSGovernment" { "AzureUSGovernment" }
            default             { "AzureCloud" }
        }

        $context = Get-AzContext
        if (-not $context) {
            Write-Host "No Azure context found. Connecting to $targetAzEnv..."
            Connect-AzAccount -UseDeviceAuthentication -Environment $targetAzEnv
            $context = Get-AzContext
        }
        elseif ($context.Environment.Name -ne $targetAzEnv) {
            Write-Host "Current Az environment ($($context.Environment.Name)) differs from target ($targetAzEnv). Connecting..."
            Connect-AzAccount -UseDeviceAuthentication -Environment $targetAzEnv
            $context = Get-AzContext
        }
        
        if (-not $context) {
            throw "Failed to establish Azure connection"
        }
        
        return $true
    }
    catch {
        Write-Host "Failed to connect to Azure: $_" -ForegroundColor Red
        return $false
    }
}

# Ensure we're connected before proceeding
if (-not (Ensure-AzureConnection)) {
    Write-Host "Cannot proceed without Azure connection" -ForegroundColor Red
    exit 1
}

# Remove the Function App first so its timer cannot recreate firewall artifacts during cleanup.
try {
    Write-Host "Removing Function App $FunctionAppName..."
    $deleteRequested = Invoke-DeletionWithRetry `
        -ResourceDescription "Function App '$FunctionAppName'" `
        -DeleteAction {
            Remove-AzFunctionApp `
                -Name $FunctionAppName `
                -ResourceGroupName $ResourceGroupName `
                -Force `
                -ErrorAction Stop
        }

    if (-not $deleteRequested) {
        throw "The Function App deletion request did not succeed."
    }

    $functionAppRemoved = Wait-UntilResourceAbsent `
        -ResourceDescription "Function App '$FunctionAppName'" `
        -TimeoutSeconds 300 `
        -GetAction {
            Get-AzFunctionApp -Name $FunctionAppName -ResourceGroupName $ResourceGroupName -ErrorAction Stop
        }

    if (-not $functionAppRemoved) {
        throw "Function App '$FunctionAppName' is still present. Firewall cleanup cannot safely continue while its timer may be running."
    }

    Write-Host "Function App removed successfully"
}
catch {
    Write-Host "Error removing Function App: $_" -ForegroundColor Red
    Write-Host "Cleanup stopped before deleting dependent resources." -ForegroundColor Red
    exit 1
}

# Remove only the domain collection. The IP function owns the rest of this group.
$domainCollectionRemoved = $false
try {
    Write-Host "Removing $DomainCollectionName from $RuleCollectionGroupName..."
    $domainCollectionRemoved = Remove-DomainFilterCollectionWhenReady `
        -ResourceGroupName $ResourceGroupName `
        -FirewallPolicyName $FirewallPolicyName `
        -RuleCollectionGroupName $RuleCollectionGroupName `
        -CollectionName $DomainCollectionName `
        -TimeoutSeconds 900 `
        -PollIntervalSeconds 15

    if ($domainCollectionRemoved) {
        Write-Host "$DomainCollectionName removed successfully"
    }
    else {
        $cleanupFailures.Add("Filter collection '$DomainCollectionName'") | Out-Null
    }
}
catch {
    Write-Host "Error removing ${DomainCollectionName}: $_" -ForegroundColor Red
    $cleanupFailures.Add("Filter collection '$DomainCollectionName'") | Out-Null
}

# Domain cleanup does not delete IP Groups. The IP project owns fw-blocklist-*.

# Remove the default App Service Plan if no sites still use it
try {
    Write-Host "Checking default App Service Plan $DefaultAppServicePlanName..."
    try {
        $appServicePlan = Get-AzAppServicePlan `
            -ResourceGroupName $ResourceGroupName `
            -Name $DefaultAppServicePlanName `
            -ErrorAction Stop
    }
    catch {
        if (Test-IsResourceNotFoundError -ErrorRecord $_) {
            $appServicePlan = $null
        }
        else {
            throw
        }
    }

    if (-not $appServicePlan) {
        Write-Host "Default App Service Plan not found; it may have already been deleted" -ForegroundColor Yellow
    }
    else {
        $planResourceId = if ($appServicePlan.Id) { $appServicePlan.Id } else { $appServicePlan.ResourceId }
        if (-not $planResourceId) {
            throw "Unable to determine the resource ID for App Service Plan '$DefaultAppServicePlanName'."
        }
        $sitesUsingPlan = @()

        for ($attempt = 1; $attempt -le 6; $attempt++) {
            $sitesUsingPlan = @(
                Get-AzResource -ResourceType "Microsoft.Web/sites" -ExpandProperties -ErrorAction Stop |
                    Where-Object {
                        $_.Properties.ServerFarmId -and
                        $_.Properties.ServerFarmId.TrimEnd('/') -eq $planResourceId.TrimEnd('/')
                    }
            )

            if ($sitesUsingPlan.Count -eq 0) {
                break
            }

            if ($attempt -lt 6) {
                Write-Host "Waiting for Function App deletion to release the plan... (attempt $attempt of 6)"
                Start-Sleep -Seconds 5
            }
        }

        if ($sitesUsingPlan.Count -gt 0) {
            $siteNames = ($sitesUsingPlan.Name -join ", ")
            Write-Host "Default App Service Plan is still used by: $siteNames. It will not be deleted." -ForegroundColor Yellow
        }
        else {
            Remove-AzAppServicePlan -ResourceGroupName $ResourceGroupName -Name $DefaultAppServicePlanName -Force
            Write-Host "Default App Service Plan removed successfully"
        }
    }
}
catch {
    Write-Host "Error removing default App Service Plan: $_" -ForegroundColor Red
    $cleanupFailures.Add("Default App Service Plan '$DefaultAppServicePlanName'") | Out-Null
}

# Remove deploy-owned private endpoints, then the storage account only if this deploy tagged it.
try {
    $storageCleanup = Remove-DeployOwnedStorageResources -ResourceGroupName $ResourceGroupName -StorageAccountName $StorageAccountName
    foreach ($failure in $storageCleanup.Failures) {
        $cleanupFailures.Add($failure) | Out-Null
    }
}
catch {
    Write-Host "Error removing storage networking: $_" -ForegroundColor Red
    $cleanupFailures.Add("Storage Account '$StorageAccountName'") | Out-Null
}

# Remove Application Insights
try {
    Write-Host "Removing Application Insights $AppInsightsName..."
    Remove-AzApplicationInsights -ResourceGroupName $ResourceGroupName -Name $AppInsightsName
    Write-Host "Application Insights removed successfully"
}
catch {
    Write-Host "Error removing Application Insights: $_" -ForegroundColor Red
    $cleanupFailures.Add("Application Insights '$AppInsightsName'") | Out-Null
}

if ($cleanupFailures.Count -gt 0) {
    Write-Host "`nCleanup completed with failures. The following resources were not confirmed removed:" -ForegroundColor Red
    $cleanupFailures | Select-Object -Unique | ForEach-Object {
        Write-Host " - $_" -ForegroundColor Red
    }
    exit 1
}

Write-Host "`nCleanup completed successfully!" -ForegroundColor Green