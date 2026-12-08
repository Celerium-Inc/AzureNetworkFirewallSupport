# Azure Functions PowerShell worker runs this file once per worker process.
# The platform template calls Disable-AzContextAutosave / Connect-AzAccount -Identity.
# This app does not install Az modules (managedDependency is disabled). Do not add that.
#
# run.ps1 keeps the syslog TLS session (or UDP socket) in this hashtable. $global is
# required: profile.ps1 and run.ps1 each get their own script scope, and run.ps1's
# script scope is discarded after every Event Hub invocation. The hashtable survives
# for the life of the runspace so later invocations reuse the same connection.
if (-not $global:SyslogForwarderState) {
    $global:SyslogForwarderState = @{
        SslSession  = $null
        SslEndpoint = $null
        SslReused   = $false
        UdpClient   = $null
        UdpEndpoint = $null
        UdpReused   = $false
    }
}
