$ErrorActionPreference = 'Stop'

$BackendBaseUrl = if ([string]::IsNullOrWhiteSpace($env:SECUREWATCH_BACKEND_URL)) {
    'http://localhost:5000'
} else {
    $env:SECUREWATCH_BACKEND_URL.TrimEnd([char]'/')
}

. (Join-Path $PSScriptRoot 'scripts/TestEnvironment.ps1')

function Assert-LocalServiceUrl {
    param([Parameter(Mandatory = $true)][string]$Url)

    try {
        $parsedUrl = [System.Uri]$Url
    } catch {
        throw 'Backend URL must be a valid absolute URL on localhost.'
    }

    $allowedHosts = @('localhost', '127.0.0.1', '::1', '[::1]')
    if (($parsedUrl.Scheme -ne 'http' -and $parsedUrl.Scheme -ne 'https') -or
        $allowedHosts -notcontains $parsedUrl.Host -or
        -not [string]::IsNullOrEmpty($parsedUrl.UserInfo) -or
        -not [string]::IsNullOrEmpty($parsedUrl.Query) -or
        -not [string]::IsNullOrEmpty($parsedUrl.Fragment) -or
        $parsedUrl.AbsolutePath -ne '/') {
        throw 'Backend URL must use http(s)://localhost, 127.0.0.1, or [::1], with no credentials or extra URL path. Remote targets are blocked.'
    }
}

function Add-Result {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][bool]$Passed,
        [string]$Details = ''
    )

    $status = if ($Passed) { 'PASS' } else { 'FAIL' }
    $script:Results += [PSCustomObject]@{
        Status = $status
        Name = $Name
        Details = $Details
    }

    $color = if ($Passed) { 'Green' } else { 'Red' }
    Write-Host "[$status] $Name - $Details" -ForegroundColor $color
}

function Assert-Check {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][bool]$Passed,
        [Parameter(Mandatory = $true)][string]$Details
    )

    Add-Result -Name $Name -Passed $Passed -Details $Details
    if (-not $Passed) {
        throw "Validation failed: $Name"
    }
}

function Get-ResponseStatusCode {
    param($Response)

    if ($null -eq $Response) { return 0 }
    try { return [int]$Response.StatusCode } catch {}
    try { return [int]$Response.StatusCode.value__ } catch {}
    return 0
}

function Get-ResponseHeader {
    param(
        $Headers,
        [Parameter(Mandatory = $true)][string]$Name
    )

    if ($null -eq $Headers) { return '' }

    try {
        $value = $Headers[$Name]
        if ($null -ne $value) { return [string]$value }
    } catch {}

    try {
        foreach ($key in $Headers.Keys) {
            if ([string]::Equals([string]$key, $Name, [System.StringComparison]::OrdinalIgnoreCase)) {
                return [string]$Headers[$key]
            }
        }
    } catch {}

    return ''
}

function Invoke-ApiRequest {
    param(
        [Parameter(Mandatory = $true)][string]$Method,
        [Parameter(Mandatory = $true)][string]$Path,
        [hashtable]$Headers = @{},
        $Body = $null
    )

    $requestParams = @{
        Uri = "$BackendBaseUrl$Path"
        Method = $Method
        Headers = $Headers
        UseBasicParsing = $true
        ErrorAction = 'Stop'
        TimeoutSec = 15
    }

    if ($null -ne $Body) {
        $requestParams.Body = ConvertTo-Json -InputObject $Body -Depth 20 -Compress
        $requestParams.ContentType = 'application/json'
    }

    try {
        $response = Invoke-WebRequest @requestParams
        return [PSCustomObject]@{
            StatusCode = [int]$response.StatusCode
            Content = [string]$response.Content
            Headers = $response.Headers
        }
    } catch {
        $requestError = $_
        $errorResponse = $requestError.Exception.Response
        $statusCode = Get-ResponseStatusCode -Response $errorResponse
        $content = ''
        $responseHeaders = $null

        try {
            if ($errorResponse) {
                $responseHeaders = $errorResponse.Headers
                if ($errorResponse -is [System.Net.HttpWebResponse]) {
                    $responseStream = $errorResponse.GetResponseStream()
                    if ($responseStream) {
                        $reader = New-Object System.IO.StreamReader($responseStream)
                        try {
                            $content = $reader.ReadToEnd()
                        } finally {
                            $reader.Dispose()
                        }
                    }
                } elseif ($errorResponse.Content) {
                    if ($errorResponse.Content -is [string]) {
                        $content = $errorResponse.Content
                    } else {
                        $content = $errorResponse.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                    }
                }
            }
        } catch {}

        if ([string]::IsNullOrWhiteSpace([string]$content) -and
            -not [string]::IsNullOrWhiteSpace([string]$requestError.ErrorDetails.Message)) {
            $content = [string]$requestError.ErrorDetails.Message
        }

        return [PSCustomObject]@{
            StatusCode = $statusCode
            Content = [string]$content
            Headers = $responseHeaders
        }
    }
}

function ConvertFrom-JsonOrNull {
    param([string]$Text)

    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    try { return ConvertFrom-Json -InputObject $Text -ErrorAction Stop } catch { return $null }
}

function Get-IncidentWorkflowPath {
    param([Parameter(Mandatory = $true)][string]$IncidentId)
    return '/api/workflow/incidents/' + [System.Uri]::EscapeDataString($IncidentId)
}

$Results = @()
$RunId = 'phase3-incident-' + [Guid]::NewGuid().ToString('N')
$RequestId = $RunId
$IncidentId = ''
$AdminHeaders = @{}
$AdminUsername = ''
$fatalFailure = $false

Write-Host ''
Write-Host '============================================================'
Write-Host 'SecureWatch incident workflow lifecycle test'
Write-Host "Backend: $BackendBaseUrl"
Write-Host "Run ID: $RunId"
Write-Host '============================================================'

try {
    Assert-LocalServiceUrl -Url $BackendBaseUrl
    Add-Result -Name 'Backend URL is localhost only' -Passed $true -Details 'Remote and non-root URLs are rejected.'

    $AdminUsername = Get-SecureWatchConfigValue -Name 'SECUREWATCH_ADMIN_USERNAME' -DefaultValue ''
    $AdminPassword = Get-SecureWatchConfigValue -Name 'SECUREWATCH_ADMIN_PASSWORD' -DefaultValue ''
    $NodeEnvironment = Get-SecureWatchConfigValue -Name 'NODE_ENV' -DefaultValue 'development'

    Assert-Check -Name 'Production environment is blocked' -Passed ($NodeEnvironment -ine 'production') -Details 'Configured NODE_ENV is not production.'
    Assert-Check -Name 'Admin credentials are configured' -Passed (-not [string]::IsNullOrWhiteSpace($AdminUsername) -and -not [string]::IsNullOrWhiteSpace($AdminPassword)) -Details 'Both required admin settings are present.'

    $healthResponse = Invoke-ApiRequest -Method 'GET' -Path '/health'
    $healthJson = ConvertFrom-JsonOrNull -Text $healthResponse.Content
    $healthValid = $healthResponse.StatusCode -eq 200 -and
        $null -ne $healthJson -and
        $healthJson.status -eq 'OK' -and
        -not [string]::IsNullOrWhiteSpace([string]$healthJson.environment)
    Assert-Check -Name 'Backend health responds with a valid environment' -Passed $healthValid -Details "HTTP $($healthResponse.StatusCode); health status and environment were returned."
    Assert-Check -Name 'Backend health environment is development' -Passed ([string]$healthJson.environment -ieq 'development') -Details "Backend reports environment '$($healthJson.environment)'."

    $loginResponse = Invoke-ApiRequest -Method 'POST' -Path '/api/auth/login' -Body @{
        username = $AdminUsername
        password = $AdminPassword
    }
    $loginJson = ConvertFrom-JsonOrNull -Text $loginResponse.Content
    $token = [string]$loginJson.token
    Assert-Check -Name 'Admin authentication returns a JWT' -Passed ($loginResponse.StatusCode -eq 200 -and -not [string]::IsNullOrWhiteSpace($token)) -Details "HTTP $($loginResponse.StatusCode); token was retained without printing it."
    $AdminHeaders = @{ Authorization = "Bearer $token" }

    # The request ID is unique and is propagated into the AttackLog by the server's request-context middleware.
    $attackHeaders = @{
        'X-Request-ID' = $RequestId
        'User-Agent' = "SecureWatch-Phase3-Incident-Test/$RunId"
    }
    $attackPath = '/api/test/sql?id=' + [System.Uri]::EscapeDataString('1 OR 1=1')
    $attackResponse = Invoke-ApiRequest -Method 'GET' -Path $attackPath -Headers $attackHeaders
    $detectionHeader = Get-ResponseHeader -Headers $attackResponse.Headers -Name 'X-SecureWatch-Detected'
    Assert-Check -Name 'Controlled SQL injection probe is inspected' -Passed (($attackResponse.StatusCode -eq 200 -or $attackResponse.StatusCode -eq 403) -and $detectionHeader -ieq 'true') -Details "HTTP $($attackResponse.StatusCode); detection header='$detectionHeader'."

    $logsResponse = Invoke-ApiRequest -Method 'GET' -Path '/api/security/logs?limit=500&includeNoise=true' -Headers $AdminHeaders
    $logsJson = ConvertFrom-JsonOrNull -Text $logsResponse.Content
    $matchingLogs = @()
    if ($null -ne $logsJson -and $null -ne $logsJson.data) {
        $matchingLogs = @($logsJson.data | Where-Object { [string]$_.requestId -eq $RequestId })
    }

    Assert-Check -Name 'Detection is persisted with the unique request ID' -Passed ($logsResponse.StatusCode -eq 200 -and $matchingLogs.Count -eq 1) -Details "HTTP $($logsResponse.StatusCode); matching AttackLog records=$($matchingLogs.Count)."

    $incidentLog = $matchingLogs[0]
    $IncidentId = [string]$incidentLog._id
    $hasSqlDetection = ([string]$incidentLog.attackType -eq 'SQL Injection') -or
        (@($incidentLog.attackTypes) -contains 'SQL Injection') -or
        (@($incidentLog.matchedRules | ForEach-Object { $_.attackType }) -contains 'SQL Injection')
    Assert-Check -Name 'Persisted record contains SQL injection classification' -Passed ($hasSqlDetection -and -not [string]::IsNullOrWhiteSpace($IncidentId)) -Details "Incident ID was found; attack type='$($incidentLog.attackType)'."

    $incidentPath = '/api/security/incidents/' + [System.Uri]::EscapeDataString($IncidentId)
    $incidentResponse = Invoke-ApiRequest -Method 'GET' -Path $incidentPath -Headers $AdminHeaders
    $incidentJson = ConvertFrom-JsonOrNull -Text $incidentResponse.Content
    Assert-Check -Name 'Security incident endpoint returns the detected record' -Passed ($incidentResponse.StatusCode -eq 200 -and [string]$incidentJson.incident._id -eq $IncidentId -and [string]$incidentJson.incident.requestId -eq $RequestId) -Details "HTTP $($incidentResponse.StatusCode); returned incident matches the unique request ID."

    $workflowPath = Get-IncidentWorkflowPath -IncidentId $IncidentId
    $initialWorkflowResponse = Invoke-ApiRequest -Method 'GET' -Path $workflowPath -Headers $AdminHeaders
    $initialWorkflowJson = ConvertFrom-JsonOrNull -Text $initialWorkflowResponse.Content
    Assert-Check -Name 'New incident workflow starts open' -Passed ($initialWorkflowResponse.StatusCode -eq 200 -and $initialWorkflowJson.workflow.status -eq 'open' -and $initialWorkflowJson.workflow.incidentId -eq $IncidentId) -Details "HTTP $($initialWorkflowResponse.StatusCode); initial status='$($initialWorkflowJson.workflow.status)'."

    $invalidStatusResponse = Invoke-ApiRequest -Method 'PUT' -Path ($workflowPath + '/status') -Headers $AdminHeaders -Body @{ status = 'not-a-real-status' }
    Assert-Check -Name 'Invalid incident status is rejected' -Passed ($invalidStatusResponse.StatusCode -eq 400) -Details "Invalid status returned HTTP $($invalidStatusResponse.StatusCode)."

    $afterInvalidResponse = Invoke-ApiRequest -Method 'GET' -Path $workflowPath -Headers $AdminHeaders
    $afterInvalidJson = ConvertFrom-JsonOrNull -Text $afterInvalidResponse.Content
    Assert-Check -Name 'Invalid status leaves workflow unchanged' -Passed ($afterInvalidResponse.StatusCode -eq 200 -and $afterInvalidJson.workflow.status -eq 'open') -Details "Workflow remains '$($afterInvalidJson.workflow.status)'."

    $investigatingResponse = Invoke-ApiRequest -Method 'PUT' -Path ($workflowPath + '/status') -Headers $AdminHeaders -Body @{ status = 'investigating' }
    $investigatingJson = ConvertFrom-JsonOrNull -Text $investigatingResponse.Content
    Assert-Check -Name 'Analyst workflow moves to investigating' -Passed ($investigatingResponse.StatusCode -eq 200 -and $investigatingJson.workflow.status -eq 'investigating' -and $investigatingJson.workflow.updatedBy -eq $AdminUsername) -Details "HTTP $($investigatingResponse.StatusCode); status='$($investigatingJson.workflow.status)'."

    $emptyNoteResponse = Invoke-ApiRequest -Method 'POST' -Path ($workflowPath + '/notes') -Headers $AdminHeaders -Body @{ note = '   ' }
    Assert-Check -Name 'Empty investigation note is rejected' -Passed ($emptyNoteResponse.StatusCode -eq 400) -Details "Empty note returned HTTP $($emptyNoteResponse.StatusCode)."

    $noteText = "Phase 3 automated investigation verification $RunId"
    $noteResponse = Invoke-ApiRequest -Method 'POST' -Path ($workflowPath + '/notes') -Headers $AdminHeaders -Body @{ note = $noteText }
    $noteJson = ConvertFrom-JsonOrNull -Text $noteResponse.Content
    $returnedNotes = @($noteJson.workflow.analystNotes)
    $returnedTestNote = @($returnedNotes | Where-Object { $_.text -eq $noteText -and $_.createdBy -eq $AdminUsername })
    Assert-Check -Name 'Investigation note is accepted and attributed to admin' -Passed ($noteResponse.StatusCode -eq 200 -and $returnedTestNote.Count -eq 1) -Details "HTTP $($noteResponse.StatusCode); matching notes=$($returnedTestNote.Count)."

    $resolvedResponse = Invoke-ApiRequest -Method 'PUT' -Path ($workflowPath + '/status') -Headers $AdminHeaders -Body @{ status = 'resolved' }
    $resolvedJson = ConvertFrom-JsonOrNull -Text $resolvedResponse.Content
    Assert-Check -Name 'Incident workflow moves to resolved' -Passed ($resolvedResponse.StatusCode -eq 200 -and $resolvedJson.workflow.status -eq 'resolved' -and $resolvedJson.workflow.feedbackLabel -eq 'confirmed_attack') -Details "HTTP $($resolvedResponse.StatusCode); status='$($resolvedJson.workflow.status)', feedbackLabel='$($resolvedJson.workflow.feedbackLabel)'."

    $finalWorkflowResponse = Invoke-ApiRequest -Method 'GET' -Path $workflowPath -Headers $AdminHeaders
    $finalWorkflowJson = ConvertFrom-JsonOrNull -Text $finalWorkflowResponse.Content
    $finalNotes = @($finalWorkflowJson.workflow.analystNotes)
    $persistedTestNote = @($finalNotes | Where-Object { $_.text -eq $noteText -and $_.createdBy -eq $AdminUsername })
    Assert-Check -Name 'Resolved status and investigation note persist after retrieval' -Passed ($finalWorkflowResponse.StatusCode -eq 200 -and $finalWorkflowJson.workflow.status -eq 'resolved' -and $finalWorkflowJson.workflow.feedbackLabel -eq 'confirmed_attack' -and $persistedTestNote.Count -eq 1) -Details "HTTP $($finalWorkflowResponse.StatusCode); status='$($finalWorkflowJson.workflow.status)', persisted matching notes=$($persistedTestNote.Count)."

    $auditPath = '/api/audit?limit=1000&search=' + [System.Uri]::EscapeDataString($IncidentId)
    $auditResponse = Invoke-ApiRequest -Method 'GET' -Path $auditPath -Headers $AdminHeaders
    $auditJson = ConvertFrom-JsonOrNull -Text $auditResponse.Content
    $matchingEvents = @()
    if ($null -ne $auditJson -and $null -ne $auditJson.events) {
        $matchingEvents = @($auditJson.events | Where-Object { [string]$_.entityId -eq $IncidentId })
    }

    $statusEvents = @($matchingEvents | Where-Object { $_.action -eq 'incident.status_changed' })
    $noteEvents = @($matchingEvents | Where-Object { $_.action -eq 'incident.note_added' })
    $hasInvestigatingEvent = @($statusEvents | Where-Object { $_.metadata.status -eq 'investigating' -and $_.actor -eq $AdminUsername }).Count -gt 0
    $hasResolvedEvent = @($statusEvents | Where-Object { $_.metadata.status -eq 'resolved' -and $_.actor -eq $AdminUsername }).Count -gt 0
    $hasNoteEvent = @($noteEvents | Where-Object { $_.actor -eq $AdminUsername }).Count -gt 0

    Assert-Check -Name 'Audit records both status changes and the note for this incident' -Passed ($auditResponse.StatusCode -eq 200 -and $hasInvestigatingEvent -and $hasResolvedEvent -and $hasNoteEvent) -Details "HTTP $($auditResponse.StatusCode); status events=$($statusEvents.Count), note events=$($noteEvents.Count), exact incident ID matched."
} catch {
    $fatalFailure = $true
    if ($Results.Count -eq 0 -or $Results[-1].Status -ne 'FAIL') {
        Add-Result -Name 'Incident workflow test stopped' -Passed $false -Details $_.Exception.Message
    }
} finally {
    # SecureWatch currently exposes no deletion API for AttackLogs or incident workflow records.
    # Keep the uniquely tagged synthetic record and its audit history; never reset or edit shared data.
    if (-not [string]::IsNullOrWhiteSpace($IncidentId)) {
        Write-Host "[INFO] Synthetic incident retained: incident ID=$IncidentId; request ID=$RequestId."
    } else {
        Write-Host "[INFO] Request ID=$RequestId. Check this ID if detection was partially persisted."
    }
}

$failedCount = @($Results | Where-Object { $_.Status -eq 'FAIL' }).Count
$reportPath = Join-Path ([System.IO.Path]::GetTempPath()) ("securewatch-incident-workflow-lifecycle-{0}.txt" -f $RunId)
try {
    $reportLines = @(
        'SecureWatch incident workflow lifecycle test',
        "Run ID: $RunId",
        "Request ID: $RequestId",
        "Incident ID: $(if ($IncidentId) { $IncidentId } else { '(not confirmed)' })",
        "Backend: $BackendBaseUrl",
        'Synthetic test records are retained; no application data is deleted.',
        '',
        ($Results | Format-Table -AutoSize | Out-String),
        "Passed: $(@($Results | Where-Object { $_.Status -eq 'PASS' }).Count)",
        "Failed: $failedCount"
    )
    $reportLines | Set-Content -LiteralPath $reportPath -Encoding UTF8
    Write-Host "Report saved to temporary location: $reportPath"
} catch {
    $fatalFailure = $true
    Add-Result -Name 'Temporary report was written' -Passed $false -Details 'Could not write the report outside the repository.'
}

$failedCount = @($Results | Where-Object { $_.Status -eq 'FAIL' }).Count
if ($failedCount -gt 0) { $fatalFailure = $true }

Write-Host ''
Write-Host '============================================================'
Write-Host 'FINAL SUMMARY'
Write-Host '============================================================'
$Results | Format-Table -AutoSize
Write-Host "Passed: $(@($Results | Where-Object { $_.Status -eq 'PASS' }).Count)"
Write-Host "Failed: $(@($Results | Where-Object { $_.Status -eq 'FAIL' }).Count)"
Write-Host 'Synthetic incident, workflow, and related audit history are retained; no existing data is deleted.'

if ($fatalFailure) {
    Write-Host 'Incident workflow lifecycle test failed.' -ForegroundColor Red
    exit 1
}

Write-Host 'Incident workflow lifecycle test passed.' -ForegroundColor Green
exit 0
