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
    }

    if ($null -ne $Body) {
        $requestParams.Body = ConvertTo-Json -InputObject $Body -Depth 20
        $requestParams.ContentType = 'application/json'
    }

    try {
        $response = Invoke-WebRequest @requestParams
        return [PSCustomObject]@{
            StatusCode = [int]$response.StatusCode
            Content = [string]$response.Content
        }
    } catch {
        $statusCode = Get-ResponseStatusCode -Response $_.Exception.Response
        $content = ''
        $errorDetailsMessage = [string]$_.ErrorDetails.Message
        try {
            if ($_.Exception.Response) {
                $errorResponse = $_.Exception.Response
                if ($errorResponse -is [System.Net.HttpWebResponse]) {
                    $responseStream = $errorResponse.GetResponseStream()
                    if ($responseStream) {
                        $reader = New-Object System.IO.StreamReader($responseStream)
                        $content = $reader.ReadToEnd()
                        $reader.Close()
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
            -not [string]::IsNullOrWhiteSpace($errorDetailsMessage)) {
            $content = $errorDetailsMessage
        }

        return [PSCustomObject]@{
            StatusCode = $statusCode
            Content = [string]$content
        }
    }
}

function ConvertFrom-JsonOrNull {
    param([string]$Text)
    try { return ConvertFrom-Json -InputObject $Text -ErrorAction Stop } catch { return $null }
}

function Get-IntegrationPath {
    param([string]$Id)
    return '/api/integrations/' + [System.Uri]::EscapeDataString($Id)
}

function Remove-CreatedIntegration {
    if (-not $script:IntegrationCreated -or $script:IntegrationDeleted -or
        [string]::IsNullOrWhiteSpace($script:IntegrationId)) {
        return
    }

    $path = Get-IntegrationPath -Id $script:IntegrationId
    $deleteResponse = Invoke-ApiRequest -Method 'DELETE' -Path $path -Headers $script:AdminHeaders
    $verifyResponse = Invoke-ApiRequest -Method 'GET' -Path $path -Headers $script:AdminHeaders
    if ($verifyResponse.StatusCode -eq 404) {
        $script:IntegrationDeleted = $true
        Add-Result -Name 'Cleanup removed the test integration' -Passed $true -Details 'The unique integration returns HTTP 404.'
    } else {
        Add-Result -Name 'Cleanup removed the test integration' -Passed $false -Details "DELETE returned HTTP $($deleteResponse.StatusCode); follow-up GET returned HTTP $($verifyResponse.StatusCode)."
    }
}

$Results = @()
$RunId = 'phase3-' + [Guid]::NewGuid().ToString('N')
$IntegrationCreated = $false
$IntegrationDeleted = $false
$IntegrationId = ''
$ApiKey = ''
$AdminHeaders = @{}
$fatalFailure = $false

Write-Host ''
Write-Host '============================================================'
Write-Host 'SecureWatch integration lifecycle test'
Write-Host "Backend: $BackendBaseUrl"
Write-Host '============================================================'

try {
    Assert-LocalServiceUrl -Url $BackendBaseUrl
    Add-Result -Name 'Backend URL is localhost only' -Passed $true -Details 'Remote and non-root URLs are rejected.'

    $AdminUsername = Get-SecureWatchConfigValue -Name 'SECUREWATCH_ADMIN_USERNAME' -DefaultValue ''
    $AdminPassword = Get-SecureWatchConfigValue -Name 'SECUREWATCH_ADMIN_PASSWORD' -DefaultValue ''
    $NodeEnvironment = Get-SecureWatchConfigValue -Name 'NODE_ENV' -DefaultValue 'development'

    Assert-Check -Name 'Production environment is blocked' -Passed ($NodeEnvironment -ine 'production') -Details 'NODE_ENV is not production.'
    Assert-Check -Name 'Admin credentials are configured' -Passed (-not [string]::IsNullOrWhiteSpace($AdminUsername) -and -not [string]::IsNullOrWhiteSpace($AdminPassword)) -Details 'Both required admin settings are present.'

    $healthResponse = Invoke-ApiRequest -Method 'GET' -Path '/health'
    $healthJson = ConvertFrom-JsonOrNull -Text $healthResponse.Content
    $healthValid = $healthResponse.StatusCode -eq 200 -and
        $healthJson -and
        $healthJson.status -eq 'OK' -and
        -not [string]::IsNullOrWhiteSpace([string]$healthJson.environment)
    Assert-Check -Name 'Backend health responds with a valid environment' -Passed $healthValid -Details "HTTP $($healthResponse.StatusCode); health status and environment were returned."
    Assert-Check -Name 'Backend health environment is not production' -Passed ([string]$healthJson.environment -ine 'production') -Details "Backend reports environment '$($healthJson.environment)'."

    $loginResponse = Invoke-ApiRequest -Method 'POST' -Path '/api/auth/login' -Body @{
        username = $AdminUsername
        password = $AdminPassword
    }
    $loginJson = ConvertFrom-JsonOrNull -Text $loginResponse.Content
    $token = [string]$loginJson.token
    Assert-Check -Name 'Admin authentication returns a JWT' -Passed ($loginResponse.StatusCode -eq 200 -and -not [string]::IsNullOrWhiteSpace($token)) -Details "HTTP $($loginResponse.StatusCode); token was returned and retained without printing it."
    $AdminHeaders = @{ Authorization = "Bearer $token" }

    $integrationName = "SecureWatch Phase 3 $RunId"
    $createResponse = Invoke-ApiRequest -Method 'POST' -Path '/api/integrations' -Headers $AdminHeaders -Body @{
        name = $integrationName
        description = 'Temporary integration lifecycle test record.'
        mode = 'monitor'
        environment = 'development'
    }
    $createJson = ConvertFrom-JsonOrNull -Text $createResponse.Content
    $IntegrationId = [string]$createJson.integration.id
    $ApiKey = [string]$createJson.apiKey
    if (-not [string]::IsNullOrWhiteSpace($IntegrationId)) {
        $IntegrationCreated = $true
    }
    Assert-Check -Name 'Integration is created with ID and API key' -Passed ($createResponse.StatusCode -eq 201 -and -not [string]::IsNullOrWhiteSpace($IntegrationId) -and -not [string]::IsNullOrWhiteSpace($ApiKey)) -Details "HTTP $($createResponse.StatusCode); integration ID and API key are present; secret values are not printed."
    Assert-Check -Name 'Integration uses requested mode and environment' -Passed ($createJson.integration.mode -eq 'monitor' -and $createJson.integration.environment -eq 'development') -Details 'Created integration is monitor/development.'

    $inspectResponse = Invoke-ApiRequest -Method 'POST' -Path '/api/collector/inspect' -Headers @{ 'x-securewatch-api-key' = $ApiKey } -Body @{
        method = 'GET'
        url = 'https://example.test/products/status'
        path = '/products/status'
        headers = @{ 'user-agent' = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36' }
        source = 'phase3-integration-test'
    }
    $inspectJson = ConvertFrom-JsonOrNull -Text $inspectResponse.Content
    Assert-Check -Name 'Collector allows harmless synthetic request' -Passed ($inspectResponse.StatusCode -eq 200 -and $inspectJson.success -eq $true -and $inspectJson.decision.allow -eq $true -and $inspectJson.decision.shouldBlock -eq $false) -Details "HTTP $($inspectResponse.StatusCode); successful inspection returned an allowed decision."

    $integrationPath = Get-IntegrationPath -Id $IntegrationId
    $readResponse = Invoke-ApiRequest -Method 'GET' -Path $integrationPath -Headers $AdminHeaders
    $readJson = ConvertFrom-JsonOrNull -Text $readResponse.Content
    Assert-Check -Name 'Integration request counter increased to one' -Passed ($readResponse.StatusCode -eq 200 -and [int]$readJson.integration.totalRequests -eq 1) -Details "HTTP $($readResponse.StatusCode); totalRequests=$($readJson.integration.totalRequests)."

    $disableResponse = Invoke-ApiRequest -Method 'PUT' -Path ($integrationPath + '/disable') -Headers $AdminHeaders
    $disableJson = ConvertFrom-JsonOrNull -Text $disableResponse.Content
    Assert-Check -Name 'Integration is disabled' -Passed ($disableResponse.StatusCode -eq 200 -and $disableJson.integration.isActive -eq $false) -Details "HTTP $($disableResponse.StatusCode); integration is inactive."

    $disabledInspectResponse = Invoke-ApiRequest -Method 'POST' -Path '/api/collector/inspect' -Headers @{ 'x-securewatch-api-key' = $ApiKey } -Body @{
        method = 'GET'
        url = 'https://example.test/products/status'
        path = '/products/status'
        source = 'phase3-integration-test'
    }
    $disabledInspectJson = ConvertFrom-JsonOrNull -Text $disabledInspectResponse.Content
    $disabledResponseCode = ''
    if ($null -ne $disabledInspectJson -and $null -ne $disabledInspectJson.PSObject.Properties['code']) {
        $disabledResponseCode = [string]$disabledInspectJson.code
    }
    if ($null -eq $disabledInspectJson) {
        if ([string]::IsNullOrWhiteSpace($disabledInspectResponse.Content)) {
            $disabledResponseDetail = 'response body was empty.'
        } else {
            $disabledResponseDetail = 'response body was not valid JSON.'
        }
    } elseif ([string]::IsNullOrWhiteSpace($disabledResponseCode)) {
        $disabledResponseDetail = 'valid JSON response did not contain a code field.'
    } else {
        $disabledResponseDetail = "parsed response code was '$disabledResponseCode'."
    }
    Assert-Check -Name 'Disabled API key is rejected by collector' -Passed ($disabledInspectResponse.StatusCode -eq 401 -and $disabledResponseCode -ceq 'integration_disabled') -Details "HTTP $($disabledInspectResponse.StatusCode); $disabledResponseDetail Expected code: integration_disabled."

    $deleteResponse = Invoke-ApiRequest -Method 'DELETE' -Path $integrationPath -Headers $AdminHeaders
    $deleteJson = ConvertFrom-JsonOrNull -Text $deleteResponse.Content
    $missingResponse = Invoke-ApiRequest -Method 'GET' -Path $integrationPath -Headers $AdminHeaders
    if ($missingResponse.StatusCode -eq 404) {
        $IntegrationDeleted = $true
    }
    Assert-Check -Name 'Integration deletion succeeds' -Passed (($deleteResponse.StatusCode -eq 200 -or $deleteResponse.StatusCode -eq 204) -and $deleteJson.success -eq $true -and $IntegrationDeleted) -Details "DELETE returned HTTP $($deleteResponse.StatusCode); follow-up GET returned HTTP $($missingResponse.StatusCode)."
    Assert-Check -Name 'Deleted integration returns 404' -Passed ($missingResponse.StatusCode -eq 404) -Details "Follow-up GET returned HTTP $($missingResponse.StatusCode)."

    $auditPath = '/api/audit?search=' + [System.Uri]::EscapeDataString($IntegrationId)
    $auditResponse = Invoke-ApiRequest -Method 'GET' -Path $auditPath -Headers $AdminHeaders
    $auditJson = ConvertFrom-JsonOrNull -Text $auditResponse.Content
    $expectedActions = @('integration.created', 'integration.disabled', 'integration.deleted')
    $matchingEvents = @($auditJson.events | Where-Object { $_.entityId -eq $IntegrationId })
    $missingActions = @($expectedActions | Where-Object {
        $action = $_
        -not (@($matchingEvents | Where-Object { $_.action -eq $action }).Count -gt 0)
    })
    Assert-Check -Name 'Audit contains create, disable, and delete events' -Passed ($auditResponse.StatusCode -eq 200 -and $missingActions.Count -eq 0) -Details "HTTP $($auditResponse.StatusCode); exact integration ID matched all expected actions."
} catch {
    $fatalFailure = $true
    if ($Results.Count -eq 0 -or $Results[-1].Status -ne 'FAIL') {
        Add-Result -Name 'Lifecycle test stopped' -Passed $false -Details $_.Exception.Message
    }
} finally {
    try {
        Remove-CreatedIntegration
    } catch {
        $fatalFailure = $true
        Add-Result -Name 'Cleanup removed the test integration' -Passed $false -Details 'Cleanup request or verification failed.'
    }
}

if ($IntegrationCreated -and -not $IntegrationDeleted) {
    $fatalFailure = $true
}

$failedCount = @($Results | Where-Object { $_.Status -eq 'FAIL' }).Count
if ($failedCount -gt 0) { $fatalFailure = $true }

$reportPath = Join-Path ([System.IO.Path]::GetTempPath()) ("securewatch-integration-lifecycle-{0}.txt" -f $RunId)
try {
    $reportLines = @(
        'SecureWatch integration lifecycle test',
        "Run ID: $RunId",
        "Backend: $BackendBaseUrl",
        "Integration ID: $(if ($IntegrationId) { $IntegrationId } else { '(not created)' })",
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

Write-Host ''
Write-Host '============================================================'
Write-Host 'FINAL SUMMARY'
Write-Host '============================================================'
$Results | Format-Table -AutoSize
Write-Host "Passed: $(@($Results | Where-Object { $_.Status -eq 'PASS' }).Count)"
Write-Host "Failed: $(@($Results | Where-Object { $_.Status -eq 'FAIL' }).Count)"

if ($fatalFailure) {
    Write-Host 'Integration lifecycle test failed.' -ForegroundColor Red
    exit 1
}

Write-Host 'Integration lifecycle test passed.' -ForegroundColor Green
exit 0
