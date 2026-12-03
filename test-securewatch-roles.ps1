$ErrorActionPreference = "Stop"

# WARNING: This test creates or updates the two dedicated test accounts configured below.
# Those accounts remain in the local application after the test, with their configured test passwords.
# Use usernames reserved only for testing; do not point this script at production.

$BaseUrl = if ([string]::IsNullOrWhiteSpace($env:SECUREWATCH_BACKEND_URL)) {
    "http://localhost:5000"
} else {
    ($env:SECUREWATCH_BACKEND_URL).TrimEnd([char]'/')
}
. (Join-Path $PSScriptRoot "scripts/TestEnvironment.ps1")
$AdminUsername = Get-SecureWatchConfigValue -Name "SECUREWATCH_ADMIN_USERNAME" -DefaultValue ""
$AdminPassword = Get-SecureWatchConfigValue -Name "SECUREWATCH_ADMIN_PASSWORD" -DefaultValue ""
$AnalystTestUsername = Get-SecureWatchConfigValue -Name "SECUREWATCH_TEST_ANALYST_USERNAME" -DefaultValue ""
$AnalystTestPassword = Get-SecureWatchConfigValue -Name "SECUREWATCH_TEST_ANALYST_PASSWORD" -DefaultValue ""
$ViewerTestUsername = Get-SecureWatchConfigValue -Name "SECUREWATCH_TEST_VIEWER_USERNAME" -DefaultValue ""
$ViewerTestPassword = Get-SecureWatchConfigValue -Name "SECUREWATCH_TEST_VIEWER_PASSWORD" -DefaultValue ""
$NodeEnvironment = Get-SecureWatchConfigValue -Name "NODE_ENV" -DefaultValue "development"
if ($NodeEnvironment -ieq "production") {
    throw "Role integration tests are disabled when NODE_ENV=production. Use a dedicated local development environment."
}
$requiredConfig = @{
    SECUREWATCH_ADMIN_USERNAME = $AdminUsername
    SECUREWATCH_ADMIN_PASSWORD = $AdminPassword
    SECUREWATCH_TEST_ANALYST_USERNAME = $AnalystTestUsername
    SECUREWATCH_TEST_ANALYST_PASSWORD = $AnalystTestPassword
    SECUREWATCH_TEST_VIEWER_USERNAME = $ViewerTestUsername
    SECUREWATCH_TEST_VIEWER_PASSWORD = $ViewerTestPassword
}
$missingConfig = @($requiredConfig.GetEnumerator() | Where-Object { [string]::IsNullOrWhiteSpace([string]$_.Value) } | ForEach-Object { $_.Key })
if ($missingConfig.Count -gt 0) {
    throw "Missing required local test configuration: $($missingConfig -join ", "). Set these in backend/.env or the process environment. No default credentials are used."
}
$usernamePattern = '^[A-Za-z0-9._-]{3,64}$'
foreach ($entry in @(
    @{ Name = "SECUREWATCH_TEST_ANALYST_USERNAME"; Value = $AnalystTestUsername },
    @{ Name = "SECUREWATCH_TEST_VIEWER_USERNAME"; Value = $ViewerTestUsername }
)) {
    if ($entry.Value -notmatch $usernamePattern) {
        throw "$($entry.Name) must be 3-64 characters and contain only letters, numbers, dots, underscores, or hyphens."
    }
}
if ($AnalystTestUsername -eq $AdminUsername -or $ViewerTestUsername -eq $AdminUsername -or $AnalystTestUsername -eq $ViewerTestUsername) {
    throw "The administrator username and the two dedicated test usernames must all be different."
}
if ($AnalystTestPassword.Length -lt 12 -or $ViewerTestPassword.Length -lt 12) {
    throw "The dedicated analyst and viewer test passwords must each be at least 12 characters."
}
if ($AnalystTestPassword -eq $AdminPassword -or $ViewerTestPassword -eq $AdminPassword -or $AnalystTestPassword -eq $ViewerTestPassword) {
    throw "The administrator password and the two dedicated test passwords must all be different."
}
$Results = @()

function Assert-LocalServiceUrl {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,
        [Parameter(Mandatory = $true)]
        [string]$Url
    )

    try {
        $parsedUrl = [System.Uri]$Url
    } catch {
        throw "$Name must be a valid absolute URL on localhost."
    }

    $allowedHosts = @("localhost", "127.0.0.1", "::1", "[::1]")
    if (($parsedUrl.Scheme -ne "http" -and $parsedUrl.Scheme -ne "https") -or
        $allowedHosts -notcontains $parsedUrl.Host -or
        -not [string]::IsNullOrEmpty($parsedUrl.UserInfo) -or
        -not [string]::IsNullOrEmpty($parsedUrl.Query) -or
        -not [string]::IsNullOrEmpty($parsedUrl.Fragment) -or
        ($parsedUrl.AbsolutePath -ne "/")) {
        throw "$Name must use http(s)://localhost, 127.0.0.1, or [::1], with no credentials or extra URL path. Remote targets are blocked because this script performs security tests and may create or modify test data."
    }
}

Assert-LocalServiceUrl -Name "Backend URL" -Url $BaseUrl


function Add-Result {
    param(
        [string]$Name,
        [bool]$Passed,
        [string]$Details = ""
    )

    $status = if ($Passed) { "PASS" } else { "FAIL" }

    $script:Results += [PSCustomObject]@{
        Status = $status
        Name = $Name
        Details = $Details
    }

    if ($Passed) {
        Write-Host "[$status] $Name - $Details" -ForegroundColor Green
    } else {
        Write-Host "[$status] $Name - $Details" -ForegroundColor Red
    }
}

function Invoke-TestRequest {
    param(
        [string]$Method,
        [string]$Url,
        [hashtable]$Headers = @{},
        $Body = $null
    )

    try {
        $params = @{
            Uri = $Url
            Method = $Method
            Headers = $Headers
            UseBasicParsing = $true
            ErrorAction = "Stop"
        }

        if ($null -ne $Body) {
            $params.Body = ($Body | ConvertTo-Json -Depth 20)
            $params.ContentType = "application/json"
        }

        $response = Invoke-WebRequest @params

        return [PSCustomObject]@{
            StatusCode = [int]$response.StatusCode
            Content = [string]$response.Content
            Error = $null
        }
    } catch {
        $statusCode = 0
        $content = $_.Exception.Message

        if ($_.Exception.Response) {
            try {
                $statusCode = [int]$_.Exception.Response.StatusCode
            } catch {}

            try {
                $stream = $_.Exception.Response.GetResponseStream()
                if ($stream) {
                    $reader = New-Object System.IO.StreamReader($stream)
                    $content = $reader.ReadToEnd()
                    $reader.Close()
                }
            } catch {}
        }

        return [PSCustomObject]@{
            StatusCode = $statusCode
            Content = [string]$content
            Error = $_.Exception.Message
        }
    }
}

function Get-Json {
    param([string]$Text)

    try {
        return $Text | ConvertFrom-Json
    } catch {
        return $null
    }
}

function Login {
    param(
        [string]$Username,
        [string]$Password
    )

    $response = Invoke-TestRequest -Method "POST" -Url "$BaseUrl/api/auth/login" -Body @{
        username = $Username
        password = $Password
    }

    $json = Get-Json $response.Content

    return [PSCustomObject]@{
        StatusCode = $response.StatusCode
        Token = $json.token
        User = $json.user
    }
}

function Expect-Status {
    param(
        [string]$Name,
        [string]$Method,
        [string]$Path,
        [int[]]$Expected,
        [hashtable]$Headers = @{},
        $Body = $null
    )

    $response = Invoke-TestRequest -Method $Method -Url "$BaseUrl$Path" -Headers $Headers -Body $Body
    $passed = $Expected -contains $response.StatusCode

    Add-Result $Name $passed "$Method $Path returned $($response.StatusCode), expected $($Expected -join ', ')"

    return $response
}

function Upsert-TestUser {
    param(
        [hashtable]$AdminHeaders,
        [string]$Username,
        [string]$Name,
        [string]$Role,
        [string]$Password
    )

    $create = Invoke-TestRequest -Method "POST" -Url "$BaseUrl/api/users" -Headers $AdminHeaders -Body @{
        username = $Username
        name = $Name
        role = $Role
        password = $Password
        isActive = $true
    }

    if ($create.StatusCode -eq 200) {
        Add-Result "Create $Role user" $true "$Username created"
        return
    }

    if ($create.StatusCode -eq 409) {
        $update = Invoke-TestRequest -Method "PUT" -Url "$BaseUrl/api/users/$Username" -Headers $AdminHeaders -Body @{
            name = $Name
            role = $Role
            password = $Password
            isActive = $true
        }

        Add-Result "Update existing $Role user" ($update.StatusCode -eq 200) "$Username update returned $($update.StatusCode)"
        return
    }

    Add-Result "Create/update $Role user" $false "$Username returned $($create.StatusCode): $($create.Content)"
}

Write-Host ""
Write-Host "============================================================"
Write-Host "SecureWatch role permission test"
Write-Host "============================================================"
Write-Host ""

$adminLogin = Login -Username $AdminUsername -Password $AdminPassword
Add-Result "Admin login" ($adminLogin.StatusCode -eq 200 -and [bool]$adminLogin.Token) "status=$($adminLogin.StatusCode)"

if (-not $adminLogin.Token) {
    throw "Admin login failed. Cannot continue."
}

$adminHeaders = @{
    Authorization = "Bearer $($adminLogin.Token)"
}

Upsert-TestUser -AdminHeaders $adminHeaders -Username $AnalystTestUsername -Name "Analyst Test" -Role "analyst" -Password $AnalystTestPassword
Upsert-TestUser -AdminHeaders $adminHeaders -Username $ViewerTestUsername -Name "Viewer Test" -Role "viewer" -Password $ViewerTestPassword

$analystLogin = Login -Username $AnalystTestUsername -Password $AnalystTestPassword
$viewerLogin = Login -Username $ViewerTestUsername -Password $ViewerTestPassword

Add-Result "Analyst login" ($analystLogin.StatusCode -eq 200 -and [bool]$analystLogin.Token) "status=$($analystLogin.StatusCode), role=$($analystLogin.User.role)"
Add-Result "Viewer login" ($viewerLogin.StatusCode -eq 200 -and [bool]$viewerLogin.Token) "status=$($viewerLogin.StatusCode), role=$($viewerLogin.User.role)"

$analystHeaders = @{
    Authorization = "Bearer $($analystLogin.Token)"
}

$viewerHeaders = @{
    Authorization = "Bearer $($viewerLogin.Token)"
}

Expect-Status "Admin can access users" "GET" "/api/users" @(200) -Headers $adminHeaders | Out-Null
Expect-Status "Admin can access diagnostics" "GET" "/api/diagnostics" @(200) -Headers $adminHeaders | Out-Null
Expect-Status "Admin can access integrations" "GET" "/api/integrations" @(200) -Headers $adminHeaders | Out-Null
Expect-Status "Admin can access audit" "GET" "/api/audit" @(200) -Headers $adminHeaders | Out-Null
Expect-Status "Admin can access policy" "GET" "/api/policy" @(200) -Headers $adminHeaders | Out-Null

Expect-Status "Analyst cannot access users admin page API" "GET" "/api/users" @(403) -Headers $analystHeaders | Out-Null
Expect-Status "Analyst cannot access diagnostics admin API" "GET" "/api/diagnostics" @(403) -Headers $analystHeaders | Out-Null
Expect-Status "Analyst cannot access integrations admin API" "GET" "/api/integrations" @(403) -Headers $analystHeaders | Out-Null
Expect-Status "Analyst cannot access audit admin API" "GET" "/api/audit" @(403) -Headers $analystHeaders | Out-Null
Expect-Status "Analyst can access incident workflow" "GET" "/api/workflow/statuses" @(200) -Headers $analystHeaders | Out-Null
Expect-Status "Analyst can access alert workflow" "GET" "/api/alert-workflow/statuses" @(200) -Headers $analystHeaders | Out-Null
Expect-Status "Analyst can access simulator" "GET" "/api/simulator/scenarios" @(200) -Headers $analystHeaders | Out-Null
Expect-Status "Analyst can read security logs" "GET" "/api/security/logs" @(200) -Headers $analystHeaders | Out-Null

Expect-Status "Viewer cannot access users admin API" "GET" "/api/users" @(403) -Headers $viewerHeaders | Out-Null
Expect-Status "Viewer cannot access diagnostics admin API" "GET" "/api/diagnostics" @(403) -Headers $viewerHeaders | Out-Null
Expect-Status "Viewer cannot access integrations admin API" "GET" "/api/integrations" @(403) -Headers $viewerHeaders | Out-Null
Expect-Status "Viewer cannot access audit admin API" "GET" "/api/audit" @(403) -Headers $viewerHeaders | Out-Null
Expect-Status "Viewer cannot access simulator analyst API" "GET" "/api/simulator/scenarios" @(403) -Headers $viewerHeaders | Out-Null
Expect-Status "Viewer cannot access incident workflow analyst API" "GET" "/api/workflow/statuses" @(403) -Headers $viewerHeaders | Out-Null
Expect-Status "Viewer can read security logs" "GET" "/api/security/logs" @(200) -Headers $viewerHeaders | Out-Null
Expect-Status "Viewer can read security stats" "GET" "/api/security/stats" @(200) -Headers $viewerHeaders | Out-Null
Expect-Status "Viewer can read blocked IPs" "GET" "/api/security/blocked-ips" @(200) -Headers $viewerHeaders | Out-Null

# A role change must invalidate the user's already-issued JWT immediately.
$demotion = Invoke-TestRequest -Method "PUT" -Url "$BaseUrl/api/users/$AnalystTestUsername" -Headers $adminHeaders -Body @{
    name = "Analyst Test"
    role = "viewer"
    isActive = $true
}
Add-Result "Admin can demote an analyst" ($demotion.StatusCode -eq 200) "status=$($demotion.StatusCode)"
Expect-Status "Demotion revokes the existing analyst token" "GET" "/api/workflow/statuses" @(401) -Headers $analystHeaders | Out-Null

$demotedLogin = Login -Username $AnalystTestUsername -Password $AnalystTestPassword
Add-Result "Demoted account receives viewer role" ($demotedLogin.StatusCode -eq 200 -and $demotedLogin.User.role -eq "viewer") "status=$($demotedLogin.StatusCode), role=$($demotedLogin.User.role)"
$demotedHeaders = @{ Authorization = "Bearer $($demotedLogin.Token)" }
Expect-Status "Demoted account cannot access analyst workflow" "GET" "/api/workflow/statuses" @(403) -Headers $demotedHeaders | Out-Null

$promotion = Invoke-TestRequest -Method "PUT" -Url "$BaseUrl/api/users/$AnalystTestUsername" -Headers $adminHeaders -Body @{
    name = "Analyst Test"
    role = "analyst"
    isActive = $true
}
Add-Result "Admin can restore analyst role" ($promotion.StatusCode -eq 200) "status=$($promotion.StatusCode)"
Expect-Status "Promotion revokes the old viewer token" "GET" "/api/workflow/statuses" @(401) -Headers $demotedHeaders | Out-Null

$restoredAnalystLogin = Login -Username $AnalystTestUsername -Password $AnalystTestPassword
Add-Result "Restored analyst can log in" ($restoredAnalystLogin.StatusCode -eq 200 -and $restoredAnalystLogin.User.role -eq "analyst") "status=$($restoredAnalystLogin.StatusCode), role=$($restoredAnalystLogin.User.role)"
$restoredAnalystHeaders = @{ Authorization = "Bearer $($restoredAnalystLogin.Token)" }
Expect-Status "Restored analyst can access analyst workflow" "GET" "/api/workflow/statuses" @(200) -Headers $restoredAnalystHeaders | Out-Null

# A password reset must also invalidate every existing session for that user.
$resetPassword = ([Guid]::NewGuid().ToString("N") + "!A9")
$passwordReset = Invoke-TestRequest -Method "POST" -Url "$BaseUrl/api/users/$AnalystTestUsername/reset-password" -Headers $adminHeaders -Body @{
    newPassword = $resetPassword
}
Add-Result "Admin can reset an analyst password" ($passwordReset.StatusCode -eq 200) "status=$($passwordReset.StatusCode)"
Expect-Status "Password reset revokes the existing analyst token" "GET" "/api/workflow/statuses" @(401) -Headers $restoredAnalystHeaders | Out-Null

$resetLogin = Login -Username $AnalystTestUsername -Password $resetPassword
Add-Result "New password is accepted" ($resetLogin.StatusCode -eq 200 -and $resetLogin.User.role -eq "analyst") "status=$($resetLogin.StatusCode)"
$resetHeaders = @{ Authorization = "Bearer $($resetLogin.Token)" }
Expect-Status "New password session can access analyst workflow" "GET" "/api/workflow/statuses" @(200) -Headers $resetHeaders | Out-Null

$restorePassword = Invoke-TestRequest -Method "POST" -Url "$BaseUrl/api/users/$AnalystTestUsername/reset-password" -Headers $adminHeaders -Body @{
    newPassword = $AnalystTestPassword
}
Add-Result "Test analyst password restored" ($restorePassword.StatusCode -eq 200) "status=$($restorePassword.StatusCode)"
Expect-Status "Restoring the password revokes the temporary session" "GET" "/api/workflow/statuses" @(401) -Headers $resetHeaders | Out-Null

Write-Host ""
Write-Host "============================================================"
Write-Host "ROLE TEST SUMMARY"
Write-Host "============================================================"

$Results | Format-Table -AutoSize

$reportPath = Join-Path $PSScriptRoot "securewatch-role-test-report.txt"
$Results | Format-Table -AutoSize | Out-String | Set-Content -Path $reportPath -Encoding UTF8

Write-Host ""
Write-Host "Report saved to: $reportPath"

$failed = @($Results | Where-Object { $_.Status -eq "FAIL" })

if ($failed.Count -gt 0) {
    Write-Host ""
    Write-Host "$($failed.Count) role test(s) failed." -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "All role tests passed." -ForegroundColor Green
exit 0
