$ErrorActionPreference = "Stop"

$BaseUrl = "http://localhost:5000"
$Results = @()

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

$adminLogin = Login -Username "admin" -Password "admin123"
Add-Result "Admin login" ($adminLogin.StatusCode -eq 200 -and [bool]$adminLogin.Token) "status=$($adminLogin.StatusCode)"

if (-not $adminLogin.Token) {
    throw "Admin login failed. Cannot continue."
}

$adminHeaders = @{
    Authorization = "Bearer $($adminLogin.Token)"
}

Upsert-TestUser -AdminHeaders $adminHeaders -Username "analyst_test" -Name "Analyst Test" -Role "analyst" -Password "Analyst123!"
Upsert-TestUser -AdminHeaders $adminHeaders -Username "viewer_test" -Name "Viewer Test" -Role "viewer" -Password "Viewer123!"

$analystLogin = Login -Username "analyst_test" -Password "Analyst123!"
$viewerLogin = Login -Username "viewer_test" -Password "Viewer123!"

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

Write-Host ""
Write-Host "============================================================"
Write-Host "ROLE TEST SUMMARY"
Write-Host "============================================================"

$Results | Format-Table -AutoSize

$reportPath = "C:\Users\Ionut\Desktop\securewatch\securewatch-role-test-report.txt"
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
