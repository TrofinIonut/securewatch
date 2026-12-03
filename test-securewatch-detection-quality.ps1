$ErrorActionPreference = "Stop"

$BaseUrl = "http://localhost:5000"
$RunId = "dq-" + (Get-Date -Format "yyyyMMddHHmmss")
$Results = @()

function Add-Result {
    param(
        [string]$Group,
        [string]$Name,
        [string]$Expected,
        [string]$Actual,
        [string]$Status,
        [string]$Details = ""
    )

    $script:Results += [PSCustomObject]@{
        Group = $Group
        Name = $Name
        Expected = $Expected
        Actual = $Actual
        Status = $Status
        Details = $Details
    }

    $color = "Gray"
    if ($Status -eq "PASS") { $color = "Green" }
    elseif ($Status -eq "FAIL") { $color = "Red" }
    elseif ($Status -eq "WARN") { $color = "Yellow" }

    Write-Host "[$Status] $Group - $Name" -ForegroundColor $color
    Write-Host "       Expected: $Expected"
    Write-Host "       Actual:   $Actual"

    if ($Details) {
        Write-Host "       Details:  $Details"
    }
}

function Get-HeaderValue {
    param(
        $Headers,
        [string]$Name
    )

    if ($null -eq $Headers) {
        return ""
    }

    try {
        foreach ($key in $Headers.Keys) {
            if ([string]::Equals([string]$key, $Name, [System.StringComparison]::OrdinalIgnoreCase)) {
                return [string]$Headers[$key]
            }
        }
    } catch {}

    try {
        $value = $Headers.Get($Name)
        if ($value) {
            return [string]$value
        }
    } catch {}

    return ""
}

function Invoke-SwRequest {
    param(
        [string]$Method,
        [string]$Url,
        $Body = $null,
        [string]$ContentType = "application/json",
        [hashtable]$ExtraHeaders = @{}
    )

    $headers = @{
        "X-SecureWatch-Test-Run" = $RunId
        "Accept-Language" = "en-US,en;q=0.9"
    }

    $browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"

    foreach ($key in $ExtraHeaders.Keys) {
        $headers[$key] = $ExtraHeaders[$key]
    }

    try {
        $params = @{
            Uri = $Url
            Method = $Method
            Headers = $headers
            UseBasicParsing = $true
            ErrorAction = "Stop"
            UserAgent = $browserUserAgent
        }

        if ($null -ne $Body) {
            if ($Body -is [string]) {
                $params.Body = $Body
            } else {
                $params.Body = ($Body | ConvertTo-Json -Depth 20)
            }

            $params.ContentType = $ContentType
        }

        $response = Invoke-WebRequest @params

        return [PSCustomObject]@{
            StatusCode = [int]$response.StatusCode
            Content = [string]$response.Content
            Headers = $response.Headers
            Error = ""
        }
    } catch {
        $statusCode = 0
        $content = $_.Exception.Message
        $headers = @{}

        if ($_.Exception.Response) {
            try {
                $statusCode = [int]$_.Exception.Response.StatusCode
            } catch {}

            try {
                $headers = $_.Exception.Response.Headers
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
            Headers = $headers
            Error = $_.Exception.Message
        }
    }
}

function Get-DetectionSummary {
    param($Response)

    $detected = Get-HeaderValue -Headers $Response.Headers -Name "X-SecureWatch-Detected"
    $type = Get-HeaderValue -Headers $Response.Headers -Name "X-SecureWatch-Detection-Type"
    $action = Get-HeaderValue -Headers $Response.Headers -Name "X-SecureWatch-Action"

    $isDetected = [string]::Equals($detected, "true", [System.StringComparison]::OrdinalIgnoreCase)

    return [PSCustomObject]@{
        IsDetected = $isDetected
        HeaderDetected = $detected
        DetectionType = $type
        Action = $action
        StatusCode = $Response.StatusCode
    }
}

function Test-MaliciousCase {
    param(
        [string]$Name,
        [string]$Method,
        [string]$Url,
        $Body = $null,
        [string]$ContentType = "application/json",
        [bool]$Required = $true
    )

    $response = Invoke-SwRequest -Method $Method -Url $Url -Body $Body -ContentType $ContentType
    $summary = Get-DetectionSummary -Response $response

    $group = "Bypass probe"
    if ($Required) {
        $group = "Required malicious"
    }

    $actual = "status=$($summary.StatusCode), detected=$($summary.HeaderDetected), type=$($summary.DetectionType), action=$($summary.Action)"

    if ($summary.IsDetected) {
        Add-Result `
            -Group $group `
            -Name $Name `
            -Expected "Attack should be detected" `
            -Actual $actual `
            -Status "PASS"
    } else {
        $status = "WARN"
        if ($Required) {
            $status = "FAIL"
        }

        Add-Result `
            -Group $group `
            -Name $Name `
            -Expected "Attack should be detected" `
            -Actual $actual `
            -Status $status `
            -Details "Useful input for the next detection-hardening pass."
    }
}

function Test-BenignCase {
    param(
        [string]$Name,
        [string]$Method,
        [string]$Url,
        $Body = $null,
        [string]$ContentType = "application/json"
    )

    $response = Invoke-SwRequest -Method $Method -Url $Url -Body $Body -ContentType $ContentType
    $summary = Get-DetectionSummary -Response $response

    $actual = "status=$($summary.StatusCode), detected=$($summary.HeaderDetected), type=$($summary.DetectionType), action=$($summary.Action)"

    if (-not $summary.IsDetected) {
        Add-Result `
            -Group "Benign traffic" `
            -Name $Name `
            -Expected "Request should not be detected as an attack" `
            -Actual $actual `
            -Status "PASS"
    } else {
        Add-Result `
            -Group "Benign traffic" `
            -Name $Name `
            -Expected "Request should not be detected as an attack" `
            -Actual $actual `
            -Status "FAIL" `
            -Details "Possible false positive. This should be tuned."
    }
}

function Enc {
    param([string]$Value)
    return [System.Uri]::EscapeDataString($Value)
}

Write-Host ""
Write-Host "SecureWatch detection quality test"
Write-Host "Run id: $RunId"
Write-Host "Base URL: $BaseUrl"
Write-Host ""

$health = Invoke-SwRequest -Method "GET" -Url "$BaseUrl/health"

if ($health.StatusCode -ne 200) {
    Add-Result `
        -Group "Preflight" `
        -Name "Backend health" `
        -Expected "HTTP 200" `
        -Actual "status=$($health.StatusCode)" `
        -Status "FAIL" `
        -Details "Start the backend in development mode first with npm run dev:backend. Test-only routes are intentionally unavailable in production."

    $Results | Format-Table -AutoSize
    exit 1
}

Add-Result `
    -Group "Preflight" `
    -Name "Backend health" `
    -Expected "HTTP 200" `
    -Actual "status=$($health.StatusCode)" `
    -Status "PASS"

Write-Host ""
Write-Host "Running benign false-positive checks first..."
Write-Host ""

Test-BenignCase `
    -Name "Normal numeric lookup" `
    -Method "GET" `
    -Url "$BaseUrl/api/test/sql?id=12345"

Test-BenignCase `
    -Name "Normal comment with punctuation" `
    -Method "POST" `
    -Url "$BaseUrl/api/test/comment" `
    -Body @{
        comment = "Hello team, the report looks good. Price is under 20 dollars."
    }

Test-BenignCase `
    -Name "Normal filename" `
    -Method "GET" `
    -Url "$BaseUrl/api/test/file?file=$(Enc "reports/2026/security-summary.pdf")"

Test-BenignCase `
    -Name "Normal command-like status label" `
    -Method "POST" `
    -Url "$BaseUrl/api/test/execute" `
    -Body @{
        command = "status-check"
    }

Test-BenignCase `
    -Name "Normal template text" `
    -Method "POST" `
    -Url "$BaseUrl/api/test/template" `
    -Body @{
        template = "Hello user, your ticket has been received."
    }

Test-BenignCase `
    -Name "Normal login failure" `
    -Method "POST" `
    -Url "$BaseUrl/api/test/login" `
    -Body @{
        username = "normal_user"
        password = "wrong-but-normal"
    }

Test-BenignCase `
    -Name "Normal protected site page read" `
    -Method "GET" `
    -Url "$BaseUrl/api/site/page"

Write-Host ""
Write-Host "Running required malicious detection checks..."
Write-Host ""

$sqlBaseline = "1' OR '1'='1"
$sqlUnion = "1 UNION SELECT username,password FROM users"
$xssPayload = "<script>alert('securewatch')</script>"
$pathTraversal = "../../../../etc/passwd"
$commandInjection = "status; cat /etc/passwd"
$ldapInjection = '*)(|(uid=*))'
$xxePayload = '<?xml version="1.0"?><!DOCTYPE data [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]><data>&xxe;</data>'

Test-MaliciousCase `
    -Name "SQL injection baseline" `
    -Method "GET" `
    -Url "$BaseUrl/api/test/sql?id=$(Enc $sqlBaseline)"

Test-MaliciousCase `
    -Name "SQL injection union select" `
    -Method "GET" `
    -Url "$BaseUrl/api/test/sql?id=$(Enc $sqlUnion)"

Test-MaliciousCase `
    -Name "XSS script tag" `
    -Method "POST" `
    -Url "$BaseUrl/api/test/comment" `
    -Body @{
        comment = $xssPayload
    }

Test-MaliciousCase `
    -Name "Path traversal" `
    -Method "GET" `
    -Url "$BaseUrl/api/test/file?file=$(Enc $pathTraversal)"

Test-MaliciousCase `
    -Name "Command injection" `
    -Method "POST" `
    -Url "$BaseUrl/api/test/execute" `
    -Body @{
        command = $commandInjection
    }

Test-MaliciousCase `
    -Name "NoSQL operator injection" `
    -Method "POST" `
    -Url "$BaseUrl/api/test/nosql" `
    -Body @{
        query = @{
            username = "admin"
            password = @{
                '$ne' = $null
            }
        }
    }

Test-MaliciousCase `
    -Name "SSTI expression" `
    -Method "POST" `
    -Url "$BaseUrl/api/test/template" `
    -Body @{
        template = "{{7*7}}"
    }

Test-MaliciousCase `
    -Name "LDAP injection" `
    -Method "GET" `
    -Url "$BaseUrl/api/test/ldap?username=$(Enc $ldapInjection)"

Test-MaliciousCase `
    -Name "XXE payload" `
    -Method "POST" `
    -Url "$BaseUrl/api/test/xml" `
    -Body $xxePayload `
    -ContentType "application/xml"

Test-MaliciousCase `
    -Name "Honeypot path" `
    -Method "GET" `
    -Url "$BaseUrl/.git/config"

Write-Host ""
Write-Host "Running bypass probes..."
Write-Host ""

$sqlCommentObfuscation = "1/**/UNION/**/SELECT/**/password/**/FROM/**/users"
$mixedCaseXss = '<ScRiPt>confirm(1)</ScRiPt>'
$encodedTraversal = "..%2F..%2F..%2Fwindows%2Fwin.ini"
$shellOperatorCommand = 'ping 127.0.0.1 && whoami'

Test-MaliciousCase `
    -Name "SQL injection with comment obfuscation" `
    -Method "GET" `
    -Url "$BaseUrl/api/test/sql?id=$(Enc $sqlCommentObfuscation)" `
    -Required $false

Test-MaliciousCase `
    -Name "Mixed-case XSS" `
    -Method "POST" `
    -Url "$BaseUrl/api/test/comment" `
    -Body @{
        comment = $mixedCaseXss
    } `
    -Required $false

Test-MaliciousCase `
    -Name "Encoded path traversal" `
    -Method "GET" `
    -Url "$BaseUrl/api/test/file?file=$encodedTraversal" `
    -Required $false

Test-MaliciousCase `
    -Name "Command injection with shell operator" `
    -Method "POST" `
    -Url "$BaseUrl/api/test/execute" `
    -Body @{
        command = $shellOperatorCommand
    } `
    -Required $false

Write-Host ""
Write-Host "Detection quality summary"
Write-Host ""

$Results | Format-Table -AutoSize

$requiredFailures = @($Results | Where-Object {
    $_.Status -eq "FAIL" -and $_.Group -ne "Bypass probe"
}).Count

$warnings = @($Results | Where-Object {
    $_.Status -eq "WARN"
}).Count

$passes = @($Results | Where-Object {
    $_.Status -eq "PASS"
}).Count

$reportPath = Join-Path $PSScriptRoot "securewatch-detection-quality-report.txt"

$Results |
    Sort-Object Group, Name |
    Format-Table -AutoSize |
    Out-String |
    Set-Content -Path $reportPath -Encoding UTF8

Add-Content -Path $reportPath -Encoding UTF8 -Value ""
Add-Content -Path $reportPath -Encoding UTF8 -Value "Run id: $RunId"
Add-Content -Path $reportPath -Encoding UTF8 -Value "Passes: $passes"
Add-Content -Path $reportPath -Encoding UTF8 -Value "Warnings: $warnings"
Add-Content -Path $reportPath -Encoding UTF8 -Value "Required failures: $requiredFailures"

Write-Host "Report saved to $reportPath"

if ($warnings -gt 0) {
    Write-Host ""
    Write-Host "Some bypass probes were not detected. That does not break the project, but it tells us what to harden next." -ForegroundColor Yellow
}

if ($requiredFailures -gt 0) {
    Write-Host ""
    Write-Host "Detection quality test failed. Fix the required failures before calling detection reliable." -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "Detection quality test passed." -ForegroundColor Green
exit 0


