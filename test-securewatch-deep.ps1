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
        $Body = $null,
        [string]$ContentType = "application/json"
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
            Error = $null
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

function Get-Json {
    param([string]$Text)

    try {
        return $Text | ConvertFrom-Json
    } catch {
        return $null
    }
}

function Expect-Status {
    param(
        [string]$Name,
        [string]$Method,
        [string]$Url,
        [int[]]$Expected,
        [hashtable]$Headers = @{},
        $Body = $null,
        [string]$ContentType = "application/json"
    )

    $response = Invoke-TestRequest -Method $Method -Url $Url -Headers $Headers -Body $Body -ContentType $ContentType
    $passed = $Expected -contains $response.StatusCode

    Add-Result $Name $passed "$Method $Url returned $($response.StatusCode), expected $($Expected -join ', ')"

    return $response
}

function Get-HeaderValue {
    param($Response, [string]$Name)

    if ($null -eq $Response.Headers) {
        return $null
    }

    try {
        return $Response.Headers[$Name]
    } catch {
        return $null
    }
}

Write-Host ""
Write-Host "============================================================"
Write-Host "SecureWatch deep API/security test"
Write-Host "============================================================"
Write-Host ""

try {
    $health = Expect-Status "Backend health works" "GET" "$BaseUrl/health" @(200)
    $healthJson = Get-Json $health.Content
    Add-Result "Health status is OK" ($healthJson.status -eq "OK") "status=$($healthJson.status)"

    $frontendRoutes = @(
        "/",
        "/dashboard",
        "/alerts",
        "/attack-logs",
        "/attack-signatures",
        "/blocked-ips",
        "/whitelist",
        "/statistics",
        "/diagnostics",
        "/integrations",
        "/security-policy",
        "/users",
        "/audit-trail",
        "/attack-simulator"
    )

    foreach ($route in $frontendRoutes) {
        Expect-Status "Frontend route $route" "GET" "$BaseUrl$route" @(200) | Out-Null
    }

    Expect-Status "Bad login is rejected" "POST" "$BaseUrl/api/auth/login" @(401) -Body @{
        username = "admin"
        password = "wrong-password"
    } | Out-Null

    $login = Expect-Status "Admin login works" "POST" "$BaseUrl/api/auth/login" @(200) -Body @{
        username = "admin"
        password = "admin123"
    }

    $loginJson = Get-Json $login.Content
    $token = $loginJson.token

    Add-Result "Login returns token" ([bool]$token) "token exists"

    if (-not $token) {
        throw "Login did not return a JWT token, cannot continue authenticated tests."
    }

    $authHeaders = @{
        Authorization = "Bearer $token"
    }

    Expect-Status "Auth me works" "GET" "$BaseUrl/api/auth/me" @(200) -Headers $authHeaders | Out-Null
    Expect-Status "Users route blocks no token" "GET" "$BaseUrl/api/users" @(401) | Out-Null

    $adminApiChecks = @(
        "/api/users",
        "/api/policy",
        "/api/policy/summary",
        "/api/policy/defaults",
        "/api/diagnostics",
        "/api/diagnostics/storage",
        "/api/diagnostics/runtime",
        "/api/diagnostics/modules",
        "/api/integrations",
        "/api/integrations/modes",
        "/api/audit",
        "/api/audit/stats",
        "/api/workflow/statuses",
        "/api/workflow/stats",
        "/api/workflow/incidents",
        "/api/alert-workflow/statuses",
        "/api/alert-workflow/stats",
        "/api/alert-workflow/alerts",
        "/api/security/logs",
        "/api/security/recent",
        "/api/security/stats",
        "/api/security/system-health",
        "/api/security/detection-matrix",
        "/api/security/blocked-ips",
        "/api/security/whitelist",
        "/api/security/signatures",
        "/api/security/alerts",
        "/api/security/csrf-token",
        "/api/security/model",
        "/api/simulator/scenarios",
        "/api/collector/health",
        "/api/test/ping",
        "/api/site/page"
    )

    foreach ($path in $adminApiChecks) {
        Expect-Status "API $path" "GET" "$BaseUrl$path" @(200) -Headers $authHeaders | Out-Null
    }

    $attackTests = @(
        @{
            Name = "SQL injection detection"
            Method = "GET"
            Url = "$BaseUrl/api/test/sql?id=1%20OR%201=1"
            Body = $null
            ContentType = "application/json"
        },
        @{
            Name = "XSS detection"
            Method = "POST"
            Url = "$BaseUrl/api/test/comment"
            Body = @{ comment = "<script>alert('xss')</script>" }
            ContentType = "application/json"
        },
        @{
            Name = "Path traversal detection"
            Method = "GET"
            Url = "$BaseUrl/api/test/file?file=..%2F..%2F..%2Fetc%2Fpasswd"
            Body = $null
            ContentType = "application/json"
        },
        @{
            Name = "Command injection detection"
            Method = "POST"
            Url = "$BaseUrl/api/test/execute"
            Body = @{ command = "127.0.0.1; cat /etc/passwd" }
            ContentType = "application/json"
        },
        @{
            Name = "XXE detection"
            Method = "POST"
            Url = "$BaseUrl/api/test/xml"
            Body = '<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]><foo>&xxe;</foo>'
            ContentType = "application/xml"
        },
        @{
            Name = "LDAP injection detection"
            Method = "GET"
            Url = "$BaseUrl/api/test/ldap?username=*)(uid=*))(|(uid=*"
            Body = $null
            ContentType = "application/json"
        },
        @{
            Name = "NoSQL injection detection"
            Method = "POST"
            Url = "$BaseUrl/api/test/nosql"
            Body = @{ query = '{ "$ne": null }' }
            ContentType = "application/json"
        },
        @{
            Name = "SSTI detection"
            Method = "POST"
            Url = "$BaseUrl/api/test/template"
            Body = @{ template = "{{7*7}}" }
            ContentType = "application/json"
        },
        @{
            Name = "Honeypot detection"
            Method = "GET"
            Url = "$BaseUrl/.git/config"
            Body = $null
            ContentType = "application/json"
        }
    )

    foreach ($attack in $attackTests) {
        $response = Invoke-TestRequest `
            -Method $attack.Method `
            -Url $attack.Url `
            -Body $attack.Body `
            -ContentType $attack.ContentType

                $detectedHeader = Get-HeaderValue -Response $response -Name "X-SecureWatch-Detected"

        if ($attack.Name -eq "Honeypot detection") {
            try {
                $honeypotResponse = Invoke-WebRequest -Uri $attack.Url -UseBasicParsing -ErrorAction Stop
                $detectedHeader = $honeypotResponse.Headers["X-SecureWatch-Detected"]
            } catch {
                if ($_.Exception.Response) {
                    $detectedHeader = $_.Exception.Response.Headers["X-SecureWatch-Detected"]
                }
            }
        }

        $detected =
            ($detectedHeader -eq "true") -or
            ($response.StatusCode -eq 403) -or
            ($response.Content -match "Access Denied") -or
            ($response.Content -match "SecureWatch")

        Add-Result $attack.Name $detected "status=$($response.StatusCode), X-SecureWatch-Detected=$detectedHeader"
    }

    $simulator = Expect-Status "Simulator run-all works" "POST" "$BaseUrl/api/simulator/run-all" @(200) -Headers $authHeaders -Body @{
        scenarioIds = @("sql-injection", "xss", "path-traversal", "command-injection")
        payloadLimit = 1
        includeDetails = $false
    }

    $simulatorJson = Get-Json $simulator.Content
    Add-Result "Simulator returns summary" ($null -ne $simulatorJson.summary) "summary exists"

} catch {
    Add-Result "Unexpected script error" $false $_.Exception.Message
}

Write-Host ""
Write-Host "============================================================"
Write-Host "TEST SUMMARY"
Write-Host "============================================================"

$Results | Format-Table -AutoSize

$reportPath = "C:\Users\Ionut\Desktop\securewatch\securewatch-deep-test-report.txt"
$Results | Format-Table -AutoSize | Out-String | Set-Content -Path $reportPath -Encoding UTF8

Write-Host ""
Write-Host "Report saved to: $reportPath"

$failed = @($Results | Where-Object { $_.Status -eq "FAIL" })

if ($failed.Count -gt 0) {
    Write-Host ""
    Write-Host "$($failed.Count) test(s) failed." -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "All deep tests passed." -ForegroundColor Green
exit 0

