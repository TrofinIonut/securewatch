$ErrorActionPreference = 'Stop'

$releaseRoot = $PSScriptRoot
$backendDirectory = Join-Path $releaseRoot 'backend'
$envPath = Join-Path $backendDirectory '.env'
$examplePath = Join-Path $backendDirectory '.env.example'

if (-not (Test-Path -LiteralPath $backendDirectory -PathType Container)) {
    throw "Backend directory not found: $backendDirectory. Save this script in the securewatch-release root."
}

# ---------------------------------------------------------------------------
# Ensure backend/.env exists
# ---------------------------------------------------------------------------

if (-not (Test-Path -LiteralPath $envPath -PathType Leaf)) {
    if (-not (Test-Path -LiteralPath $examplePath -PathType Leaf)) {
        throw "Neither backend/.env nor backend/.env.example exists."
    }

    Copy-Item -LiteralPath $examplePath -Destination $envPath -Force
    Write-Host 'Created backend/.env from backend/.env.example.'
}

# ---------------------------------------------------------------------------
# Read a value from backend/.env
# ---------------------------------------------------------------------------

function Get-EnvFileValue {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    if (-not (Test-Path -LiteralPath $envPath -PathType Leaf)) {
        return $null
    }

    $lines = @(Get-Content -LiteralPath $envPath -ErrorAction SilentlyContinue)

    foreach ($line in $lines) {
        if ($null -eq $line) {
            continue
        }

        $trimmed = $line.Trim()

        if ([string]::IsNullOrWhiteSpace($trimmed)) {
            continue
        }

        if ($trimmed.StartsWith('#')) {
            continue
        }

        $separator = $trimmed.IndexOf('=')

        if ($separator -lt 1) {
            continue
        }

        $key = $trimmed.Substring(0, $separator).Trim()

        if ($key -cne $Name) {
            continue
        }

        $value = $trimmed.Substring($separator + 1).Trim()

        if ($value.Length -ge 2) {
            $first = $value[0]
            $last = $value[$value.Length - 1]

            if (
                ($first -eq '"' -and $last -eq '"') -or
                ($first -eq "'" -and $last -eq "'")
            ) {
                $value = $value.Substring(1, $value.Length - 2)
            }
        }

        return $value
    }

    return $null
}

# ---------------------------------------------------------------------------
# Get effective configuration value.
# Process environment variables take priority over .env.
# ---------------------------------------------------------------------------

function Get-EffectiveConfigValue {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    $processValue = [Environment]::GetEnvironmentVariable($Name, 'Process')

    if (-not [string]::IsNullOrWhiteSpace($processValue)) {
        return $processValue
    }

    return Get-EnvFileValue -Name $Name
}

# ---------------------------------------------------------------------------
# Write/update a value in backend/.env
# ---------------------------------------------------------------------------

function Set-EnvFileValue {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [string]$Value
    )

    # These credentials are written quoted.
    # Reject characters that could break the .env format.
    if ($Value -match '["\\\r\n]') {
        throw "$Name contains a quote, backslash, or line break and cannot safely be written to backend/.env."
    }

    $lines = @(Get-Content -LiteralPath $envPath -ErrorAction SilentlyContinue)

    if ($null -eq $lines) {
        $lines = @()
    }

    $newLines = New-Object System.Collections.Generic.List[string]

    foreach ($line in $lines) {
        if ($null -eq $line) {
            $newLines.Add('')
            continue
        }

        $trimmed = $line.Trim()

        $isTarget = $false

        if (
            -not [string]::IsNullOrWhiteSpace($trimmed) -and
            -not $trimmed.StartsWith('#')
        ) {
            $separator = $trimmed.IndexOf('=')

            if ($separator -gt 0) {
                $key = $trimmed.Substring(0, $separator).Trim()

                if ($key -ceq $Name) {
                    $isTarget = $true
                }
            }
        }

        if (-not $isTarget) {
            $newLines.Add($line)
        }
    }

    $newLines.Add("$Name=`"$Value`"")

    $encoding = New-Object System.Text.UTF8Encoding($false)

    [System.IO.File]::WriteAllLines(
        $envPath,
        [string[]]$newLines,
        $encoding
    )
}

# ---------------------------------------------------------------------------
# Generate a strong random password
# ---------------------------------------------------------------------------

function New-RandomPassword {
    param(
        [int]$Length = 32
    )

    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@%+=_-'

    $bytes = New-Object byte[] $Length
    $characters = New-Object char[] $Length

    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()

    try {
        $rng.GetBytes($bytes)

        for ($i = 0; $i -lt $Length; $i++) {
            $characters[$i] = $alphabet[
                [int]($bytes[$i] % $alphabet.Length)
            ]
        }
    }
    finally {
        $rng.Dispose()
    }

    return (-join $characters)
}

# ---------------------------------------------------------------------------
# Read existing administrator password securely
# ---------------------------------------------------------------------------

function Read-LocalAdminPassword {
    $secure = Read-Host `
        'Enter the EXISTING local SecureWatch administrator password (input is hidden)' `
        -AsSecureString

    if ($null -eq $secure -or $secure.Length -eq 0) {
        throw 'An administrator password is required for the local integration tests.'
    }

    $pointer = [IntPtr]::Zero

    try {
        $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)

        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
    }
    finally {
        if ($pointer -ne [IntPtr]::Zero) {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
        }

        if ($null -ne $secure) {
            $secure.Dispose()
        }
    }
}

# ---------------------------------------------------------------------------
# Validate environment
# ---------------------------------------------------------------------------

$nodeEnvironment = Get-EffectiveConfigValue -Name 'NODE_ENV'

if ($nodeEnvironment -ieq 'production') {
    throw 'Refusing to configure local integration-test credentials while NODE_ENV=production.'
}

# ---------------------------------------------------------------------------
# Get existing administrator credentials
# ---------------------------------------------------------------------------

$adminUsername = Get-EffectiveConfigValue -Name 'SECUREWATCH_ADMIN_USERNAME'
$adminPassword = Get-EffectiveConfigValue -Name 'SECUREWATCH_ADMIN_PASSWORD'

if ([string]::IsNullOrWhiteSpace($adminUsername)) {
    $adminUsername = (Read-Host 'Enter your EXISTING local SecureWatch administrator username').Trim()
}

if ([string]::IsNullOrWhiteSpace($adminUsername)) {
    throw 'An administrator username is required.'
}

if ([string]::IsNullOrWhiteSpace($adminPassword)) {
    $adminPassword = Read-LocalAdminPassword
}

if ([string]::IsNullOrWhiteSpace($adminPassword)) {
    throw 'An administrator password is required.'
}

# ---------------------------------------------------------------------------
# Get or generate dedicated test accounts
# ---------------------------------------------------------------------------

$timestamp = Get-Date -Format 'yyyyMMddHHmmss'

$analystUsername = Get-EffectiveConfigValue `
    -Name 'SECUREWATCH_TEST_ANALYST_USERNAME'

$viewerUsername = Get-EffectiveConfigValue `
    -Name 'SECUREWATCH_TEST_VIEWER_USERNAME'

$analystPassword = Get-EffectiveConfigValue `
    -Name 'SECUREWATCH_TEST_ANALYST_PASSWORD'

$viewerPassword = Get-EffectiveConfigValue `
    -Name 'SECUREWATCH_TEST_VIEWER_PASSWORD'

# Analyst username
if (
    [string]::IsNullOrWhiteSpace($analystUsername) -or
    $analystUsername -notmatch '^[A-Za-z0-9._-]{3,64}$' -or
    $analystUsername -eq $adminUsername
) {
    $analystUsername = "sw_test_analyst_$timestamp"
}

# Viewer username
if (
    [string]::IsNullOrWhiteSpace($viewerUsername) -or
    $viewerUsername -notmatch '^[A-Za-z0-9._-]{3,64}$' -or
    $viewerUsername -eq $adminUsername -or
    $viewerUsername -eq $analystUsername
) {
    $viewerUsername = "sw_test_viewer_$timestamp"
}

if ($viewerUsername -eq $analystUsername) {
    throw 'The generated analyst and viewer test usernames are not distinct.'
}

# Analyst password
if (
    [string]::IsNullOrWhiteSpace($analystPassword) -or
    $analystPassword.Length -lt 12 -or
    $analystPassword -eq $adminPassword -or
    $analystPassword -eq $viewerPassword
) {
    $analystPassword = New-RandomPassword
}

# Viewer password
if (
    [string]::IsNullOrWhiteSpace($viewerPassword) -or
    $viewerPassword.Length -lt 12 -or
    $viewerPassword -eq $adminPassword -or
    $viewerPassword -eq $analystPassword
) {
    $viewerPassword = New-RandomPassword
}

while (
    $viewerPassword -eq $analystPassword -or
    $viewerPassword -eq $adminPassword
) {
    $viewerPassword = New-RandomPassword
}

# ---------------------------------------------------------------------------
# Backup current backend/.env
# ---------------------------------------------------------------------------

$timestampForBackup = Get-Date -Format 'yyyyMMdd-HHmmss'

$desktop = [Environment]::GetFolderPath('Desktop')

$backupDirectory = Join-Path `
    $desktop `
    "securewatch-env-backup-$timestampForBackup"

New-Item `
    -ItemType Directory `
    -Path $backupDirectory `
    -Force |
    Out-Null

Copy-Item `
    -LiteralPath $envPath `
    -Destination (Join-Path $backupDirectory 'backend.env') `
    -Force

# ---------------------------------------------------------------------------
# Write credentials
# ---------------------------------------------------------------------------

Set-EnvFileValue `
    -Name 'SECUREWATCH_ADMIN_USERNAME' `
    -Value $adminUsername

Set-EnvFileValue `
    -Name 'SECUREWATCH_ADMIN_PASSWORD' `
    -Value $adminPassword

Set-EnvFileValue `
    -Name 'SECUREWATCH_TEST_ANALYST_USERNAME' `
    -Value $analystUsername

Set-EnvFileValue `
    -Name 'SECUREWATCH_TEST_ANALYST_PASSWORD' `
    -Value $analystPassword

Set-EnvFileValue `
    -Name 'SECUREWATCH_TEST_VIEWER_USERNAME' `
    -Value $viewerUsername

Set-EnvFileValue `
    -Name 'SECUREWATCH_TEST_VIEWER_PASSWORD' `
    -Value $viewerPassword

# ---------------------------------------------------------------------------
# Verify backend/.env is ignored by Git
# ---------------------------------------------------------------------------

$gitCommand = Get-Command git -ErrorAction SilentlyContinue

if ($null -eq $gitCommand) {
    throw 'Credentials were written, but Git was not found. Check that backend/.env is ignored before staging anything.'
}

& git -C $releaseRoot check-ignore -q -- 'backend/.env'

if ($LASTEXITCODE -ne 0) {
    throw 'Credentials were written, but backend/.env is NOT ignored by Git. Do not stage anything until .gitignore is fixed.'
}

# ---------------------------------------------------------------------------
# Final output
# ---------------------------------------------------------------------------

Write-Host ''
Write-Host '=============================================' -ForegroundColor Green
Write-Host ' Local SecureWatch test credentials ready' -ForegroundColor Green
Write-Host '=============================================' -ForegroundColor Green
Write-Host ''

Write-Host "Administrator username: $adminUsername"
Write-Host "Analyst test username:  $analystUsername"
Write-Host "Viewer test username:   $viewerUsername"

Write-Host ''
Write-Host 'Passwords were saved only in backend/.env and were NOT printed.'
Write-Host "Backup: $backupDirectory\backend.env"
Write-Host ''

Write-Host 'backend/.env is confirmed ignored by Git.' -ForegroundColor Green
Write-Host ''
Write-Host 'The role test can now create/update the dedicated analyst and viewer accounts.'
Write-Host ''