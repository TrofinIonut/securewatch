$ErrorActionPreference = "Stop"

$securewatchRoot = "C:\Users\Ionut\Desktop\securewatch"
$protectedWebsiteRoot = "C:\Users\Ionut\Desktop\protected-website-example"

$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$outDir = Join-Path $securewatchRoot "handoff-$timestamp"

$architectureFile = Join-Path $outDir "01_PROJECT_ARCHITECTURE.txt"
$codeFile = Join-Path $outDir "02_IMPORTANT_FILES_WITH_CODE.txt"
$contextFile = Join-Path $outDir "03_NEXT_SESSION_CONTEXT.txt"
$commandsFile = Join-Path $outDir "04_RUN_COMMANDS.txt"
$changedFilesFile = Join-Path $outDir "05_FILE_LIST.txt"
$zipFile = "$outDir.zip"

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

New-Item -ItemType Directory -Force -Path $outDir | Out-Null

function Write-TextFile {
    param (
        [string]$Path,
        [string]$Content
    )

    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Add-Line {
    param (
        [System.Collections.Generic.List[string]]$Lines,
        [string]$Line = ""
    )

    [void]$Lines.Add($Line)
}

function Is-ExcludedPath {
    param (
        [string]$FullPath
    )

    $normalized = $FullPath.Replace("/", "\").ToLower()

    $excludedParts = @(
        "\node_modules\",
        "\.git\",
        "\build\",
        "\dist\",
        "\coverage\",
        "\.cache\",
        "\handoff\",
        "\backend\data\",
        "\logs\",
        "\tmp\",
        "\temp\"
    )

    foreach ($part in $excludedParts) {
        if ($normalized.Contains($part)) {
            return $true
        }
    }

    return $false
}

function Is-ExcludedItem {
    param (
        [System.IO.FileSystemInfo]$Item
    )

    if (Is-ExcludedPath $Item.FullName) {
        return $true
    }

    $excludedNames = @(
        "node_modules",
        ".git",
        ".cache",
        "coverage",
        "build",
        "dist"
    )

    if ($excludedNames -contains $Item.Name) {
        return $true
    }

    if ($Item.Name -eq ".env") {
        return $true
    }

    if ($Item.Name -like "*.log") {
        return $true
    }

    if ($Item.Name -like "*.bak") {
        return $true
    }

    if ($Item.Name -like "*.backup-*") {
        return $true
    }

    if ($Item.Name -like "*.broken-*") {
        return $true
    }

    if ($Item.Name -like "securewatch-data.json") {
        return $true
    }

    if ($Item.Name -like "securewatch-users.json") {
        return $true
    }

    return $false
}

function Is-CodeFile {
    param (
        [System.IO.FileInfo]$File
    )

    if (Is-ExcludedItem $File) {
        return $false
    }

    $allowedExtensions = @(
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".css",
        ".html",
        ".json",
        ".md",
        ".txt",
        ".ps1",
        ".yml",
        ".yaml",
        ".env.example",
        ".example"
    )

    if ($File.Name.EndsWith(".env.example")) {
        return $true
    }

    if ($File.Name.EndsWith(".env.production.example")) {
        return $true
    }

    if ($allowedExtensions -contains $File.Extension.ToLower()) {
        return $true
    }

    return $false
}

function Add-Tree {
    param (
        [System.Collections.Generic.List[string]]$Lines,
        [string]$Path,
        [string]$Prefix = "",
        [int]$Depth = 0,
        [int]$MaxDepth = 8
    )

    if (-not (Test-Path $Path)) {
        return
    }

    if ($Depth -gt $MaxDepth) {
        Add-Line $Lines "$Prefix..."
        return
    }

    $items = @(
        Get-ChildItem -LiteralPath $Path -Force |
        Where-Object { -not (Is-ExcludedItem $_) } |
        Sort-Object @{ Expression = { -not $_.PSIsContainer } }, Name
    )

    for ($i = 0; $i -lt $items.Count; $i++) {
        $item = $items[$i]

        $connector = "+-- "
        $childPrefix = "$Prefix|   "

        if ($item.PSIsContainer) {
            Add-Line $Lines "$Prefix$connector$($item.Name)\"
            Add-Tree -Lines $Lines -Path $item.FullName -Prefix $childPrefix -Depth ($Depth + 1) -MaxDepth $MaxDepth
        } else {
            Add-Line $Lines "$Prefix$connector$($item.Name)"
        }
    }
}

function Get-RelativePathSafe {
    param (
        [string]$Root,
        [string]$FullPath
    )

    $rootFull = [System.IO.Path]::GetFullPath($Root)
    $pathFull = [System.IO.Path]::GetFullPath($FullPath)

    if (-not $rootFull.EndsWith("\") -and -not $rootFull.EndsWith("/")) {
        $rootFull = $rootFull + "\"
    }

    $rootUri = New-Object System.Uri($rootFull)
    $pathUri = New-Object System.Uri($pathFull)

    $relativeUri = $rootUri.MakeRelativeUri($pathUri)
    $relativePath = [System.Uri]::UnescapeDataString($relativeUri.ToString())

    return $relativePath.Replace("/", "\")
}

function Add-CodeFile {
    param (
        [System.Collections.Generic.List[string]]$Lines,
        [string]$Root,
        [string]$FullPath,
        [string]$ProjectLabel
    )

    $relativePath = Get-RelativePathSafe -Root $Root -FullPath $FullPath

    Add-Line $Lines ""
    Add-Line $Lines "================================================================================"
    Add-Line $Lines "$ProjectLabel / $relativePath"
    Add-Line $Lines "================================================================================"

    if (-not (Test-Path $FullPath)) {
        Add-Line $Lines "[MISSING FILE]"
        return
    }

    try {
        $fileInfo = Get-Item -LiteralPath $FullPath

        if ($fileInfo.Length -gt 700KB) {
            Add-Line $Lines "[SKIPPED: FILE TOO LARGE]"
            Add-Line $Lines "Size: $($fileInfo.Length) bytes"
            return
        }

        $content = [System.IO.File]::ReadAllText($FullPath)

        Add-Line $Lines $content
    } catch {
        Add-Line $Lines "[COULD NOT READ FILE]"
        Add-Line $Lines $_.Exception.Message
    }
}

function Get-CodeFiles {
    param (
        [string]$Root
    )

    if (-not (Test-Path $Root)) {
        return @()
    }

    return @(
        Get-ChildItem -LiteralPath $Root -Recurse -File -Force |
        Where-Object { Is-CodeFile $_ } |
        Sort-Object FullName
    )
}

$architectureLines = New-Object System.Collections.Generic.List[string]

Add-Line $architectureLines "SECUREWATCH PROJECT ARCHITECTURE"
Add-Line $architectureLines "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Add-Line $architectureLines ""
Add-Line $architectureLines "IMPORTANT:"
Add-Line $architectureLines "- node_modules, build folders, .env files, backend/data, logs, backups, and secret/user data are excluded."
Add-Line $architectureLines "- This handoff is safe to upload to a new ChatGPT session."
Add-Line $architectureLines ""
Add-Line $architectureLines "MAIN PROJECT:"
Add-Line $architectureLines $securewatchRoot
Add-Line $architectureLines ""
Add-Line $architectureLines "securewatch\"
Add-Tree -Lines $architectureLines -Path $securewatchRoot -Prefix "  " -MaxDepth 8

if (Test-Path $protectedWebsiteRoot) {
    Add-Line $architectureLines ""
    Add-Line $architectureLines "EXTERNAL PROTECTED WEBSITE EXAMPLE:"
    Add-Line $architectureLines $protectedWebsiteRoot
    Add-Line $architectureLines ""
    Add-Line $architectureLines "protected-website-example\"
    Add-Tree -Lines $architectureLines -Path $protectedWebsiteRoot -Prefix "  " -MaxDepth 7
} else {
    Add-Line $architectureLines ""
    Add-Line $architectureLines "External protected website folder was not found:"
    Add-Line $architectureLines $protectedWebsiteRoot
}

Write-TextFile -Path $architectureFile -Content ($architectureLines -join "`r`n")

$allSecureWatchCodeFiles = Get-CodeFiles -Root $securewatchRoot
$allProtectedWebsiteCodeFiles = Get-CodeFiles -Root $protectedWebsiteRoot

$fileListLines = New-Object System.Collections.Generic.List[string]

Add-Line $fileListLines "SECUREWATCH HANDOFF FILE LIST"
Add-Line $fileListLines "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Add-Line $fileListLines ""
Add-Line $fileListLines "SecureWatch code files exported:"
Add-Line $fileListLines ""

foreach ($file in $allSecureWatchCodeFiles) {
    Add-Line $fileListLines (Get-RelativePathSafe -Root $securewatchRoot -FullPath $file.FullName)
}

if (Test-Path $protectedWebsiteRoot) {
    Add-Line $fileListLines ""
    Add-Line $fileListLines "Protected website example code files exported:"
    Add-Line $fileListLines ""

    foreach ($file in $allProtectedWebsiteCodeFiles) {
        Add-Line $fileListLines (Get-RelativePathSafe -Root $protectedWebsiteRoot -FullPath $file.FullName)
    }
}

Write-TextFile -Path $changedFilesFile -Content ($fileListLines -join "`r`n")

$codeLines = New-Object System.Collections.Generic.List[string]

Add-Line $codeLines "SECUREWATCH IMPORTANT FILES WITH CODE"
Add-Line $codeLines "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Add-Line $codeLines ""
Add-Line $codeLines "IMPORTANT:"
Add-Line $codeLines "- This export intentionally avoids real .env files and backend/data files."
Add-Line $codeLines "- It includes auto-detected code/config files after your latest changes."
Add-Line $codeLines "- Files larger than 700 KB are skipped."

foreach ($file in $allSecureWatchCodeFiles) {
    Add-CodeFile -Lines $codeLines -Root $securewatchRoot -FullPath $file.FullName -ProjectLabel "securewatch"
}

if (Test-Path $protectedWebsiteRoot) {
    foreach ($file in $allProtectedWebsiteCodeFiles) {
        Add-CodeFile -Lines $codeLines -Root $protectedWebsiteRoot -FullPath $file.FullName -ProjectLabel "protected-website-example"
    }
}

Write-TextFile -Path $codeFile -Content ($codeLines -join "`r`n")

$context = @"
SECUREWATCH NEXT SESSION CONTEXT

User:
- Call the user Ionuț.
- The user works on Windows and uses PowerShell.
- Project path: C:\Users\Ionut\Desktop\securewatch
- External protected website path: C:\Users\Ionut\Desktop\protected-website-example
- Very important style preference: when changing code, provide full replacement files, not snippets.

Project summary:
SecureWatch is an application security monitoring platform / lightweight WAF-style system.
It has:
- Node.js / Express backend.
- React frontend dashboard.
- Development mode with backend on localhost:5000 and frontend on localhost:3000.
- Production-style mode where backend serves the React build from localhost:5000.
- JSON persistence.
- Authentication and role-based permissions.
- Roles: admin, analyst, viewer.
- Security monitoring middleware.
- Rule-based detection for SQL injection, XSS, path traversal, command injection, CSRF, brute force, rate limits, honeypots, and other suspicious behavior.
- Lightweight learning/risk scoring model.
- Security policy settings.
- Incident workflow.
- Alert workflow.
- Audit trail.
- Diagnostics page.
- User management.
- Integrations page.
- External website collector endpoint: /api/collector/inspect.
- Separate external protected website example outside the SecureWatch folder.

Current known working state:
- npm run doctor works.
- npm run dev works.
- npm run build works.
- npm run start:prod works.
- Production app opens at http://localhost:5000.
- Backend serves frontend build correctly.
- Login works.
- Current local demo login:
  username: admin
  password: admin123
- Admin API access works.
- Authentication was fixed after several mismatches between frontend auth, backend routes, and middleware.
- backend/routes/auth.js uses authenticateUser from backend/services/userStore.js.
- backend/middleware/auth.js verifies the same JWT token.
- backend/services/userStore.js stores passwordHash/passwordSalt.
- frontend/src/services/api.js attaches Authorization from localStorage.
- frontend/src/services/auth.js is backward-compatible with authService.login and authApi.login.
- frontend/src/services/roleUiGuard.js handles UI role visibility/disable logic.
- backend/middleware/securityPermissions.js enforces security action roles.

Important note:
Do not restart the project from scratch. Continue from the files in this handoff.

Recent issue history:
- Root package.json and scripts were added so root commands work.
- Production mode was added.
- Several auth problems were fixed:
  - `$s.login is not a function`
  - stale localStorage tokens
  - backend auth route using old verifyCredentials
  - missing jsonwebtoken dependency
  - backend middleware not accepting the JWT created by auth route
- The project currently works after those fixes.

Useful commands:
Development:
cd C:\Users\Ionut\Desktop\securewatch
npm run dev

Production-style:
cd C:\Users\Ionut\Desktop\securewatch
npm run build
npm run start:prod

Health check:
Invoke-RestMethod -Uri "http://localhost:5000/health" -Method GET

Login test:
Invoke-RestMethod -Uri "http://localhost:5000/api/auth/login" -Method POST -ContentType "application/json" -Body '{"username":"admin","password":"admin123"}'

Protected website:
cd C:\Users\Ionut\Desktop\protected-website-example
npm start

Browser session reset:
localStorage.removeItem('securewatch-auth-token');
localStorage.removeItem('securewatch-auth-user');
localStorage.removeItem('securewatch-auth-expires');
location.reload();

What the next assistant should do:
1. Read this file first.
2. Read 01_PROJECT_ARCHITECTURE.txt.
3. Use 02_IMPORTANT_FILES_WITH_CODE.txt when code context is needed.
4. Use 05_FILE_LIST.txt to see what files exist after the latest changes.
5. Continue from the current state.
6. Do not modify authentication unless the user specifically asks or a new auth error appears.
7. Keep full-file replacement style for code edits.
8. Suggested next tasks:
   - Verify every main page as admin.
   - Test analyst and viewer behavior.
   - Clean remaining warning text around local demo credentials if desired.
   - Rotate the integration API key before final demo if the protected website is still using an old key.
   - Final presentation polish.
   - Documentation/thesis/README only at the end if requested.

Handoff generated at:
$outDir
"@

Write-TextFile -Path $contextFile -Content $context

$commands = @"
SECUREWATCH RUN COMMANDS

PROJECT ROOT:
cd C:\Users\Ionut\Desktop\securewatch

CHECK PROJECT:
npm run doctor

DEVELOPMENT MODE:
npm run dev

PRODUCTION-STYLE MODE:
npm run build
npm run start:prod

OPEN APP:
http://localhost:5000

LOCAL DEMO LOGIN:
username: admin
password: admin123

HEALTH CHECK:
Invoke-RestMethod -Uri "http://localhost:5000/health" -Method GET

LOGIN API TEST:
Invoke-RestMethod -Uri "http://localhost:5000/api/auth/login" -Method POST -ContentType "application/json" -Body '{"username":"admin","password":"admin123"}'

START EXTERNAL PROTECTED WEBSITE:
cd C:\Users\Ionut\Desktop\protected-website-example
npm start

OPEN PROTECTED WEBSITE:
http://localhost:3001

CLEAR BROWSER SESSION:
localStorage.removeItem('securewatch-auth-token');
localStorage.removeItem('securewatch-auth-user');
localStorage.removeItem('securewatch-auth-expires');
location.reload();

HANDOFF FOLDER:
$outDir

HANDOFF ZIP:
$zipFile
"@

Write-TextFile -Path $commandsFile -Content $commands

if (Test-Path $zipFile) {
    Remove-Item $zipFile -Force
}

Compress-Archive -Path (Join-Path $outDir "*") -DestinationPath $zipFile -Force

Write-Host ""
Write-Host "New handoff files created:"
Write-Host $architectureFile
Write-Host $codeFile
Write-Host $contextFile
Write-Host $commandsFile
Write-Host $changedFilesFile
Write-Host ""
Write-Host "Zip created:"
Write-Host $zipFile
Write-Host ""
Write-Host "For the new ChatGPT session, upload the ZIP or these files:"
Write-Host "03_NEXT_SESSION_CONTEXT.txt"
Write-Host "01_PROJECT_ARCHITECTURE.txt"
Write-Host "02_IMPORTANT_FILES_WITH_CODE.txt"
Write-Host "05_FILE_LIST.txt"
