<#
.SYNOPSIS
    Checksum-verified installer for arlog on Windows (x86_64).

.DESCRIPTION
    Downloads the pinned or latest arlog-x86_64-pc-windows-msvc.zip release from
    GitHub over TLS 1.2+ HTTPS, verifies its SHA-256 checksum against SHA256SUMS.txt,
    extracts only arlog.exe with bounded zip-slip/size checks, smoke-tests `--version`,
    and installs safely to %LOCALAPPDATA%\arlog\bin (or -InstallDir / ARLOG_INSTALL_DIR).
    User PATH is never modified unless -AddToPath is explicitly specified.
#>
[CmdletBinding()]
param(
    [string]$Version = $env:ARLOG_VERSION,
    [string]$InstallDir = $env:ARLOG_INSTALL_DIR,
    [switch]$AddToPath
)

# Isolate strict mode, error preference, functions, and variables so `irm ... | iex`
# never pollutes the caller's interactive PowerShell session.
& {
    param(
        [AllowNull()][AllowEmptyString()][string]$Version,
        [AllowNull()][AllowEmptyString()][string]$InstallDir,
        [switch]$AddToPath
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $Repo = 'izenberk/arlog'
    $ReleaseRepoBase = "https://github.com/$Repo/releases"
    $BinName = 'arlog.exe'
    $Target = 'x86_64-pc-windows-msvc'
    $ArchiveName = "arlog-$Target.zip"
    $MaxTagBytes = 32
    $MaxChecksumsBytes = 65536
    $MaxArchiveBytes = 33554432
    $StreamBufBytes = 65536
    $ConnectTimeoutMs = 10000
    $TotalTimeoutMs = 60000
    $MaxRedirects = 10
    $ProbeTimeoutMs = 10000

    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    function Test-ReleaseTag {
        param([Parameter(Mandatory)][AllowEmptyString()][string]$Tag)
        if ([string]::IsNullOrEmpty($Tag) -or $Tag.Length -gt $MaxTagBytes) {
            throw "Invalid release tag '$Tag': must be non-empty and <= $MaxTagBytes ASCII characters (expected vX.Y.Z)."
        }
        if ($Tag -cnotmatch '^v[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}$') {
            throw "Invalid release tag '$Tag': expected strict SemVer tag vX.Y.Z."
        }
        return $Tag
    }

    function Assert-X64Architecture {
        $arch = $null
        try {
            $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        } catch {
            $arch = $env:PROCESSOR_ARCHITECTURE
        }
        if ($arch -notin @('X64', 'AMD64')) {
            throw "Unsupported Windows architecture '$arch'. Prebuilt Windows binaries currently target x86_64-pc-windows-msvc (ARM64 is deferred); build from source with: cargo install --git https://github.com/$Repo"
        }
    }

    function Invoke-HttpsRequestWithRedirects {
        param(
            [Parameter(Mandatory)][string]$Url,
            [Parameter(Mandatory)][string]$Method,
            [Parameter(Mandatory)][System.Diagnostics.Stopwatch]$Stopwatch
        )
        $currentUri = [Uri]::new($Url)
        if ($currentUri.Scheme -cne 'https') {
            throw "Refusing non-HTTPS URL '$Url'."
        }

        for ($hop = 0; $hop -le $MaxRedirects; $hop++) {
            $remainingMs = [int]($TotalTimeoutMs - $Stopwatch.ElapsedMilliseconds)
            if ($remainingMs -le 0) {
                throw "Request to '$Url' exceeded total timeout of $($TotalTimeoutMs / 1000)s."
            }

            $request = [System.Net.HttpWebRequest]::Create($currentUri)
            $request.Method = $Method
            $request.AllowAutoRedirect = $false
            $request.Timeout = [Math]::Min($ConnectTimeoutMs, $remainingMs)
            $request.ReadWriteTimeout = $remainingMs
            $request.UserAgent = 'arlog-installer/2.4'

            $response = $request.GetResponse()
            $statusCode = [int]$response.StatusCode
            if ($statusCode -in @(301, 302, 303, 307, 308)) {
                $location = $response.Headers['Location']
                $response.Dispose()
                if ([string]::IsNullOrWhiteSpace($location)) {
                    throw "Redirect response ($statusCode) from '$($currentUri.AbsoluteUri)' missing Location header."
                }
                if ($hop -eq $MaxRedirects) {
                    throw "Too many redirects (>$MaxRedirects) while requesting '$Url'."
                }
                $nextUri = [Uri]::new($currentUri, $location)
                if ($nextUri.Scheme -cne 'https') {
                    throw "Refusing non-HTTPS redirect hop '$($nextUri.AbsoluteUri)'."
                }
                $currentUri = $nextUri
                continue
            }
            return $response
        }
        throw "Unexpected redirect termination for '$Url'."
    }

    function Resolve-LatestReleaseTag {
        $latestUrl = "$ReleaseRepoBase/latest"
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $response = Invoke-HttpsRequestWithRedirects -Url $latestUrl -Method 'HEAD' -Stopwatch $sw
        try {
            $effectiveUri = $response.ResponseUri
            if ($effectiveUri.Scheme -cne 'https') {
                throw "Refusing non-HTTPS redirect '$($effectiveUri.AbsoluteUri)'."
            }
            $effective = $effectiveUri.AbsoluteUri.Trim()
            $expectedPrefix = "$ReleaseRepoBase/tag/"
            if (-not $effective.StartsWith($expectedPrefix, [StringComparison]::Ordinal)) {
                throw "Unexpected latest release redirect URL '$effective'."
            }
            $tag = $effective.Substring($expectedPrefix.Length).TrimEnd('/')
            return Test-ReleaseTag -Tag $tag
        } finally {
            $response.Dispose()
        }
    }

    function Invoke-BoundedDownload {
        param(
            [Parameter(Mandatory)][string]$Url,
            [Parameter(Mandatory)][string]$Destination,
            [Parameter(Mandatory)][long]$MaxBytes
        )
        $requiredPrefix = "$ReleaseRepoBase/"
        if (-not $Url.StartsWith($requiredPrefix, [StringComparison]::Ordinal)) {
            throw "Refusing download from untrusted URL '$Url'."
        }

        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $response = Invoke-HttpsRequestWithRedirects -Url $Url -Method 'GET' -Stopwatch $sw
        try {
            if ($response.ResponseUri.Scheme -cne 'https') {
                throw "Refusing non-HTTPS download redirect '$($response.ResponseUri.AbsoluteUri)'."
            }
            if ($response.ContentLength -gt $MaxBytes) {
                throw "Remote file '$Url' exceeds maximum allowed size of $MaxBytes bytes."
            }

            $respStream = $response.GetResponseStream()
            $fileStream = [System.IO.File]::Open($Destination, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try {
                $buffer = New-Object byte[] $StreamBufBytes
                [long]$total = 0
                while ($true) {
                    $remainingMs = [int]($TotalTimeoutMs - $sw.ElapsedMilliseconds)
                    if ($remainingMs -le 0) {
                        throw "Download of '$Url' exceeded total timeout of $($TotalTimeoutMs / 1000)s."
                    }
                    if ($respStream.CanTimeout) {
                        $respStream.ReadTimeout = $remainingMs
                    }
                    $read = $respStream.Read($buffer, 0, $buffer.Length)
                    if ($read -le 0) {
                        break
                    }
                    $total += $read
                    if ($total -gt $MaxBytes) {
                        throw "Downloaded file '$Url' exceeded maximum allowed size of $MaxBytes bytes."
                    }
                    $fileStream.Write($buffer, 0, $read)
                }
                if ($total -le 0) {
                    throw "Downloaded file '$Url' was empty."
                }
                $fileStream.Flush($true)
            } finally {
                $fileStream.Dispose()
                $respStream.Dispose()
            }
        } finally {
            $response.Dispose()
        }
    }

    function Get-ExpectedChecksum {
        param(
            [Parameter(Mandatory)][AllowEmptyString()][string]$ChecksumsText,
            [Parameter(Mandatory)][string]$FileName
        )
        $matched = $null
        foreach ($rawLine in ($ChecksumsText -split "`r?`n")) {
            $line = $rawLine.Trim()
            if ([string]::IsNullOrEmpty($line)) {
                continue
            }
            $parts = $line -split '\s+'
            if ($parts.Length -ne 2) {
                continue
            }
            $hashRaw = $parts[0]
            $fileRaw = $parts[1].TrimStart('*')
            if ($fileRaw -ceq $FileName) {
                if ($hashRaw -cnotmatch '^[0-9a-fA-F]{64}$') {
                    throw "Invalid SHA-256 digest '$hashRaw' in SHA256SUMS.txt."
                }
                $normalized = $hashRaw.ToLowerInvariant()
                if ($null -ne $matched -and $matched -cne $normalized) {
                    throw "Conflicting checksum entries found for '$FileName' in SHA256SUMS.txt."
                }
                $matched = $normalized
            }
        }
        if ($null -eq $matched) {
            throw "No checksum entry found for '$FileName' in SHA256SUMS.txt."
        }
        return $matched
    }

    function Assert-RegularFile {
        param([Parameter(Mandatory)][string]$Path)
        $item = Get-Item -LiteralPath $Path -Force
        if ($item.PSIsContainer) {
            throw "Path '$Path' is a directory, expected a regular file."
        }
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Path '$Path' is a symlink or reparse point (forbidden)."
        }
    }

    function Expand-VerifiedBinary {
        param(
            [Parameter(Mandatory)][string]$ArchivePath,
            [Parameter(Mandatory)][string]$ExpectedEntryName,
            [Parameter(Mandatory)][string]$DestinationPath,
            [Parameter(Mandatory)][long]$MaxBytes
        )
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
        try {
            $matchedEntries = @($zip.Entries | Where-Object { $_.FullName -ceq $ExpectedEntryName })
            if ($matchedEntries.Count -eq 0) {
                throw "Expected root entry '$ExpectedEntryName' missing from archive '$ArchivePath'."
            }
            if ($matchedEntries.Count -gt 1) {
                throw "Duplicate '$ExpectedEntryName' entries found in archive '$ArchivePath'."
            }
            $entry = $matchedEntries[0]
            if ($entry.Length -le 0 -or $entry.Length -gt $MaxBytes) {
                throw "Archive entry '$ExpectedEntryName' failed uncompressed size check (1..=$MaxBytes bytes, got $($entry.Length))."
            }

            $entryStream = $entry.Open()
            $outStream = [System.IO.File]::Open($DestinationPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try {
                $buffer = New-Object byte[] $StreamBufBytes
                [long]$copied = 0
                while (($read = $entryStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                    $copied += $read
                    if ($copied -gt $MaxBytes) {
                        throw "Extracted '$ExpectedEntryName' exceeded maximum allowed size of $MaxBytes bytes."
                    }
                    $outStream.Write($buffer, 0, $read)
                }
                if ($copied -le 0) {
                    throw "Extracted '$ExpectedEntryName' was empty."
                }
                $outStream.Flush($true)
            } finally {
                $outStream.Dispose()
                $entryStream.Dispose()
            }
        } finally {
            $zip.Dispose()
        }
    }

    function Invoke-VersionProbe {
        param([Parameter(Mandatory)][string]$BinaryPath)
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $BinaryPath
        $psi.Arguments = '--version'
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true

        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        try {
            if (-not $proc.Start()) {
                throw "Failed to launch staged binary '$BinaryPath' for '--version' probe."
            }
            $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
            $stderrTask = $proc.StandardError.ReadToEndAsync()
            if (-not $proc.WaitForExit($ProbeTimeoutMs)) {
                try { $proc.Kill() } catch {}
                throw "Staged binary '--version' probe timed out after $($ProbeTimeoutMs / 1000)s."
            }
            $stdout = $stdoutTask.GetAwaiter().GetResult().Trim()
            $null = $stderrTask.GetAwaiter().GetResult()
            if ($proc.ExitCode -ne 0) {
                throw "Staged binary '--version' smoke-test exited with code $($proc.ExitCode)."
            }
            return $stdout
        } finally {
            $proc.Dispose()
        }
    }

    function Test-VersionOutput {
        param(
            [Parameter(Mandatory)][AllowEmptyString()][string]$Probed,
            [Parameter(Mandatory)][string]$ExpectedSemver
        )
        $prefix = "arlog $ExpectedSemver"
        $trimmed = $Probed.Trim()
        if (-not $trimmed.StartsWith($prefix, [StringComparison]::Ordinal)) {
            return $false
        }
        $rest = $trimmed.Substring($prefix.Length)
        return ($rest.Length -eq 0) -or [char]::IsWhiteSpace($rest[0])
    }

    function Normalize-PathEntry {
        param([AllowEmptyString()][string]$Entry = '')
        return $Entry.Trim().TrimEnd('\', '/')
    }

    function Test-InPath {
        param(
            [AllowNull()][AllowEmptyString()][string]$PathValue = '',
            [Parameter(Mandatory)][string]$Dir
        )
        if ([string]::IsNullOrWhiteSpace($PathValue)) {
            return $false
        }
        $needle = Normalize-PathEntry -Entry $Dir
        foreach ($segment in ($PathValue -split ';')) {
            if ([string]::IsNullOrWhiteSpace($segment)) {
                continue
            }
            if ((Normalize-PathEntry -Entry $segment).Equals($needle, [StringComparison]::OrdinalIgnoreCase)) {
                return $true
            }
        }
        return $false
    }

    function Add-DirToUserPath {
        param([Parameter(Mandatory)][string]$Dir)
        $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
        if ($null -eq $key) {
            throw 'Unable to open HKCU:\Environment to update User PATH.'
        }
        try {
            $rawUserPath = $key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($null -eq $rawUserPath) {
                $rawUserPath = ''
            } else {
                $rawUserPath = [string]$rawUserPath
            }
            $expandedUserPath = [Environment]::ExpandEnvironmentVariables($rawUserPath)
            if ((Test-InPath -PathValue $rawUserPath -Dir $Dir) -or (Test-InPath -PathValue $expandedUserPath -Dir $Dir)) {
                Write-Host "User PATH already contains $Dir"
                return
            }
            $updatedPath = if ([string]::IsNullOrWhiteSpace($rawUserPath)) {
                $Dir
            } else {
                "$($rawUserPath.TrimEnd(';'));$Dir"
            }

            $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            try {
                $kind = $key.GetValueKind('Path')
            } catch {
                $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            }
            $key.SetValue('Path', $updatedPath, $kind)
        } finally {
            $key.Dispose()
        }
        if (-not (Test-InPath -PathValue $env:PATH -Dir $Dir)) {
            $env:PATH = "$Dir;$env:PATH"
        }
        Write-Host "Added $Dir to User PATH (restart open shells to pick up the change)."
    }

    Assert-X64Architecture

    if ([string]::IsNullOrWhiteSpace($InstallDir)) {
        if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            throw 'LOCALAPPDATA is not set; pass -InstallDir <PATH> explicitly.'
        }
        $InstallDir = Join-Path $env:LOCALAPPDATA 'arlog\bin'
    }

    $targetTag = if ([string]::IsNullOrWhiteSpace($Version)) {
        Resolve-LatestReleaseTag
    } else {
        Test-ReleaseTag -Tag $Version.Trim()
    }
    $expectedSemver = $targetTag.Substring(1)

    $baseUrl = "$ReleaseRepoBase/download/$targetTag"
    $checksumsUrl = "$baseUrl/SHA256SUMS.txt"
    $archiveUrl = "$baseUrl/$ArchiveName"

    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ('arlog-install-' + [Guid]::NewGuid().ToString('N'))
    $stagedExe = $null
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

    try {
        Write-Host "Downloading arlog ($targetTag) for $Target..."
        $checksumsPath = Join-Path $tempDir 'SHA256SUMS.txt'
        Invoke-BoundedDownload -Url $checksumsUrl -Destination $checksumsPath -MaxBytes $MaxChecksumsBytes
        Assert-RegularFile -Path $checksumsPath
        $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
        $checksumsText = [System.IO.File]::ReadAllText($checksumsPath, $strictUtf8)
        $expectedHash = Get-ExpectedChecksum -ChecksumsText $checksumsText -FileName $ArchiveName

        $archivePath = Join-Path $tempDir $ArchiveName
        Invoke-BoundedDownload -Url $archiveUrl -Destination $archivePath -MaxBytes $MaxArchiveBytes
        Assert-RegularFile -Path $archivePath

        $actualHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -cne $expectedHash) {
            throw "SHA-256 checksum mismatch for '$ArchiveName' (expected $expectedHash, got $actualHash)."
        }
        Write-Host 'Verified SHA-256 checksum.'

        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        $resolvedInstallDir = (Resolve-Path -LiteralPath $InstallDir).ProviderPath

        $stagedExe = Join-Path $resolvedInstallDir ('.arlog-stage-' + [Guid]::NewGuid().ToString('N') + '.exe')
        Expand-VerifiedBinary -ArchivePath $archivePath -ExpectedEntryName $BinName -DestinationPath $stagedExe -MaxBytes $MaxArchiveBytes
        Assert-RegularFile -Path $stagedExe

        $probedOutput = Invoke-VersionProbe -BinaryPath $stagedExe
        if (-not (Test-VersionOutput -Probed $probedOutput -ExpectedSemver $expectedSemver)) {
            throw "Staged binary '--version' mismatch: expected 'arlog $expectedSemver', got '$probedOutput'."
        }

        $targetExe = Join-Path $resolvedInstallDir $BinName
        $backupExe = "$targetExe.old"
        $leftoverBackup = $null

        $existingTarget = Get-Item -LiteralPath $targetExe -Force -ErrorAction SilentlyContinue
        if ($null -ne $existingTarget) {
            Assert-RegularFile -Path $targetExe
        }

        $existingBackup = Get-Item -LiteralPath $backupExe -Force -ErrorAction SilentlyContinue
        if ($null -ne $existingBackup) {
            Assert-RegularFile -Path $backupExe
            Remove-Item -LiteralPath $backupExe -Force
        }

        if ($null -ne $existingTarget) {
            [System.IO.File]::Move($targetExe, $backupExe)
            try {
                [System.IO.File]::Move($stagedExe, $targetExe)
                $stagedExe = $null
            } catch {
                try {
                    [System.IO.File]::Move($backupExe, $targetExe)
                } catch {
                    throw "Failed to install '$targetExe' and rollback from '$backupExe' also failed: $($_.Exception.Message)"
                }
                throw "Failed to install '$targetExe' (original binary restored): $($_.Exception.Message)"
            }
            try {
                Remove-Item -LiteralPath $backupExe -Force
            } catch {
                $leftoverBackup = $backupExe
            }
        } else {
            [System.IO.File]::Move($stagedExe, $targetExe)
            $stagedExe = $null
        }

        Write-Host "Installed arlog ($targetTag) to $targetExe"
        Write-Host "Version: $probedOutput"
        if ($null -ne $leftoverBackup) {
            Write-Host "Note: previous executable kept at $leftoverBackup until the next update."
        }

        if ($AddToPath) {
            Add-DirToUserPath -Dir $resolvedInstallDir
        } elseif (-not (Test-InPath -PathValue $env:PATH -Dir $resolvedInstallDir)) {
            Write-Host ''
            Write-Host "Add $resolvedInstallDir to your User PATH to run 'arlog' directly:"
            Write-Host "  `$p = [Environment]::GetEnvironmentVariable('Path', 'User'); [Environment]::SetEnvironmentVariable('Path', `$(if (`$p) { `"`$p;$resolvedInstallDir`" } else { `"$resolvedInstallDir`" }), 'User')"
            Write-Host 'Or re-run this installer with -AddToPath.'
        }
    } finally {
        if ($null -ne $stagedExe -and (Get-Item -LiteralPath $stagedExe -Force -ErrorAction SilentlyContinue)) {
            Remove-Item -LiteralPath $stagedExe -Force -ErrorAction SilentlyContinue
        }
        if (Get-Item -LiteralPath $tempDir -Force -ErrorAction SilentlyContinue) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
} -Version $Version -InstallDir $InstallDir -AddToPath:$AddToPath
