# Stream a read-only Windows inventory to the SSH coordinator. Windows PowerShell 5.1+.
# Roulette supplies $RouletteConfigBase64 as JSON data, never as command text.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$script:ScanClock = [Diagnostics.Stopwatch]::StartNew()
$script:LastProgress = 0

function Write-Status([string]$Message) {
    [Console]::Error.WriteLine(('[Windows +{0:0}s] {1}' -f $script:ScanClock.Elapsed.TotalSeconds, $Message))
    [Console]::Error.Flush()
}

function Write-ScanProgress([string]$Activity, [switch]$Force) {
    $elapsed = $script:ScanClock.Elapsed.TotalSeconds
    if ($Force -or $script:Config.verbose -or ($elapsed - $script:LastProgress) -ge $script:Config.progress_interval) {
        Write-Status ('{0} files checked, {1} PE files, {2} reused, {3} errors; {4}' -f $script:Summary.files_considered,
            $script:Summary.pe_files, $script:Summary.files_reused, $script:Summary.errors, $Activity)
        $script:LastProgress = $elapsed
    }
}

function Write-Record($Value) {
    [Console]::Out.WriteLine((ConvertTo-Json -InputObject $Value -Depth 10 -Compress))
    [Console]::Out.Flush()
}

function Get-UnixTime {
    return [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
}

function Read-OptionalProperty($Object, [string]$Name) {
    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) { return $property.Value }
    return $null
}

function Add-ScanError([string]$Path, [string]$Message) {
    $script:Summary.errors++
    if ($script:Summary.error_samples.Count -lt 20) {
        $script:Summary.error_samples.Add(@{ path = $Path; error = $Message })
    }
    if ($script:Config.verbose -or $script:Summary.errors -le 20) {
        Write-Status ("Cannot scan {0}: {1}" -f $Path, $Message)
    }
}

function Test-Excluded([string]$RelativePath) {
    foreach ($pattern in $script:Exclusions) {
        if ($pattern.IsMatch($RelativePath)) { return $true }
    }
    return $false
}

function Get-FileStamp([string]$Path) {
    $info = [IO.FileInfo]::new($Path)
    if (-not $info.Exists) { throw "File no longer exists: $Path" }
    return ('{0}:{1}:{2}' -f $info.Length, $info.LastWriteTimeUtc.Ticks, $info.CreationTimeUtc.Ticks)
}

function Read-PEIdentity([string]$Path) {
    $stream = $reader = $hasher = $null
    try {
        $before = [IO.FileInfo]::new($Path)
        $beforeSize = $before.Length
        $beforeTime = $before.LastWriteTimeUtc.Ticks
        $sharing = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
        $stream = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, $sharing)
        $reader = [IO.BinaryReader]::new($stream)
        $header = $reader.ReadBytes(64)
        if ($header.Length -lt 64 -or $header[0] -ne 0x4d -or $header[1] -ne 0x5a) { return $null }
        $offset = [BitConverter]::ToUInt32($header, 60)
        if ($offset -lt 64 -or ([long]$offset + 24) -gt $stream.Length) { return $null }
        [void]$stream.Seek($offset, [IO.SeekOrigin]::Begin)
        $pe = $reader.ReadBytes(24)
        if ($pe.Length -lt 24 -or $pe[0] -ne 0x50 -or $pe[1] -ne 0x45 -or $pe[2] -ne 0 -or $pe[3] -ne 0) {
            return $null
        }
        $machineNumber = [BitConverter]::ToUInt16($pe, 4)
        $machine = Read-OptionalProperty $script:Config.machines ([string]$machineNumber)
        if (-not $machine) { $machine = '0x{0:x4}' -f $machineNumber }
        [void]$stream.Seek(0, [IO.SeekOrigin]::Begin)
        $hasher = [Security.Cryptography.SHA256]::Create()
        $hash = [BitConverter]::ToString($hasher.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
        $after = [IO.FileInfo]::new($Path)
        if ($stream.Length -ne $beforeSize -or $after.Length -ne $beforeSize -or $after.LastWriteTimeUtc.Ticks -ne $beforeTime) {
            throw 'File changed while hashing; inventory again.'
        }
        return @{ sha256 = $hash; size = $beforeSize; machine = $machine }
    } finally {
        if ($null -ne $hasher) { $hasher.Dispose() }
        if ($null -ne $reader) { $reader.Dispose() }
        elseif ($null -ne $stream) { $stream.Dispose() }
    }
}

try {
    if (-not [Environment]::Is64BitProcess) {
        throw 'The SSH session must launch 64-bit Windows PowerShell to avoid filesystem redirection.'
    }
    $script:Config = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($RouletteConfigBase64)) | ConvertFrom-Json
    $started = Get-UnixTime
    $warnings = [Collections.Generic.List[string]]::new()
    Write-Status 'Querying Windows version (Win32_OperatingSystem)...'
    $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem
    Write-Status 'Reading Windows build and edition from the registry...'
    $versionInfo = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $ubr = Read-OptionalProperty $versionInfo 'UBR'
    $displayVersion = Read-OptionalProperty $versionInfo 'DisplayVersion'
    if (-not $displayVersion) { $displayVersion = Read-OptionalProperty $versionInfo 'ReleaseId' }
    $fullBuild = [string]$osInfo.Version
    if ($null -ne $ubr) {
        $fullBuild += '.' + [string]$ubr
    } else {
        $warnings.Add('The UBR registry value is unavailable; the build revision is unknown.')
    }
    $hotfixes = @()
    $patchQuery = @{ method = 'Win32_QuickFixEngineering'; status = 'ok'; error = $null;
        scope = 'CBS-reported hotfixes only; not a complete Windows/application update history.' }
    Write-Status 'Querying installed hotfixes (Win32_QuickFixEngineering)...'
    try {
        $hotfixes = @(Get-CimInstance -ClassName Win32_QuickFixEngineering | Sort-Object HotFixID | ForEach-Object {
            if ($_.HotFixID) {
                @{ id = [string]$_.HotFixID; description = [string]$_.Description;
                   installed_on = [string]$_.InstalledOn }
            }
        })
    } catch {
        $patchQuery.status = 'error'
        $patchQuery.error = $_.Exception.Message
        $warnings.Add('Hotfix enumeration failed: ' + $_.Exception.Message)
    }
    Write-Status ('Hotfix query finished: {0} entries; status={1}. Checking reboot flags...' -f $hotfixes.Count, $patchQuery.status)
    $rebootPending = $null
    try {
        $cbsReboot = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
        $wuReboot = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
        $rebootPending = [bool]($cbsReboot -or $wuReboot)
    } catch {
        $warnings.Add('Servicing reboot flags could not be read: ' + $_.Exception.Message)
    }
    $lastBoot = $null
    if ($null -ne $osInfo.LastBootUpTime) { $lastBoot = $osInfo.LastBootUpTime.ToUniversalTime().ToString('o') }
    $metadata = @{
        hostname = [string]$env:COMPUTERNAME; caption = [string]$osInfo.Caption;
        version = [string]$osInfo.Version; build_number = [string]$osInfo.BuildNumber;
        ubr = $ubr; full_build = $fullBuild; display_version = $displayVersion;
        architecture = [string]$osInfo.OSArchitecture; processor_architecture = [string]$env:PROCESSOR_ARCHITECTURE;
        edition_id = (Read-OptionalProperty $versionInfo 'EditionID');
        installation_type = (Read-OptionalProperty $versionInfo 'InstallationType');
        build_lab_ex = (Read-OptionalProperty $versionInfo 'BuildLabEx');
        last_boot_time = $lastBoot; servicing_reboot_pending = $rebootPending;
        hotfixes = $hotfixes; patch_query = $patchQuery; warnings = @($warnings.ToArray())
    }
    $roots = @($script:Config.roots)
    if ($roots.Count -eq 0) { $roots = @($env:WINDIR) }
    $resolvedRoots = [Collections.Generic.List[string]]::new()
    foreach ($root in $roots) {
        $expanded = [Environment]::ExpandEnvironmentVariables([string]$root)
        Write-Status ("Checking inventory root: " + $expanded)
        if (-not $script:Config.include_winsxs -and $expanded -match '(^|[\\/])WinSxS([\\/]|$)') {
            throw 'Scanning a WinSxS root requires --include-winsxs.'
        }
        if (-not [IO.Path]::IsPathRooted($expanded)) { throw "Inventory root must be an absolute Windows path: $expanded" }
        $item = Get-Item -LiteralPath $expanded -Force
        if ($item -isnot [IO.DirectoryInfo] -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Inventory root must be a real directory, not a reparse point: $expanded"
        }
        $resolvedRoots.Add($item.FullName)
    }
    $script:Exclusions = @($script:Config.excludes | ForEach-Object {
        [Management.Automation.WildcardPattern]::new([string]$_, [Management.Automation.WildcardOptions]::IgnoreCase)
    })
    $extensions = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($extension in $script:Config.extensions) { [void]$extensions.Add([string]$extension) }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $resumeKey = $null
    $script:ResumeEntries = @{}
    try {
        $machineGuid = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
        if (-not $machineGuid -or $null -eq $ubr -or $patchQuery.status -ne 'ok') {
            throw 'Host identity or patch metadata is incomplete.'
        }
        $fingerprint = [ordered]@{
            machine = [string]$machineGuid; hostname = $metadata.hostname; build = $fullBuild;
            architecture = $metadata.architecture; boot = $lastBoot;
            hotfixes = @($hotfixes | ForEach-Object { $_.id }); reboot_pending = $rebootPending;
            roots = @($resolvedRoots.ToArray())
        } | ConvertTo-Json -Depth 5 -Compress
        $keyHasher = [Security.Cryptography.SHA256]::Create()
        try {
            $resumeKey = [BitConverter]::ToString($keyHasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($fingerprint))).Replace('-', '').ToLowerInvariant()
        } finally { $keyHasher.Dispose() }
    } catch {
        Write-Status ('Hash reuse disabled: ' + $_.Exception.Message)
    }
    if ($resumeKey -and $script:Config.resume -and $script:Config.resume.key -ceq $resumeKey) {
        foreach ($entry in $script:Config.resume.entries) { $script:ResumeEntries[$entry.path] = $entry }
        Write-Status ('Resume snapshot matches; {0} cached files will be checked for changes.' -f $script:ResumeEntries.Count)
    } elseif ($script:Config.resume) {
        Write-Status 'Windows snapshot changed or could not be verified; hashing files again.'
    }
    $script:Summary = @{
        kind = 'summary'; files_considered = 0; pe_files = 0; ignored_non_pe = 0; errors = 0; links_skipped = 0;
        files_reused = 0; files_hashed = 0;
        error_samples = [Collections.Generic.List[object]]::new(); roots = @($resolvedRoots.ToArray());
        excludes = @($script:Config.excludes); all_files = [bool]$script:Config.all_files
    }
    Write-Record @{ kind = 'host'; protocol = 2; source = $script:Config.source; started_at = $started;
        metadata = $metadata; resume_key = $resumeKey }
    Write-Status ('Windows: {0}, build {1}; {2} reported hotfixes. Starting file inventory.' -f $metadata.caption, $fullBuild, $hotfixes.Count)
    foreach ($warning in $warnings) { Write-Status ("Metadata warning: " + $warning) }
    foreach ($root in $resolvedRoots) {
        Write-ScanProgress ("Starting root: " + $root) -Force
        $prefixLength = $root.TrimEnd('\').Length + 1
        $directories = [Collections.Generic.Stack[string]]::new()
        $directories.Push($root)
        while ($directories.Count -gt 0) {
            $directory = $directories.Pop()
            Write-ScanProgress ("Reading directory: " + $directory)
            try {
                # Recheck before descending in case a directory became a reparse point.
                if ([IO.File]::GetAttributes($directory) -band [IO.FileAttributes]::ReparsePoint) {
                    $script:Summary.links_skipped++
                    continue
                }
                $entries = [IO.Directory]::GetFileSystemEntries($directory)
            } catch {
                Add-ScanError $directory $_.Exception.Message
                continue
            }
            foreach ($path in $entries) {
                try {
                    $relative = $path.Substring($prefixLength).Replace('\', '/')
                    if (Test-Excluded $relative) { continue }
                    $attributes = [IO.File]::GetAttributes($path)
                    if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
                        $script:Summary.links_skipped++
                        continue
                    }
                    if ($attributes -band [IO.FileAttributes]::Directory) {
                        $directories.Push($path)
                        continue
                    }
                    if (-not $script:Config.all_files -and -not $extensions.Contains([IO.Path]::GetExtension($path))) { continue }
                    if (-not $seen.Add($path)) { continue }
                    Write-ScanProgress ("Checking file: " + $path)
                    $script:Summary.files_considered++
                    $stamp = Get-FileStamp $path
                    $cached = $script:ResumeEntries[$path]
                    $reused = $null -ne $cached -and $cached.stamp -ceq $stamp
                    if ($reused) {
                        $identity = $cached.identity
                        if ($script:Config.verbose) { Write-Status ("Reusing unchanged file: " + $path) }
                    } else {
                        if ($script:Config.verbose) { Write-Status ("Checking and hashing file: " + $path) }
                        $identity = Read-PEIdentity $path
                    }
                    if ((Get-FileStamp $path) -cne $stamp) { throw 'File changed while checking; inventory again.' }
                    if ($reused) { $script:Summary.files_reused++ }
                    if ($null -eq $identity) {
                        $script:Summary.ignored_non_pe++
                        Write-Record @{ kind = 'non_pe'; path = $path; stamp = $stamp }
                    } else {
                        if (-not $reused) { $script:Summary.files_hashed++ }
                        $record = @{
                            name = [IO.Path]::GetFileName($path); path = $path; source = $script:Config.source;
                            build = $fullBuild; observed_at = (Get-UnixTime);
                            sha256 = $identity.sha256; size = $identity.size; machine = $identity.machine
                        }
                        Write-Record @{ kind = 'file'; record = $record; stamp = $stamp }
                        $script:Summary.pe_files++
                    }
                } catch {
                    Add-ScanError $path $_.Exception.Message
                }
            }
        }
    }
    Write-ScanProgress 'File inventory complete; sending summary.' -Force
    $script:Summary.completed_at = Get-UnixTime
    Write-Record $script:Summary
    [Console]::Out.Flush()
    if ($script:Summary.errors -gt 0 -or $warnings.Count -gt 0) { exit 3 }
    exit 0
} catch {
    [Console]::Error.WriteLine(('Windows inventory failed: ' + $_.Exception.Message))
    exit 1
}
