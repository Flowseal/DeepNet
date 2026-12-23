param(
    [string]$Destination = (Join-Path $PSScriptRoot '..\dist\DeepNet'),
    [switch]$SkipBuild,
    [switch]$SkipChecks,
    [switch]$RefreshEngine,
    [switch]$Archive
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$projectPath = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$destinationPath = [IO.Path]::GetFullPath($Destination)
$enginePath = Join-Path $projectPath 'engine'
$version = '4.6.10'
$sourceHash = '268F41BDF8ACEE561B670217CF6EA74CF9E779477543E59F92F1CD00294A03DD'
$sourceName = 'wireshark-' + $version + '.tar.xz'
$sourcePath = Join-Path $enginePath $sourceName
if (Test-Path -LiteralPath $destinationPath) { throw 'Destination already exists. Choose a new -Destination directory to prevent mixing releases.' }
$basePath = $destinationPath.TrimEnd('\','/')
$zipPath = $basePath + '-windows-x64.zip'
$sourceArchive = $basePath + '-sources.tar.gz'
$engineArchive = Join-Path (Split-Path $basePath -Parent) $sourceName
if (Test-Path -LiteralPath $sourceArchive) { throw "Archive already exists: $sourceArchive" }
if ($Archive -and (Test-Path -LiteralPath $zipPath)) { throw "Archive already exists: $zipPath" }
function Invoke-Cargo([string[]]$CargoArguments) {
    & cargo @CargoArguments
    if ($LASTEXITCODE -ne 0) { throw ('cargo failed: ' + ($CargoArguments -join ' ')) }
}
Push-Location $projectPath
try {
    if ($RefreshEngine -or !(Test-Path -LiteralPath $sourcePath) -or
        !(Test-Path -LiteralPath (Join-Path $enginePath 'tshark.exe')) -or
        !(Test-Path -LiteralPath (Join-Path $enginePath 'sharkd.exe')) -or
        !(Test-Path -LiteralPath (Join-Path $enginePath 'dumpcap.exe'))) {
        & (Join-Path $PSScriptRoot 'prepare-engine.ps1') -Destination $enginePath
    }
    # Published SHA256 from https://www.wireshark.org/download/SIGNATURES-4.6.10.txt.
    if ((Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash -ne $sourceHash) { throw 'Wireshark corresponding source SHA256 mismatch' }
    $engineVersion = & (Join-Path $enginePath 'tshark.exe') --version
    if ($LASTEXITCODE -ne 0 -or $engineVersion[0] -notmatch [regex]::Escape($version)) { throw 'TShark version does not match pinned engine' }
    if (!$SkipChecks) {
        Invoke-Cargo -CargoArguments @('fmt','--all','--','--check')
        Invoke-Cargo -CargoArguments @('clippy','--workspace','--all-targets','--locked','--','-D','warnings')
        Invoke-Cargo -CargoArguments @('test','--workspace','--locked')
    }
    if (!$SkipBuild) { Invoke-Cargo -CargoArguments @('build','--release','--locked','-p','deepnet-app') }
    $applicationPath = Join-Path $projectPath 'target\release\deepnet.exe'
    if (!(Test-Path -LiteralPath $applicationPath)) { throw 'Release executable not found. Build without -SkipBuild first.' }
    New-Item -ItemType Directory -Path $destinationPath | Out-Null
    $releaseEngine = Join-Path $destinationPath 'engine'
    New-Item -ItemType Directory -Path $releaseEngine | Out-Null
    Copy-Item -LiteralPath $applicationPath -Destination (Join-Path $destinationPath 'DeepNet.exe')
    $allowedExecutables = @('dumpcap.exe','tshark.exe','sharkd.exe','editcap.exe','mergecap.exe','capinfos.exe','text2pcap.exe','mmdbresolve.exe')
    Get-ChildItem -LiteralPath $enginePath -File | Where-Object {
        ($_.Extension -eq '.dll' -and $_.Name -notmatch '^(npcap|wpcap|packet)') -or $allowedExecutables -contains $_.Name -or $_.Name -in @('README.txt','manuf','services','cfilters','dfilters','colorfilters','smi_modules','wka','ipmap.html')
    } | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $releaseEngine }
    # Protocol dictionaries, plugins and extcap helpers remain available to the CLI engine.
    foreach ($directory in @('diameter','dtds','generic','plugins','profiles','protobuf','radius','snmp','tls','tpncp','wimaxasncp','extcap')) {
        $directoryPath = Join-Path $enginePath $directory
        if (Test-Path -LiteralPath $directoryPath) { Copy-Item -LiteralPath $directoryPath -Destination $releaseEngine -Recurse }
    }
    Copy-Item -LiteralPath (Join-Path $projectPath 'LICENSE'),(Join-Path $projectPath 'README.md') -Destination $destinationPath
    $metadata = & cargo metadata --format-version 1 --locked
    if ($LASTEXITCODE -ne 0) { throw 'Cannot enumerate Rust dependency licenses' }
    $packages = ($metadata | ConvertFrom-Json).packages
    & (Join-Path $PSScriptRoot 'write-notices.ps1') -Packages $packages -Destination $destinationPath

    # Multiple local releases can share the same verified Wireshark source archive.
    if (!(Test-Path -LiteralPath $engineArchive)) {
        [IO.File]::Copy($sourcePath, $engineArchive)
    }
    if ((Get-FileHash -LiteralPath $engineArchive -Algorithm SHA256).Hash -ne $sourceHash) {
        throw "Unexpected Wireshark archive at $engineArchive"
    }
    $sourceItems = @('Cargo.toml','Cargo.lock','crates','scripts','README.md','LICENSE','NOTICE.md','.github','.gitignore')
    & tar.exe -czf $sourceArchive -C $projectPath @sourceItems
    if ($LASTEXITCODE -ne 0) { throw 'Cannot create DeepNet source archive' }
    $files = Get-ChildItem -LiteralPath $destinationPath -Recurse -File
    $manifest = @{
        application = 'DeepNet'; version = ($packages | Where-Object name -eq 'deepnet-app').version; engine = $version
        sources = @(
            @{ name = (Split-Path $sourceArchive -Leaf); sha256 = (Get-FileHash -LiteralPath $sourceArchive -Algorithm SHA256).Hash }
            @{ name = $sourceName; sha256 = $sourceHash }
        )
        files = @($files | ForEach-Object { @{ path = $_.FullName.Substring($destinationPath.TrimEnd('\').Length+1); sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash } })
    }
    $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $destinationPath 'manifest.json') -Encoding utf8
    Write-Output "Source archives: $sourceArchive, $engineArchive"
    Write-Output ('Portable release: ' + (Join-Path $destinationPath 'DeepNet.exe'))
    if ($Archive) {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::CreateFromDirectory($destinationPath, $zipPath, [IO.Compression.CompressionLevel]::Optimal, $true)
        Write-Output ('Archive: ' + $zipPath)
    }
    Write-Output 'Npcap is not included. Install it separately from https://npcap.com/#download'
} finally { Pop-Location }
