param(
    [Parameter(Mandatory)][object[]]$Packages,
    [Parameter(Mandatory)][string]$Destination
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$output = Join-Path $Destination 'THIRD-PARTY-NOTICES.txt'
$utf8 = [Text.UTF8Encoding]::new($false, $true)
$writer = [IO.StreamWriter]::new($output, $false, $utf8)
try {
    $writer.WriteLine([IO.File]::ReadAllText((Join-Path $root 'NOTICE.md'), $utf8))
    $writer.WriteLine('=== Wireshark (COPYING.txt) ===')
    $writer.WriteLine([IO.File]::ReadAllText((Join-Path $root 'engine\COPYING.txt'), $utf8))
    $writer.WriteLine('=== Rust packages ===')
    $texts = [ordered]@{}
    foreach ($package in ($Packages | Sort-Object name,version)) {
        $id = "$($package.name) $($package.version)"
        $writer.WriteLine("$id | $($package.license) | $($package.repository) | $($package.authors -join ', ')")
        $dir = Split-Path $package.manifest_path -Parent
        $files = @(Get-ChildItem -LiteralPath $dir | Where-Object {
            $_.Name -match '^(LICEN[CS]E|COPYING|NOTICE|COPYRIGHT)'
        } | ForEach-Object {
            if ($_.PSIsContainer) { Get-ChildItem -LiteralPath $_.FullName -File -Recurse }
            else { $_ }
        })
        if ($package.license_file) {
            $files += Get-Item -LiteralPath (Join-Path $dir $package.license_file)
        }
        foreach ($file in ($files | Sort-Object FullName -Unique)) {
            $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
            if (!$texts.Contains($hash)) {
                $texts[$hash] = @{ file = $file.FullName; owners = [Collections.Generic.List[string]]::new() }
            }
            $texts[$hash].owners.Add("$id / $($file.FullName.Substring($dir.Length + 1))")
        }
    }
    if (!$texts.Count) { throw 'No Rust license texts found' }
    $writer.WriteLine('=== Rust license and notice texts ===')
    foreach ($entry in $texts.Values) {
        $writer.WriteLine()
        $writer.WriteLine('------------------------------------------------------------')
        foreach ($owner in $entry.owners) { $writer.WriteLine($owner) }
        $writer.WriteLine()
        $writer.WriteLine([IO.File]::ReadAllText($entry.file, $utf8))
    }
} finally {
    $writer.Dispose()
}
