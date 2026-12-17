param([string]$Destination = (Join-Path $PSScriptRoot '..\engine'))
$ErrorActionPreference = 'Stop'
$version = '4.6.10'
$expectedHash = 'DBCFC374215C48F12F16BF059943BE59D1F17C68A22E58F7AB6D84C131B42006'
$destinationPath = [IO.Path]::GetFullPath($Destination)
$cachePath = Join-Path ([IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\artifacts'))) 'engine-download'
$extractPath = Join-Path $cachePath ('extract-' + $version)
New-Item -ItemType Directory -Force $cachePath,$extractPath,$destinationPath | Out-Null
$installerPath = Join-Path $cachePath ('Wireshark-' + $version + '-x64.msi')
if (!(Test-Path -LiteralPath $installerPath)) {
    Invoke-WebRequest -Uri ('https://www.wireshark.org/download/win64/all-versions/Wireshark-' + $version + '-x64.msi') -OutFile $installerPath
}
if ((Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash -ne $expectedHash) { throw 'Wireshark MSI SHA256 mismatch' }
$signature = Get-AuthenticodeSignature -LiteralPath $installerPath
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Wireshark Foundation') { throw 'Wireshark MSI signature is not valid' }
# Administrative extraction only. This does not install Wireshark or Npcap.
$arguments = @('/a',('"' + $installerPath + '"'),'/qn',('TARGETDIR="' + $extractPath + '"'))
$extractProcess = Start-Process -FilePath 'msiexec.exe' -ArgumentList $arguments -WindowStyle Hidden -PassThru -Wait
if ($extractProcess.ExitCode -ne 0) { throw ('Wireshark extraction failed: ' + $extractProcess.ExitCode) }
Copy-Item -Path (Join-Path $extractPath 'Wireshark\*') -Destination $destinationPath -Recurse -Force
Copy-Item -Path (Join-Path $extractPath 'System64\*.dll') -Destination $destinationPath -Force
$engineVersion = & (Join-Path $destinationPath 'tshark.exe') --version
if ($LASTEXITCODE -ne 0 -or $engineVersion[0] -notmatch [regex]::Escape($version)) { throw 'Extracted TShark did not report the pinned version' }
$sourcePath = Join-Path $destinationPath ('wireshark-' + $version + '.tar.xz')
if (!(Test-Path -LiteralPath $sourcePath)) {
    Invoke-WebRequest -Uri ('https://www.wireshark.org/download/src/all-versions/wireshark-' + $version + '.tar.xz') -OutFile $sourcePath
}
if ((Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash -ne '268F41BDF8ACEE561B670217CF6EA74CF9E779477543E59F92F1CD00294A03DD') { throw 'Wireshark source SHA256 mismatch' }
Write-Output ('Engine ready: ' + $destinationPath)
Write-Output 'Npcap must be installed separately from https://npcap.com/#download'
