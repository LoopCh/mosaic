param([Parameter(Mandatory)][string]$Installer)

$ErrorActionPreference = 'Stop'
$installerPath = (Resolve-Path -LiteralPath $Installer).Path
$installDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Mosaic'
$alternateDir = Join-Path $env:RUNNER_TEMP "Mosaic-other-$([guid]::NewGuid())"
$registryKey = 'HKLM:\Software\Mosaic\Mosaic'

if ((Test-Path -LiteralPath $installDir) -or (Test-Path -LiteralPath $registryKey)) {
    throw 'The installer check requires a fresh Windows runner.'
}

function Invoke-Installer {
    param([string[]]$InstallerArguments)
    $process = Start-Process -FilePath $installerPath -ArgumentList $InstallerArguments -Wait -PassThru
    return $process.ExitCode
}

New-Item -Path $registryKey -Value $alternateDir -Force | Out-Null
try {
    if ((Invoke-Installer @('/S')) -ne 1 -or (Test-Path -LiteralPath $installDir)) {
        throw 'The installer accepted a previous installation outside Program Files.'
    }
} finally {
    Remove-Item -LiteralPath $registryKey
}

New-Item -ItemType Directory -Path $alternateDir | Out-Null
New-Item -ItemType Junction -Path $installDir -Target $alternateDir | Out-Null
try {
    if ((Invoke-Installer @('/S')) -ne 1 -or (Get-ChildItem -LiteralPath $alternateDir -Force)) {
        throw 'The installer followed a junction outside Program Files.'
    }
} finally {
    [System.IO.Directory]::Delete($installDir)
    [System.IO.Directory]::Delete($alternateDir)
}

if ((Invoke-Installer @('/S', "/D=$alternateDir")) -ne 0) {
    throw 'The installer failed to install into Program Files.'
}
if (Test-Path -LiteralPath $alternateDir) {
    throw 'The installer used the /D= override.'
}
$registeredDir = (Get-Item -LiteralPath $registryKey).GetValue('')
if ($registeredDir -ne $installDir) {
    throw "Unexpected registered installation path: $registeredDir"
}
foreach ($file in 'mosaic.exe', 'uninstall.exe', 'engines\wintun.dll') {
    if (-not (Test-Path -LiteralPath (Join-Path $installDir $file) -PathType Leaf)) {
        throw "Missing installed file: $file"
    }
}
