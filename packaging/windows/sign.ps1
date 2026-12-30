# Authenticode-signs the given files with the certificate in WIN_CERT_PFX_B64 / WIN_CERT_PASSWORD.
# Without a certificate it warns and leaves the files unsigned.
param(
    [Parameter(Mandatory)]
    [string[]] $Path
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($env:WIN_CERT_PFX_B64)) {
    Write-Output "::warning title=Unsigned Windows files::WIN_CERT_PFX_B64 is not set, so these files have no Authenticode signature: $($Path -join ', ')"
    exit 0
}

$signtool = (Get-Command signtool.exe -ErrorAction SilentlyContinue).Source
if (-not $signtool) {
    # The Windows SDK does not add itself to PATH.
    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.*\x64\signtool.exe" |
        Sort-Object { [version] $_.Directory.Parent.Name } |
        Select-Object -Last 1 -ExpandProperty FullName
}
if (-not $signtool) {
    throw "signtool.exe was not found"
}

$pfx = Join-Path ([IO.Path]::GetTempPath()) "$([Guid]::NewGuid()).pfx"
try {
    [IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($env:WIN_CERT_PFX_B64))
    & $signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /f $pfx /p $env:WIN_CERT_PASSWORD @Path
    if ($LASTEXITCODE -ne 0) {
        throw "signtool failed with exit code $LASTEXITCODE"
    }
} finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $pfx
}
