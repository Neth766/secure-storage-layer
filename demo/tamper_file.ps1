param(
    [Parameter(Mandatory = $true)]
    [string]$Path
)

$resolvedPath = Resolve-Path -Path $Path -ErrorAction Stop
[byte[]]$bytes = [System.IO.File]::ReadAllBytes($resolvedPath)

if ($bytes.Length -eq 0) {
    throw "The target file is empty."
}

$lastIndex = $bytes.Length - 1
$bytes[$lastIndex] = $bytes[$lastIndex] -bxor 0xFF
[System.IO.File]::WriteAllBytes($resolvedPath, $bytes)

Write-Host "Tampered file:" $resolvedPath
