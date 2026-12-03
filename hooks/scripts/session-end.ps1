# Tortoise 0-token Copilot CLI sessionEnd hook (Windows PowerShell).
# NEVER invokes Copilot or any external API — indexes local friction signals in <200ms.
$ErrorActionPreference = "SilentlyContinue"

$payload = [Console]::In.ReadToEnd()

$tortoiseCmd = Get-Command tortoise -ErrorAction SilentlyContinue
if ($tortoiseCmd) {
    $payload | & $tortoiseCmd.Source hook-ingest --quiet | Out-Null
    exit 0
}

$pyCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pyCmd) {
    $pyCmd = Get-Command py -ErrorAction SilentlyContinue
}
if ($pyCmd) {
    $payload | & $pyCmd.Source -m tortoise hook-ingest --quiet | Out-Null
}

exit 0
