$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$sourceRoots = @('src', 'cmd')

foreach ($root in $sourceRoots) {
  if (-not (Test-Path -LiteralPath (Join-Path $repoRoot $root) -PathType Container)) {
    throw "Missing source root: $root"
  }
}

$files = @(Get-ChildItem -LiteralPath $repoRoot -Recurse -File |
  Where-Object {
    if ($_.Extension -ne '.mbt') { return }
    $relative = $_.FullName.Substring($repoRoot.Length + 1)
    return ((($relative -like 'src\*') -or ($relative -like 'cmd\*')) -and
      ($relative -notmatch '[\\/]_build[\\/]'))
  })

$total = 0
$production = 0
$tests = 0
$nonEmpty = 0
$code = 0

foreach ($file in $files) {
  $lines = @(Get-Content -LiteralPath $file.FullName)
  $count = $lines.Count
  $total += $count
  if ($file.Name -match '_test\.mbt$') { $tests += $count } else { $production += $count }
  foreach ($line in $lines) {
    if (-not [string]::IsNullOrWhiteSpace($line)) {
      $nonEmpty++
      $trimmed = $line.Trim()
      if (-not $trimmed.StartsWith('//')) { $code++ }
    }
  }
}

Write-Output "Handwritten MoonBit source metrics"
Write-Output "Files: $($files.Count)"
Write-Output "Total lines: $total"
Write-Output "Production lines: $production"
Write-Output "Test lines: $tests"
Write-Output "Non-empty lines: $nonEmpty"
Write-Output "Code lines: $code"
