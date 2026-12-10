<#
.SYNOPSIS
  NemesIIS (CVE-2026-142748): find pages an attacker wrote to this IIS server after exploiting it - machine-key dump
  pages and in-memory web shells - and list every web page created or changed since a date. Read-only: it changes nothing.

.DESCRIPTION
  After exploiting a server, attackers wrote .aspx pages into the application's own folder (not only under inetpub):
    - a machine-key dump page: reads ASP.NET's auto-generated keys (HttpRuntime.s_autogenKeys) and prints them;
    - a Behinder-style web shell: AES-decrypts each POST body and loads it as a .NET program in memory.
  Both keep working after the NemesIIS patch. This script reads the site folders from IIS's own configuration
  (applicationHost.config), so it covers every site and application, wherever its folder is.

  For each web page (.aspx .ashx .asmx .asp .cshtml .svc .config .cs .vb) created or changed since -Since, and for every
  page that matches a pattern whatever its date, it lists the time, path, size, SHA-256 and which patterns matched:
    KeyTheft    - s_autogenKeys, or reflection on the machine key settings
    MemoryShell - request body + AES + Assembly load (Behinder family)
    KnownKey    - the AES key of the shell found in the incident (7b8eeb584132631e), whole or in pieces
    KnownHash   - SHA-256 of one of the two pages found in the incident

  Any KeyTheft, MemoryShell, KnownKey or KnownHash = treat the server as compromised: delete the page, recycle the
  application pool (a shell already loaded stays in memory until then), rotate the machine key and the database passwords.
  New pages with no pattern can be normal deploys: compare their times with your IIS logs and change records.

  STATUS: reviewed but not yet run on a live Windows/IIS host. Run it on one server first and check the CSV before
  rolling it out. Please report problems as an issue. Run it from an elevated PowerShell so it can read every site folder.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\find_followon_pages.ps1
  powershell -ExecutionPolicy Bypass -File .\find_followon_pages.ps1 -Since 2026-12-08 -OutCsv C:\temp\pages.csv -ExtraRoots D:\apps
#>
param(
  [datetime]$Since = '2026-12-08',
  [string]$OutCsv = ".\followon_pages_$($env:COMPUTERNAME).csv",
  [string[]]$ExtraRoots = @()   # folders to add, e.g. an app folder outside IIS's configuration
)

$knownHashes = @{
  'D882B1E40FEE6F3BF860A55C2664C23279F6460C6539031FAB66C17D2F9165C1' = 'machine-key dump page (k_506c.aspx)'
  'DBA6791F415DADE18738C9F5211EE8E3397ED601DDFF13B65CD9270FE61200EC' = 'Behinder-style web shell (8q57oh)'
}
$exts = '.aspx', '.ashx', '.asmx', '.asp', '.cshtml', '.svc', '.config', '.cs', '.vb'

# Site and application folders from IIS's configuration
$roots = @()
$cfg = Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config'
if (Test-Path -LiteralPath $cfg) {
  [xml]$x = Get-Content -LiteralPath $cfg -Raw
  $roots = $x.SelectNodes('//sites/site/application/virtualDirectory') |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) }
} else {
  Write-Warning "applicationHost.config not found: is IIS installed? Using -ExtraRoots and C:\inetpub only."
  $roots = @('C:\inetpub')
}
$roots = @($roots + $ExtraRoots | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)

$rows = foreach ($root in $roots) {
  Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { $exts -contains $_.Extension.ToLower() -and $_.Length -lt 5MB } |
    ForEach-Object {
      $f = $_
      $text = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue
      if ($null -eq $text) { $text = '' }
      $keyTheft = $text -match 's_autogenKeys' -or ($text -match 'MachineKeySection' -and $text -match 'NonPublic')
      $memShell = $text -match 'BinaryRead' -and $text -match 'Rijndael|AesManaged|CreateDecryptor' -and
                  $text -match 'Assembly' -and ($text -match 'CreateInstance' -or $text -match '\.Equals\(this\)')
      $knownKey = $text -match '7b8eeb584132631e|N2I4ZWViNTg0MTMyNjMxZQ==' -or ($text -match 'ZWViNTg0' -and $text -match 'MTMyNjMx')
      $isNew    = $f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since
      $sha      = $null
      if ($isNew -or $keyTheft -or $memShell -or $knownKey) {
        $sha = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
      }
      $knownHash = $sha -and $knownHashes.ContainsKey($sha)
      if ($isNew -or $keyTheft -or $memShell -or $knownKey -or $knownHash) {
        [pscustomobject]@{
          Computer    = $env:COMPUTERNAME
          CreatedUtc  = $f.CreationTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
          ModifiedUtc = $f.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
          Path        = $f.FullName
          Bytes       = $f.Length
          SHA256      = $sha
          KeyTheft    = [bool]$keyTheft
          MemoryShell = [bool]$memShell
          KnownKey    = [bool]$knownKey
          KnownHash   = $(if ($knownHash) { $knownHashes[$sha] } else { '' })
        }
      }
    }
}

$rows = @($rows | Sort-Object CreatedUtc)
$rows | Export-Csv -LiteralPath $OutCsv -NoTypeInformation -Encoding UTF8
$flagged = @($rows | Where-Object { $_.KeyTheft -or $_.MemoryShell -or $_.KnownKey -or $_.KnownHash })
Write-Host ("{0}: searched {1} folder(s); {2} page(s) new or changed since {3:yyyy-MM-dd} or matching a pattern; {4} flagged. Saved to {5}" -f `
  $env:COMPUTERNAME, $roots.Count, $rows.Count, $Since, $flagged.Count, $OutCsv)
if ($flagged.Count) {
  Write-Host 'Attacker pages found: treat this server as compromised (delete, recycle the app pool, rotate keys and passwords).' -ForegroundColor Red
  $flagged | Format-Table CreatedUtc, Path, KeyTheft, MemoryShell, KnownKey, KnownHash -AutoSize
}
