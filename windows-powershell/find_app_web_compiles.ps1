<#
.SYNOPSIS
  NemesIIS (CVE-2026-142748): list ASP.NET pages compiled since a date, and flag compiles whose generated
  VB source holds the exploit's characters. Read-only: it changes nothing.

.DESCRIPTION
  The exploit makes ASP.NET compile a page built from the URL. The compiler writes App_Web_*.dll (and often the
  generated App_Web_*.vb source) under "Temporary ASP.NET Files". For hosts without EDR, this is the way to see
  whether that happened.

  For each App_Web_* file created or changed since -Since, the script lists the time, path, size and SHA-256. For
  .vb / .cs sources it also checks for the exploit's characters: a curly or fullwidth double quote (U+201C, U+201D,
  U+FF02) together with a Unicode line break (U+2028, U+2029, U+0085). Real application code almost never holds that
  pair, so ExploitChars = True means investigate now.

  Compiles also happen normally after a deploy, an app-pool recycle or a reboot. Compare times with your IIS logs:
  an exploit request (curly quote in the URL) followed within seconds by a compile means the server was vulnerable,
  whatever status code IIS logged.

  STATUS: reviewed but not yet run on a live Windows/IIS host. Run it on one server first and check the CSV
  before rolling it out. Please report problems as an issue.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\find_app_web_compiles.ps1
  powershell -ExecutionPolicy Bypass -File .\find_app_web_compiles.ps1 -Since 2026-12-08 -OutCsv C:\temp\app_web.csv
#>
param(
  [datetime]$Since = '2026-12-08',
  [string]$OutCsv = ".\app_web_compiles_$($env:COMPUTERNAME).csv",
  [string[]]$ExtraRoots = @()   # add any <compilation tempDirectory="..."> set in web.config
)

$roots = @(
  "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
  "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
  "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files",
  "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files"
) + $ExtraRoots | Where-Object { Test-Path -LiteralPath $_ }

$quote = '[' + [char]0x201C + [char]0x201D + [char]0xFF02 + ']'
$break = '[' + [char]0x2028 + [char]0x2029 + [char]0x0085 + ']'

$rows = foreach ($root in $roots) {
  Get-ChildItem -LiteralPath $root -Recurse -File -Filter 'App_Web_*' -ErrorAction SilentlyContinue |
    Where-Object { $_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since } |
    ForEach-Object {
      $hit = $false
      if ($_.Extension -in '.vb', '.cs') {
        $text = Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
        if ($text -and $text -match $quote -and $text -match $break) { $hit = $true }
      }
      [pscustomobject]@{
        Computer     = $env:COMPUTERNAME
        Created      = $_.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')
        CreatedUtc   = $_.CreationTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
        Modified     = $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
        Name         = $_.Name
        Folder       = $_.DirectoryName
        Bytes        = $_.Length
        SHA256       = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        ExploitChars = $hit
      }
    }
}

$rows = @($rows | Sort-Object CreatedUtc)
$rows | Export-Csv -LiteralPath $OutCsv -NoTypeInformation -Encoding UTF8
$flagged = @($rows | Where-Object ExploitChars)
Write-Host ("{0}: {1} App_Web_* files since {2:yyyy-MM-dd}; {3} with exploit characters. Saved to {4}" -f `
  $env:COMPUTERNAME, $rows.Count, $Since, $flagged.Count, $OutCsv)
if ($flagged.Count) {
  Write-Host 'Exploit characters found in compiled source: treat this server as exploited.' -ForegroundColor Red
  $flagged | Format-Table CreatedUtc, Name, Folder -AutoSize
}
