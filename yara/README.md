# YARA rules: pages attackers left behind

**Runs on:** the IIS server's web folders, or copies of them · **Language:** YARA

`nemesiis_followon_pages.yar` finds files that attackers wrote to IIS servers **after** exploiting NemesIIS
(CVE-2026-142748). The rules were built from two pages recovered in an incident we worked.

These pages matter even on a patched server. The patch stops new exploitation, but it does not remove a web shell already
on disk, and a stolen machine key keeps working until you rotate it.

| Rule | Finds | A hit means |
|---|---|---|
| `NemesIIS_FollowOn_MachineKey_Dump_Page` | An ASP.NET page that reads the server's auto-generated machine keys from memory (`s_autogenKeys`) and prints them | Someone stole, or tried to steal, the machine key |
| `NemesIIS_FollowOn_Behinder_Style_DotNet_Shell` | An ASP.NET page that decrypts the request body with AES and runs it as .NET code in memory (Behinder-style web shell) | A web shell is on the server. Its commands leave no files and start no process unless the attacker chooses to |
| `NemesIIS_FollowOn_Shell_Key_7b8eeb58` | The AES key of the recovered web shell, whole, Base64-encoded or split into pieces | The same shell, or a copy. Also useful for spotting the key in saved traffic or memory dumps |

## How to run them

**On the Windows server:**

1. Download YARA for Windows (`yara64.exe`) from the official releases page,
   https://github.com/VirusTotal/yara/releases.
2. Copy `yara64.exe` and `nemesiis_followon_pages.yar` to the server (for example `C:\temp`).
3. In PowerShell **as Administrator**, scan every web root and application folder:

   ```powershell
   cd C:\temp
   .\yara64.exe -r -s .\nemesiis_followon_pages.yar C:\inetpub
   .\yara64.exe -r -s .\nemesiis_followon_pages.yar D:\apps
   ```

   `-r` searches subfolders. `-s` shows which strings matched. Each output line names a rule and a file.

**Where to look:** attackers wrote the pages into the application's own folder, which isn't always under `inetpub`. To
list every site and application folder IIS serves, run `../windows-powershell/find_followon_pages.ps1`, which also searches for these
pages. Or run:

```powershell
Get-WebApplication | Select-Object PhysicalPath; Get-Website | Select-Object PhysicalPath
```

**Elsewhere:** the same file works in any tool that takes YARA rules: an EDR's YARA scan, Velociraptor, THOR, or a scan of
a disk image or copied web root on Linux (`yara -r -s nemesiis_followon_pages.yar /mnt/webroot`).

No output means no matches.

## What to do with a hit

1. Save a copy of the file for your investigation, then delete it from the server.
2. Recycle the application pool (or restart IIS). A web shell that's already loaded stays in memory until then.
3. Rotate the machine key, and the database passwords in that application's connection strings.
4. Search the IIS logs for requests to that file name. POSTs to it mean the shell was used.

## Limits

- The rules match these two pages and close relatives. A renamed or rewritten shell may not match, so also review any
  page created since 2026-12-08 (`../windows-powershell/find_followon_pages.ps1` lists them).
- The Behinder rule matches the general technique (AES plus loading an assembly in memory). A legitimate plugin loader
  could match it: check the file before deleting it.

Report errors or false positives to notifications@cccsecuritycenter.org.
