# Scripts to run on the IIS server itself

**Runs on:** the Windows IIS server itself · **Language:** PowerShell

The queries elsewhere in this repository run in a security tool (Sentinel, Defender, Falcon, SentinelOne, FortiSIEM). The scripts in
this folder are different: you copy them to an IIS web server and run them **on that server**, in PowerShell. Use them
when the server has no EDR, or to double-check what the EDR shows.

Both scripts only read files. They change, delete and upload nothing. Each writes one CSV next to where you run it.

| Script | What it answers | When to run it |
|---|---|---|
| `find_app_web_compiles.ps1` | Did an exploit request make ASP.NET compile the attacker's code on this server? Lists the pages ASP.NET compiled since a date (`Temporary ASP.NET Files\App_Web_*`) and flags compiled code that holds the exploit's Unicode characters. | Any IIS server that was internet-facing before it was patched. |
| `find_followon_pages.ps1` | Did an attacker leave pages behind? Searches every IIS site and application folder for machine-key dump pages and in-memory web shells, and lists every web page created or changed since a date. | Any server where the compile script, your logs or your EDR show exploitation, and any server you are about to put back online. |

## How to run them

1. Copy the script to the server (for example `C:\temp`).
2. Open PowerShell **as Administrator** (so it can read every site folder).
3. Run it:

   ```powershell
   cd C:\temp
   powershell -ExecutionPolicy Bypass -File .\find_app_web_compiles.ps1
   powershell -ExecutionPolicy Bypass -File .\find_followon_pages.ps1
   ```

   `-Since 2026-12-08` sets the start date (that is the default). `-OutCsv <path>` chooses where the CSV goes.
   `find_followon_pages.ps1 -ExtraRoots D:\apps` adds a folder IIS's configuration does not list.

4. Read the summary line it prints, then open the CSV.

## What to do with the results

- **`ExploitChars = True` (compile script):** the server ran attacker code. Treat it as compromised.
- **`KeyTheft`, `MemoryShell`, `KnownKey` or `KnownHash` (follow-on script):** an attacker page is on the server.
  1. Save a copy of the page for your investigation, then delete it.
  2. Recycle the application pool (or restart IIS): a web shell already loaded stays in memory until then.
  3. Rotate the machine key and any database passwords the application uses: the patch does not undo a stolen key.
  4. Search the IIS logs for requests to that page name (POSTs to it = the shell was used).
- **New pages with no flag:** usually deploys. Check their times against your change records and IIS logs.

**Status:** both scripts are reviewed but **not yet run on a live Windows/IIS host**. Try them on one server first and
report problems to notifications@cccsecuritycenter.org.
