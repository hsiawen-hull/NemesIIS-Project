/*
  NemesIIS (CVE-2026-142748) follow-on pages: what attackers wrote to IIS servers AFTER exploiting them.
  Built 2026-12-10 from two pages recovered in an incident we worked (hashes in microsoft/defender/nemesiis_public_hashes_defender.kql, [IR]).
  Scan web roots and application folders. A hit on a server patched for NemesIIS still matters: these pages keep working
  after the patch, and stolen machine keys keep working until they are rotated.

  Example:  yara -r -s nemesiis_followon_pages.yar D:\inetpub D:\apps
*/

rule NemesIIS_FollowOn_MachineKey_Dump_Page
{
  meta:
    description = "ASP.NET page that reads the server's auto-generated machine keys (HttpRuntime.s_autogenKeys) by reflection. A key thief: rotate the machine key."
    date = "2026-12-10"
    hash = "d882b1e40fee6f3bf860a55c2664c23279f6460c6539031fab66c17d2f9165c1"
  strings:
    $field   = "s_autogenKeys" ascii wide
    $refl1   = "NonPublic" ascii wide
    $refl2   = "GetField" ascii wide
    $cfg1    = "MachineKeySection" ascii wide
    $cfg2    = "IsolateApps" ascii wide
    $page1   = "<%@" ascii
    $page2   = "Page" ascii nocase
  condition:
    filesize < 500KB and $field and 1 of ($refl*) and (1 of ($cfg*) or all of ($page*))
}

rule NemesIIS_FollowOn_Behinder_Style_DotNet_Shell
{
  meta:
    description = "ASP.NET page that AES-decrypts the request body and loads it as a .NET assembly in memory (Behinder family)."
    date = "2026-12-10"
    hash = "dba6791f415dade18738c9f5211ee8e3397ed601ddff13b65cd9270fe61200ec"
  strings:
    $in     = "BinaryRead" ascii wide
    $aes1   = "RijndaelManaged" ascii wide
    $aes2   = "AesManaged" ascii wide
    $aes3   = "CreateDecryptor" ascii wide
    $load1  = "Assembly" ascii wide
    $load2  = "CreateInstance" ascii wide
    $hand   = ".Equals(this)" ascii wide
  condition:
    filesize < 500KB and $in and 1 of ($aes*) and $load1 and ($load2 or $hand)
}

rule NemesIIS_FollowOn_Shell_Key_7b8eeb58
{
  meta:
    description = "The AES key of the web shell recovered in the incident (7b8eeb584132631e), whole, Base64-encoded or in the fragments the page used."
    date = "2026-12-10"
  strings:
    $k1 = "7b8eeb584132631e" ascii wide
    $k2 = "N2I4ZWViNTg0MTMyNjMxZQ==" ascii wide
    $f1 = "ZWViNTg0" ascii wide
    $f2 = "MTMyNjMx" ascii wide
  condition:
    any of ($k*) or all of ($f*)
}
