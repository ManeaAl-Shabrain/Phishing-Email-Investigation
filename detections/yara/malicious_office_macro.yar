/*
    malicious_office_macro.yar
    Author : Manea Al-Shabrain
    Date   : 2026-07-21
    Purpose: Flag weaponized Office documents used in phishing attachments (T1566.001 -> T1204.002).

    HOW TO SCAN (important):
      OOXML files (.docm/.xlsm) store VBA compressed inside a ZIP, so raw-file string
      matching misses the macro body. Extract the macro source first, then scan that:

        olevba --decode sample.docm  > sample.vba
        yara detections/yara/malicious_office_macro.yar sample.vba

      Legacy OLE (.doc/.xls) documents can be scanned directly (VBA sits in the OLE stream).
      Validate against a benign macro-free document (should NOT match).
*/

import "hash"

rule Susp_VBA_AutoExec_Downloader
{
    meta:
        author      = "Manea Al-Shabrain"
        description = "VBA macro with an auto-execution entry point plus shell/download behavior"
        mitre       = "T1204.002 / T1566.001"
        scan_target = "olevba-extracted macro source (see header) or legacy OLE document"
    strings:
        // --- auto-execution entry points ---
        $ax1 = "AutoOpen"        ascii nocase
        $ax2 = "Document_Open"   ascii nocase
        $ax3 = "Workbook_Open"   ascii nocase
        $ax4 = "Auto_Open"       ascii nocase
        $ax5 = "Document_Close"  ascii nocase

        // --- execution / download primitives ---
        $s1 = "WScript.Shell"        ascii nocase
        $s2 = ".Run"                 ascii nocase
        $s3 = "Shell("               ascii nocase
        $s4 = "powershell"           ascii nocase
        $s5 = "CreateObject"         ascii nocase
        $s6 = "URLDownloadToFile"    ascii nocase
        $s7 = "MSXML2.XMLHTTP"       ascii nocase
        $s8 = "ADODB.Stream"         ascii nocase
        $s9 = "cmd.exe"              ascii nocase
        $s10= "-enc"                 ascii nocase
        $s11= "Environ("             ascii nocase
    condition:
        any of ($ax*) and 2 of ($s*)
}

rule Office_OLE_With_Macros_Magic
{
    meta:
        author      = "Manea Al-Shabrain"
        description = "Legacy OLE compound document that contains a VBA project stream"
        scan_target = "raw legacy .doc/.xls file"
    strings:
        $ole_magic = { D0 CF 11 E0 A1 B1 1A E1 }   // OLE2 compound file header
        $vba1 = "VBA" ascii nocase
        $vba2 = "_VBA_PROJECT" ascii
        $vba3 = "Macros" ascii nocase
    condition:
        $ole_magic at 0 and any of ($vba*)
}
