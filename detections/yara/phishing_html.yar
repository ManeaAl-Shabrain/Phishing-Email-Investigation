/*
    phishing_html.yar
    Author : Manea Al-Shabrain
    Date   : 2026-07-21
    Purpose: Detect (a) credential-harvest phishing-kit pages and (b) HTML-smuggling droppers,
             both delivered as email attachments or landing pages (T1566.002 / T1204.001).

    SCAN:  yara detections/yara/phishing_html.yar  ./samples/
    Validate against a benign login page you trust (should NOT match) to prove low FP.
*/

rule Phishing_Kit_Credential_Harvest_HTML
{
    meta:
        author      = "Manea Al-Shabrain"
        description = "HTML page with a password form that exfiltrates off-domain + brand spoof / obfuscation"
        mitre       = "T1566.002"
    strings:
        $html = "<html"                 ascii nocase
        $form = "<form"                 ascii nocase
        $pw   = "type=\"password\""     ascii nocase
        $pw2  = "type='password'"       ascii nocase

        // off-domain / handler exfiltration
        $x1 = "XMLHttpRequest"          ascii nocase
        $x2 = "fetch("                  ascii nocase
        $x3 = "navigator.sendBeacon"    ascii nocase
        $x4 = ".php"                    ascii nocase

        // obfuscation frequently seen in kits
        $o1 = "atob("                   ascii nocase
        $o2 = "eval("                   ascii nocase
        $o3 = "unescape("               ascii nocase
        $o4 = "fromCharCode"            ascii nocase

        // brand-impersonation markers
        $b1 = "Sign in to your account" ascii nocase
        $b2 = "Office365"               ascii nocase
        $b3 = "Microsoft account"       ascii nocase
        $b4 = "Enter password"          ascii nocase
    condition:
        $html and $form and ($pw or $pw2) and
        1 of ($x*) and
        (1 of ($o*) or 1 of ($b*))
}

rule HTML_Smuggling_Blob_AutoDownload
{
    meta:
        author      = "Manea Al-Shabrain"
        description = "HTML that reconstructs a file from an embedded base64 blob and auto-triggers a download"
        mitre       = "T1566.001 / T1027.006"
    strings:
        $blob   = "new Blob("               ascii nocase
        $save1  = "msSaveOrOpenBlob"         ascii nocase
        $save2  = "createObjectURL"          ascii nocase
        $dl1    = "download="                ascii nocase
        $dl2    = ".click()"                 ascii nocase
        $b64    = "base64,"                  ascii nocase
        $atob   = "atob("                    ascii nocase
        $mime1  = "application/octet-stream" ascii nocase
        $mime2  = "application/x-msdownload" ascii nocase
    condition:
        ($blob or $b64 or $atob) and
        (1 of ($save*)) and
        (1 of ($dl*)) and
        (1 of ($mime*) or $atob)
}
