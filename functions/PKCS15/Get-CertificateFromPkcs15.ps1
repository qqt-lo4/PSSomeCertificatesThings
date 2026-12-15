function Get-CertificateFromPkcs15 {
    <#
    .SYNOPSIS
        Reads directly embedded X.509 certificates from a PKCS#15 file.
    .DESCRIPTION
        Supports DER ContentInfo files with directly embedded X.509 certificate objects.
        Private keys are not decrypted or imported.
        Referenced or encrypted certificate objects are not supported.
    .PARAMETER Path
        Path to a PKCS#15 file.
    .PARAMETER Data
        Bytes of a PKCS#15 file.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    Param(
        [Parameter(Mandatory, ParameterSetName = 'Path')]
        [string]$Path,
        [Parameter(Mandatory, ParameterSetName = 'Data')]
        [ValidateNotNullOrEmpty()]
        [byte[]]$Data
    )

    if ($PSCmdlet.ParameterSetName -eq 'Path') {
        $sPath = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
        $Data = [IO.File]::ReadAllBytes($sPath)
    }
    if ($Data.Length -lt 2) { throw 'Invalid PKCS#15 file: content is empty or truncated.' }

    $oOuter = Read-DerElement -Data $Data -Offset 0
    if ($oOuter.Tag -ne 0x30 -or $oOuter.End -ne $Data.Length) { throw 'Invalid PKCS#15 ContentInfo.' }
    $aOuter = @(Get-DerChildren -Data $Data -Parent $oOuter)
    if ($aOuter.Count -ne 2 -or $aOuter[0].Tag -ne 0x06 -or $aOuter[1].Tag -ne 0xa0 -or
        (ConvertFrom-DerObjectIdentifier -Data $Data -Element $aOuter[0]) -ne '1.2.840.113549.1.15.3.1') {
        throw 'Unsupported PKCS#15 content type.'
    }
    $aWrapped = @(Get-DerChildren -Data $Data -Parent $aOuter[1])
    if ($aWrapped.Count -ne 1 -or $aWrapped[0].Tag -ne 0x30) { throw 'Invalid PKCS#15 content.' }
    $aContent = @(Get-DerChildren -Data $Data -Parent $aWrapped[0])
    if ($aContent.Count -lt 2 -or $aContent[0].Tag -ne 0x02 -or $aContent[1].Tag -ne 0x30) { throw 'Unsupported PKCS#15 content structure.' }

    $aResult = [System.Collections.Generic.List[System.Security.Cryptography.X509Certificates.X509Certificate2]]::new()
    try {
        foreach ($oGroup in @(Get-DerChildren -Data $Data -Parent $aContent[1] | Where-Object { $_.Tag -eq 0xa4 })) {
            foreach ($oDirectory in @(Get-DerChildren -Data $Data -Parent $oGroup | Where-Object { $_.Tag -eq 0xa0 })) {
                foreach ($oObject in @(Get-DerChildren -Data $Data -Parent $oDirectory | Where-Object { $_.Tag -eq 0x30 })) {
                    $aFields = @(Get-DerChildren -Data $Data -Parent $oObject)
                    foreach ($oValue in @($aFields | Where-Object { $_.Tag -eq 0xa1 })) {
                        $aType = @(Get-DerChildren -Data $Data -Parent $oValue)
                        if ($aType.Count -ne 1 -or $aType[0].Tag -ne 0x30) { continue }
                        foreach ($oDirect in @(Get-DerChildren -Data $Data -Parent $aType[0] | Where-Object { $_.Tag -eq 0xa0 })) {
                            $aCertificates = @(Get-DerChildren -Data $Data -Parent $oDirect)
                            if ($aCertificates.Count -ne 1 -or $aCertificates[0].Tag -ne 0x30) { continue }
                            $oCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,[byte[]]$aCertificates[0].Encoded)
                            if (@($aResult | Where-Object Thumbprint -eq $oCert.Thumbprint).Count -gt 0) { $oCert.Dispose() } else { $aResult.Add($oCert) }
                        }
                    }
                }
            }
        }
        if ($aResult.Count -eq 0) { throw 'No directly embedded X.509 certificate found in the PKCS#15 file; key-only, encrypted or referenced objects are not supported.' }
    } catch {
        foreach ($oCert in $aResult) { $oCert.Dispose() }
        throw
    }
    foreach ($oCert in $aResult) { $oCert }
}