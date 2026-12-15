function New-Pkcs15ContentInfo {
    <#
    .SYNOPSIS
        Wraps DER-encoded PKCS#15 content in its ContentInfo envelope.
    .DESCRIPTION
        Low-level encoder: the caller supplies the complete DER content sequence.
        This function does not create or validate PKCS#15 objects, encrypt private
        keys, or produce an APC-compatible file by itself.
    .PARAMETER Content
        A complete DER sequence containing the already encoded PKCS#15 content.
    .OUTPUTS
        A byte array containing the DER ContentInfo.
    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    Param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [byte[]]$Content
    )

    $oContent = Read-DerElement -Data $Content -Offset 0
    if ($oContent.Tag -ne 0x30 -or $oContent.End -ne $Content.Length) {
        throw 'Content must be one complete DER sequence.'
    }
    $aOid = [byte[]]@(0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0f, 0x03, 0x01)
    $aIdentifier = New-DerElement -Tag 0x06 -Content $aOid
    $aExplicit = New-DerElement -Tag 0xa0 -Content $Content
    $aSequence = [byte[]]($aIdentifier + $aExplicit)
    return ,(New-DerElement -Tag 0x30 -Content $aSequence)
}