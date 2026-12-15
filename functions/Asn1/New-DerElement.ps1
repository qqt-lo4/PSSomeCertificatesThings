function New-DerElement {
    <#
    .SYNOPSIS
        Encodes a single-octet ASN.1 tag and its contents using DER.
    .PARAMETER Tag
        Encoded single-octet ASN.1 tag, including class and constructed flags.
    .PARAMETER Content
        Encoded content bytes, without tag or length.
    .OUTPUTS
        A byte array containing the DER element.
    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    Param(
        [Parameter(Mandatory)]
        [byte]$Tag,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [byte[]]$Content
    )

    if (($Tag -band 0x1f) -eq 0x1f) { throw 'Multi-octet ASN.1 tags are not supported.' }
    $iLength = $Content.Length
    $aLength = [byte[]]@()
    if ($iLength -lt 128) {
        $aLength = [byte[]]@($iLength)
    } else {
        $iRemaining = $iLength
        while ($iRemaining -gt 0) {
            $aLength = [byte[]]@([byte]($iRemaining -band 0xff)) + $aLength
            $iRemaining = $iRemaining -shr 8
        }
        $aLength = [byte[]]@([byte](0x80 -bor $aLength.Length)) + $aLength
    }
    $aResult = New-Object byte[] (1 + $aLength.Length + $iLength)
    $aResult[0] = $Tag
    [Array]::Copy($aLength, 0, $aResult, 1, $aLength.Length)
    [Array]::Copy($Content, 0, $aResult, (1 + $aLength.Length), $iLength)
    return ,$aResult
}