function ConvertFrom-SANExtension {
    <#
    .SYNOPSIS
        Decodes a DER-encoded Subject Alternative Name extension value.
    .DESCRIPTION
        Returns the dNSName entries as strings and every other GeneralName
        (UPN, e-mail, IP, ...) as its raw DER bytes so they can be preserved
        when the extension is re-encoded with ConvertTo-SANExtension -RawEntry.
    .PARAMETER Value
        DER bytes of the GeneralNames SEQUENCE (the extension value).
    .EXAMPLE
        $san = ConvertFrom-SANExtension -Value $bytes
        ConvertTo-SANExtension -DnsName ($san.DnsName + 'alias.example.test') -RawEntry $san.RawEntry
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [byte[]] $Value
    )

    function Read-Header {
        param([byte[]] $Bytes, [int] $Offset)

        if ($Offset + 2 -gt $Bytes.Length) { throw 'Truncated SAN extension.' }
        $tag = $Bytes[$Offset]
        $first = $Bytes[$Offset + 1]
        $headerLength = 2
        if ($first -lt 0x80) {
            $length = [int]$first
        }
        else {
            $count = $first -band 0x7F
            if ($count -lt 1 -or $count -gt 4 -or $Offset + 2 + $count -gt $Bytes.Length) {
                throw 'Invalid length in SAN extension.'
            }
            $length = 0
            for ($i = 0; $i -lt $count; $i++) {
                $length = ($length -shl 8) -bor $Bytes[$Offset + 2 + $i]
            }
            $headerLength += $count
        }

        if ($length -lt 0 -or $Offset + $headerLength + $length -gt $Bytes.Length) {
            throw 'Truncated SAN extension.'
        }

        [pscustomobject]@{ Tag = $tag; HeaderLength = $headerLength; Length = $length }
    }

    $outer = Read-Header -Bytes $Value -Offset 0
    $outerEnd = $outer.HeaderLength + $outer.Length
    # The CA keeps the zero byte added to pack an odd-length value into a BSTR.
    $paddingIsZero = $true
    for ($i = $outerEnd; $i -lt $Value.Length; $i++) {
        if ($Value[$i] -ne 0) { $paddingIsZero = $false }
    }
    if ($outer.Tag -ne 0x30 -or $outerEnd -gt $Value.Length -or
        $Value.Length - $outerEnd -gt 1 -or -not $paddingIsZero) {
        throw 'The value is not a DER GeneralNames SEQUENCE.'
    }

    $dnsNames = New-Object 'System.Collections.Generic.List[string]'
    $rawEntries = New-Object 'System.Collections.Generic.List[byte[]]'
    $position = $outer.HeaderLength
    while ($position -lt $outerEnd) {
        $entry = Read-Header -Bytes $Value -Offset $position
        $total = $entry.HeaderLength + $entry.Length
        if ($entry.Tag -eq 0x82) {
            $dnsNames.Add([System.Text.Encoding]::ASCII.GetString($Value, $position + $entry.HeaderLength, $entry.Length))
        }
        else {
            $raw = New-Object byte[] $total
            [Array]::Copy($Value, $position, $raw, 0, $total)
            $rawEntries.Add($raw)
        }
        $position += $total
    }

    [pscustomobject]@{
        DnsName  = [string[]]$dnsNames.ToArray()
        RawEntry = [byte[][]]$rawEntries.ToArray()
    }
}
