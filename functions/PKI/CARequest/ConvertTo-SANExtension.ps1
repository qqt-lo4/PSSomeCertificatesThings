function ConvertTo-SANExtension {
    <#
    .SYNOPSIS
        Encodes DNS names as an X.509 Subject Alternative Name extension value.
    .DESCRIPTION
        Returns the DER-encoded GeneralNames sequence containing dNSName entries.
        The returned bytes are the extension value, not an X.509 Extension wrapper.
    .PARAMETER DnsName
        One or more DNS names to encode.
    .PARAMETER RawEntry
        Already DER-encoded GeneralName entries (for example from
        ConvertFrom-SANExtension) appended unchanged after the DNS names.
    .EXAMPLE
        ConvertTo-SANExtension -DnsName @('sql01.example.test', 'sql.example.test')
    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param(
        [Parameter(ValueFromPipeline = $true)]
        [string[]] $DnsName,

        [byte[][]] $RawEntry
    )

    begin {
        $names = New-Object 'System.Collections.Generic.List[string]'
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $idn = New-Object System.Globalization.IdnMapping
    }

    process {
        foreach ($candidate in $DnsName) {
            if ([string]::IsNullOrWhiteSpace($candidate)) {
                throw 'DNS names cannot be empty or whitespace.'
            }

            $name = $candidate.Trim()
            if ($name.EndsWith('.')) {
                $name = $name.Substring(0, $name.Length - 1)
            }

            if ([string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 253) {
                throw "Invalid DNS name '$candidate'."
            }

            $asciiLabels = New-Object 'System.Collections.Generic.List[string]'
            foreach ($label in $name.Split('.')) {
                try {
                    $asciiLabel = $idn.GetAscii($label).ToLowerInvariant()
                }
                catch {
                    throw "Invalid DNS label '$label' in '$candidate'."
                }

                if ($asciiLabel.Length -gt 63 -or
                    $asciiLabel -notmatch '^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$') {
                    throw "Invalid DNS label '$label' in '$candidate'."
                }

                $asciiLabels.Add($asciiLabel)
            }

            $normalizedName = [string]::Join('.', $asciiLabels.ToArray())
            if ($normalizedName.Length -gt 253) {
                throw "DNS name '$candidate' exceeds 253 ASCII characters."
            }

            if ($seen.Add($normalizedName)) {
                $names.Add($normalizedName)
            }
        }
    }

    end {
        if ($names.Count -eq 0 -and -not $RawEntry) {
            throw 'At least one DNS name is required.'
        }

        $generalNamesContent = New-Object 'System.Collections.Generic.List[byte]'
        foreach ($name in $names) {
            $nameBytes = [System.Text.Encoding]::ASCII.GetBytes($name)
            $generalNamesContent.Add([byte]0x82)

            $length = $nameBytes.Length
            if ($length -lt 128) {
                $generalNamesContent.Add([byte]$length)
            }
            else {
                $lengthBytes = New-Object 'System.Collections.Generic.List[byte]'
                while ($length -gt 0) {
                    $lengthBytes.Insert(0, [byte]($length -band 0xFF))
                    $length = $length -shr 8
                }

                $generalNamesContent.Add([byte](0x80 -bor $lengthBytes.Count))
                foreach ($lengthByte in $lengthBytes) {
                    $generalNamesContent.Add($lengthByte)
                }
            }

            foreach ($byte in $nameBytes) {
                $generalNamesContent.Add($byte)
            }
        }

        foreach ($entry in $RawEntry) {
            $generalNamesContent.AddRange([byte[]]$entry)
        }

        $content = $generalNamesContent.ToArray()
        $encoded = New-Object 'System.Collections.Generic.List[byte]'
        $encoded.Add([byte]0x30)
        $contentLength = $content.Length
        if ($contentLength -lt 128) {
            $encoded.Add([byte]$contentLength)
        }
        else {
            $lengthBytes = New-Object 'System.Collections.Generic.List[byte]'
            while ($contentLength -gt 0) {
                $lengthBytes.Insert(0, [byte]($contentLength -band 0xFF))
                $contentLength = $contentLength -shr 8
            }

            $encoded.Add([byte](0x80 -bor $lengthBytes.Count))
            foreach ($lengthByte in $lengthBytes) {
                $encoded.Add($lengthByte)
            }
        }

        foreach ($byte in $content) {
            $encoded.Add($byte)
        }

        return ,$encoded.ToArray()
    }
}
