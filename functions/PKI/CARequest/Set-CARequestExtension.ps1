function Set-CARequestExtension {
    <#
    .SYNOPSIS
        Sets a binary extension on a pending Certificate Services request.
    .DESCRIPTION
        Uses ICertAdmin::SetCertificateExtension with PROPTYPE_BINARY. The request
        must still be pending; the CA rejects changes to requests in other states.
    .PARAMETER CAConfig
        CA configuration in COMPUTERNAME\CA-NAME form.
    .PARAMETER RequestId
        Numeric request identifier.
    .PARAMETER Oid
        Dotted-decimal extension OID.
    .PARAMETER Value
        DER-encoded extension value bytes. The bytes are packed into the BSTR
        representation expected by ICertAdmin for PROPTYPE_BINARY.
    .PARAMETER Flags
        Extension flags; zero means non-critical and enabled.
    .PARAMETER Session
        Optional open PowerShell remoting session used to invoke AD CS COM on
        the remote computer. The caller owns the session; it is not closed.
    .EXAMPLE
        Set-CARequestExtension -CAConfig 'CA01\ExampleCA' -RequestId 42 -Oid '2.5.29.17' -Value $san
    .EXAMPLE
        Set-CARequestExtension -CAConfig 'CA01\ExampleCA' -RequestId 42 -Oid '2.5.29.17' -Value $san -Session $session
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $CAConfig,

        [Parameter(Mandatory = $true)]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $RequestId,

        [Parameter(Mandatory = $true)]
        [ValidatePattern('^\d+(?:\.\d+)+$')]
        [ValidateLength(3, 31)]
        [string] $Oid,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [byte[]] $Value,

        [ValidateRange(0, [int]::MaxValue)]
        [int] $Flags = 0,

        [Parameter()]
        [System.Management.Automation.Runspaces.PSSession] $Session
    )

    if ($CAConfig -notmatch '^[^\\]+\\[^\\]+$') {
        throw "CAConfig must use COMPUTERNAME\CA-NAME format."
    }

    if ($Session -and $Session.State -ne 'Opened') {
        throw "The supplied PowerShell session is not open (state: $($Session.State))."
    }

    if ($PSCmdlet.ShouldProcess("$CAConfig request $RequestId", "Set extension $Oid")) {
        $operation = {
            param(
                [string] $Configuration,
                [int] $Id,
                [string] $ExtensionOid,
                [int] $ExtensionFlags,
                [string] $BinaryValue
            )

            $admin = $null
            try {
                $admin = New-Object -ComObject CertificateAuthority.Admin
                # PROPTYPE_BINARY = 3; ICertAdmin expects binary data packed in a BSTR.
                $admin.SetCertificateExtension($Configuration, $Id, $ExtensionOid, 3, $ExtensionFlags, $BinaryValue)
            }
            finally {
                if ($null -ne $admin -and [Runtime.InteropServices.Marshal]::IsComObject($admin)) {
                    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($admin)
                }
            }
        }

        $binaryValue = ConvertTo-DERString -bytes $Value
        $operationArguments = @($CAConfig, $RequestId, $Oid, $Flags, $binaryValue)
        try {
            if ($Session) {
                Invoke-Command -Session $Session -ScriptBlock $operation -ArgumentList $operationArguments -ErrorAction Stop | Out-Null
            }
            else {
                & $operation @operationArguments
            }
        }
        catch {
            throw "Could not set extension $Oid on pending request $RequestId at '$CAConfig': $($_.Exception.Message)"
        }

        [pscustomobject]@{
            CAConfig  = $CAConfig
            RequestId = $RequestId
            Oid       = $Oid
            Updated   = $true
        }
    }
}
