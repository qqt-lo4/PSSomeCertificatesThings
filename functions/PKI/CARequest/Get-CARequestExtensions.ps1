function Get-CARequestExtensions {
    <#
    .SYNOPSIS
        Reads the extensions currently stored for a Certificate Services request.
    .DESCRIPTION
        Queries the CA extension table through CertificateAuthority.View. The
        result reflects what the policy module and Set-CARequestExtension stored
        for the request. Read-only.
    .PARAMETER CAConfig
        CA configuration in COMPUTERNAME\CA-NAME form.
    .PARAMETER RequestId
        Numeric request identifier.
    .PARAMETER Oid
        Optional extension OID filter.
    .PARAMETER Session
        Optional open PowerShell remoting session used to run the COM query on
        the remote computer. The caller owns the session; it is not closed.
    .EXAMPLE
        Get-CARequestExtensions -CAConfig 'CA01\ExampleCA' -RequestId 42 -Oid '2.5.29.17'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $CAConfig,

        [Parameter(Mandatory = $true)]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $RequestId,

        [ValidatePattern('^\d+(?:\.\d+)+$')]
        [string] $Oid,

        [System.Management.Automation.Runspaces.PSSession] $Session
    )

    if ($CAConfig -notmatch '^[^\\]+\\[^\\]+$') {
        throw "CAConfig must use COMPUTERNAME\CA-NAME format."
    }

    if ($Session -and $Session.State -ne 'Opened') {
        throw "The supplied PowerShell session is not open (state: $($Session.State))."
    }

    $operation = {
        param([string] $Configuration, [int] $Id)

        $release = {
            param($Object)
            if ($null -ne $Object -and [Runtime.InteropServices.Marshal]::IsComObject($Object)) {
                [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($Object)
            }
        }

        $view = $null
        $rows = $null
        try {
            $view = New-Object -ComObject CertificateAuthority.View
            $view.OpenConnection($Configuration)
            # CVRC_TABLE_EXTENSIONS = 0x3000.
            $view.SetTable(0x3000)

            $columns = 'ExtensionName', 'ExtensionFlags', 'ExtensionRawValue'
            $view.SetResultColumnCount($columns.Count)
            foreach ($column in $columns) {
                $view.SetResultColumn($view.GetColumnIndex($false, $column))
            }

            # CVR_SEEK_EQ = 1, CVR_SORT_NONE = 0.
            $view.SetRestriction($view.GetColumnIndex($false, 'ExtensionRequestId'), 1, 0, $Id)

            $rows = $view.OpenView()
            while ($rows.Next() -ne -1) {
                $fields = $rows.EnumCertViewColumn()
                $values = @()
                try {
                    while ($fields.Next() -ne -1) {
                        # Flag 1 = CV_OUT_BASE64 (no header) for the binary column.
                        $values += , $fields.GetValue(1)
                    }
                }
                finally {
                    & $release $fields
                }

                [pscustomobject]@{
                    Oid      = [string]$values[0]
                    Flags    = [int]$values[1]
                    RawValue = [string]$values[2]
                }
            }
        }
        finally {
            & $release $rows
            & $release $view
        }
    }

    try {
        $extensions = if ($Session) {
            Invoke-Command -Session $Session -ScriptBlock $operation -ArgumentList @($CAConfig, $RequestId) -ErrorAction Stop
        }
        else {
            & $operation $CAConfig $RequestId
        }
    }
    catch {
        throw "Could not read extensions of request $RequestId at '$CAConfig': $($_.Exception.Message)"
    }

    foreach ($extension in $extensions) {
        if ($Oid -and $extension.Oid -ne $Oid) {
            continue
        }

        $base64 = ($extension.RawValue -replace '-----[^-]+-----', '') -replace '\s', ''
        [pscustomobject]@{
            CAConfig  = $CAConfig
            RequestId = $RequestId
            Oid       = $extension.Oid
            Flags     = $extension.Flags
            Critical  = [bool]($extension.Flags -band 1)
            Value     = if ($base64) { [Convert]::FromBase64String($base64) } else { [byte[]]@() }
        }
    }
}
