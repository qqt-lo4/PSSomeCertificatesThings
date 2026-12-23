function Approve-CARequest {
    <#
    .SYNOPSIS
        Resubmits a pending request to the CA policy module.
    .DESCRIPTION
        This function does not decide whether a request is safe to approve.
        The caller must validate the request first and invoke this function
        explicitly. Supports ShouldProcess for interactive confirmation/WhatIf.
    .PARAMETER CAConfig
        CA configuration in COMPUTERNAME\CA-NAME form.
    .PARAMETER RequestId
        Numeric request identifier.
    .PARAMETER Session
        Optional open PowerShell remoting session used to invoke AD CS COM on
        the remote computer. The caller owns the session; it is not closed.
    .EXAMPLE
        Approve-CARequest -CAConfig 'CA01\ExampleCA' -RequestId 42 -Confirm
    .EXAMPLE
        Approve-CARequest -CAConfig 'CA01\ExampleCA' -RequestId 42 -Session $session -Confirm
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $CAConfig,

        [Parameter(Mandatory = $true)]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $RequestId,

        [Parameter()]
        [System.Management.Automation.Runspaces.PSSession] $Session
    )

    if ($CAConfig -notmatch '^[^\\]+\\[^\\]+$') {
        throw "CAConfig must use COMPUTERNAME\CA-NAME format."
    }

    if ($Session -and $Session.State -ne 'Opened') {
        throw "The supplied PowerShell session is not open (state: $($Session.State))."
    }

    if (-not $PSCmdlet.ShouldProcess("$CAConfig request $RequestId", 'Resubmit request to the CA policy module')) {
        return [pscustomobject]@{
            RequestId  = $RequestId
            Disposition = $null
            Success    = $false
            Error      = 'Resubmission was not performed.'
        }
    }

    $operation = {
        param(
            [string] $Configuration,
            [int] $Id
        )

        $admin = $null
        try {
            $admin = New-Object -ComObject CertificateAuthority.Admin
            [int] $admin.ResubmitRequest($Configuration, $Id)
        }
        finally {
            if ($null -ne $admin -and [Runtime.InteropServices.Marshal]::IsComObject($admin)) {
                [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($admin)
            }
        }
    }

    try {
        if ($Session) {
            $disposition = [int](Invoke-Command -Session $Session -ScriptBlock $operation `
                -ArgumentList @($CAConfig, $RequestId) -ErrorAction Stop)
        }
        else {
            $disposition = [int](& $operation $CAConfig $RequestId)
        }
    }
    catch {
        return [pscustomobject]@{
            RequestId   = $RequestId
            Disposition = $null
            Success     = $false
            Error       = $_.Exception.Message
        }
    }
    $success = $disposition -in @(3, 4, 5)
    $errorMessage = $null
    if (-not $success) {
        $errorMessage = "The CA returned disposition $disposition (not issued or under submission)."
    }

    [pscustomobject]@{
        RequestId   = $RequestId
        Disposition = $disposition
        Success     = $success
        Error       = $errorMessage
    }
}
