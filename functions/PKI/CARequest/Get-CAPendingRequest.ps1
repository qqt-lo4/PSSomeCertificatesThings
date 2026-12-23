function Get-CAPendingRequest {
    <#
    .SYNOPSIS
        Lists the pending (awaiting approval) requests of a Certificate Authority.
    .DESCRIPTION
        Queries the CA database through the CertificateAuthority.View COM object,
        keeping only requests whose disposition is 9 (pending). Read-only.
    .PARAMETER CAConfig
        CA configuration in COMPUTERNAME\CA-NAME form.
    .PARAMETER Template
        Optional template name or OID. The CA stores the template OID for
        version 2+ templates and its name for version 1; both are matched, and
        OIDs are resolved to friendly names on the machine running the query.
    .PARAMETER RequestId
        Optional request identifier to restrict the result to one request.
    .PARAMETER Session
        Optional open PowerShell remoting session used to run the COM query on
        the remote computer. The caller owns the session; it is not closed.
    .EXAMPLE
        Get-CAPendingRequest -CAConfig 'CA01\ExampleCA' -Template 'Gabarit_SQLv2'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $CAConfig,

        [ValidateNotNullOrEmpty()]
        [string] $Template,

        [ValidateRange(1, [int]::MaxValue)]
        [int] $RequestId,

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

            $columns = 'Request.RequestID', 'Request.RequesterName', 'Request.CommonName',
                'Request.SubmittedWhen', 'CertificateTemplate'
            $view.SetResultColumnCount($columns.Count)
            foreach ($column in $columns) {
                $view.SetResultColumn($view.GetColumnIndex($false, $column))
            }

            # CVR_SEEK_EQ = 1, CVR_SORT_NONE = 0, DB_DISP_PENDING = 9.
            $view.SetRestriction($view.GetColumnIndex($false, 'Request.Disposition'), 1, 0, 9)
            if ($Id -gt 0) {
                $view.SetRestriction($view.GetColumnIndex($false, 'Request.RequestID'), 1, 0, $Id)
            }

            $rows = $view.OpenView()
            while ($rows.Next() -ne -1) {
                $fields = $rows.EnumCertViewColumn()
                $values = @()
                try {
                    while ($fields.Next() -ne -1) {
                        $values += , $fields.GetValue(0)
                    }
                }
                finally {
                    & $release $fields
                }

                $templateValue = [string]$values[4]
                $templateName = $templateValue
                if ($templateValue -match '^\d+(?:\.\d+)+$') {
                    try {
                        $friendly = (New-Object System.Security.Cryptography.Oid $templateValue).FriendlyName
                        if ($friendly) { $templateName = $friendly }
                    }
                    catch { }
                }

                [pscustomobject]@{
                    RequestId     = [int]$values[0]
                    RequesterName = [string]$values[1]
                    CommonName    = [string]$values[2]
                    SubmittedWhen = $values[3]
                    TemplateOid   = if ($templateValue -match '^\d+(?:\.\d+)+$') { $templateValue } else { $null }
                    TemplateName  = $templateName
                }
            }
        }
        finally {
            & $release $rows
            & $release $view
        }
    }

    $arguments = @($CAConfig, $(if ($PSBoundParameters.ContainsKey('RequestId')) { $RequestId } else { 0 }))
    try {
        $requests = if ($Session) {
            Invoke-Command -Session $Session -ScriptBlock $operation -ArgumentList $arguments -ErrorAction Stop
        }
        else {
            & $operation @arguments
        }
    }
    catch {
        throw "Could not list pending requests at '$CAConfig': $($_.Exception.Message)"
    }

    foreach ($request in $requests) {
        if ($Template -and
            $request.TemplateName -ne $Template -and
            $request.TemplateOid -ne $Template) {
            continue
        }

        [pscustomobject]@{
            CAConfig      = $CAConfig
            RequestId     = $request.RequestId
            RequesterName = $request.RequesterName
            CommonName    = $request.CommonName
            SubmittedWhen = $request.SubmittedWhen
            TemplateName  = $request.TemplateName
            TemplateOid   = $request.TemplateOid
        }
    }
}
