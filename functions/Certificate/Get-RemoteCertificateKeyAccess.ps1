function Get-RemoteCertificateKeyAccess {
    <#
    .SYNOPSIS
        Lists remote machine certificates and accounts with private-key Read access.
    .PARAMETER PublishedTemplatesOnly
        Keeps certificates whose template matches one published by an enterprise CA.
        The AD catalog is queried on the caller, not through the remote session.
        Template membership alone does not verify the certificate issuer or signature.
    .PARAMETER TemplateFilter
        Regular expression matching published template names or display names.
        Specifying it also enables the published-template filter.
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory)]
        [System.Management.Automation.Runspaces.PSSession]$Session,
        [switch]$PublishedTemplatesOnly,
        [string]$TemplateFilter
    )
    $bFilterTemplates = $PublishedTemplatesOnly -or [bool]$TemplateFilter
    $aTemplateNames = @()
    $aTemplateOids = @()
    if ($bFilterTemplates) {
        if ($TemplateFilter) { $null = [regex]::new($TemplateFilter) }
        $aPublishedNames = @(Get-CAEnrollmentServices -ErrorAction Stop | ForEach-Object { $_.certificateTemplates } | Select-Object -Unique)
        $aTemplates = @(Get-CertificateTemplates -ErrorAction Stop | Where-Object {
            $_.Name -in $aPublishedNames -and
            (-not $TemplateFilter -or $_.Name -match $TemplateFilter -or $_.displayName -match $TemplateFilter)
        })
        $aTemplateNames = @($aTemplates | ForEach-Object { $_.Name; $_.displayName } | Where-Object { $_ } | Select-Object -Unique)
        $aTemplateOids = @($aTemplates | ForEach-Object { $_.'msPKI-Cert-Template-OID' } | Where-Object { $_ } | Select-Object -Unique)
        if ($aTemplates.Count -eq 0) { Write-Verbose 'No published certificate template matched the filter.'; return }
    }
    $sTemplateFunction = (Get-Command Get-CertificateTemplate -ErrorAction Stop).Definition
    Invoke-Command -Session $Session -ArgumentList $bFilterTemplates, ($aTemplateNames -join "`n"), ($aTemplateOids -join "`n"), $sTemplateFunction -ScriptBlock {
        param($FilterTemplates, $TemplateNamesText, $TemplateOidsText, $TemplateFunction)
        Set-Item -Path Function:Get-CertificateTemplate -Value ([scriptblock]::Create($TemplateFunction))
        $aNames = @($TemplateNamesText -split "`n")
        $aOids = @($TemplateOidsText -split "`n")
        foreach ($oCertificate in (Get-ChildItem Cert:\LocalMachine\My | Where-Object HasPrivateKey)) {
            $oKey = $null
            try {
                if ($FilterTemplates) {
                    $oTemplate = Get-CertificateTemplate -Certificate $oCertificate
                    if (-not $oTemplate -or -not (($oTemplate.Name -and $oTemplate.Name -in $aNames) -or ($oTemplate.OID -and $oTemplate.OID -in $aOids))) { continue }
                }
                $oKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($oCertificate)
                if (-not $oKey) { $oKey = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($oCertificate) }
                $sKeyName = if ($oKey.PSObject.Properties['Key']) { $oKey.Key.UniqueName } elseif ($oKey.PSObject.Properties['CspKeyContainerInfo']) { $oKey.CspKeyContainerInfo.UniqueKeyContainerName }
                if (-not $sKeyName) { continue }
                $sKeyFile = $null
                foreach ($sDirectory in 'Microsoft\Crypto\Keys', 'Microsoft\Crypto\RSA\MachineKeys', 'Microsoft\Crypto\SystemKeys') {
                    $sCandidate = Join-Path $env:ProgramData "$sDirectory\$sKeyName"
                    if (Test-Path -LiteralPath $sCandidate -PathType Leaf) { $sKeyFile = $sCandidate; break }
                }
                if (-not $sKeyFile) { continue }
                $oAcl = Get-Acl -LiteralPath $sKeyFile -ErrorAction Stop
                $aRules = @($oAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
                $aAccounts = @(foreach ($oRule in $aRules) {
                    if ($oRule.AccessControlType -ne 'Allow' -or
                        ($oRule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::Read) -ne [System.Security.AccessControl.FileSystemRights]::Read) { continue }
                    $oSid = $oRule.IdentityReference
                    if ($oSid.Value -in @('S-1-5-18', 'S-1-5-32-544')) { continue }
                    if ($aRules | Where-Object { $_.IdentityReference -eq $oSid -and $_.AccessControlType -eq 'Deny' -and ($_.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::Read) }) { continue }
                    try { $oSid.Translate([System.Security.Principal.NTAccount]).Value } catch { Write-Verbose "Unresolved key identity $($oSid.Value)" }
                })
                $aAccounts = @($aAccounts | Select-Object -Unique)
                [PSCustomObject]@{ Subject = $oCertificate.Subject; Thumbprint = $oCertificate.Thumbprint; NotAfter = $oCertificate.NotAfter; Accounts = $aAccounts }
            } catch {
                Write-Warning "Could not read key access for $($oCertificate.Thumbprint): $_"
            } finally {
                if ($oKey) { $oKey.Dispose() }
                $oCertificate.Dispose()
            }
        }
    }
}