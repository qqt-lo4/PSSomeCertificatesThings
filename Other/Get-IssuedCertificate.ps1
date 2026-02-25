function Get-IssuedCertificate {
    <#
    .SYNOPSIS
        Retrieves an issued certificate from a Certificate Authority

    .DESCRIPTION
        Fetches an issued certificate and its certificate chain from a Windows Certificate Authority
        using certreq -retrieve. Supports remote execution via PSSession and automatically copies
        certificate files from remote server to local paths.

    .PARAMETER Session
        PSSession to execute the command remotely.

    .PARAMETER RequestID
        The Request ID of the issued certificate on the CA.

    .PARAMETER CAName
        Name of the Certificate Authority.

    .PARAMETER CertOut
        Output path for the certificate file.

    .PARAMETER CertChainOut
        Output path for the certificate chain file.

    .PARAMETER PKIWorkFolder
        Working folder on the remote server for temporary certificate files.

    .OUTPUTS
        [PSCustomObject]. Object with Success (boolean), ExitCode (int), Output (string array), and optionally Cert and CertChain (file paths) properties.

    .EXAMPLE
        Get-IssuedCertificate -RequestID "123" -CAName "CompanyCA" -CertOut "C:\Certs\cert.cer" -CertChainOut "C:\Certs\chain.p7b" -PKIWorkFolder "C:\Temp"

    .EXAMPLE
        $session = New-PSSession -ComputerName "CA-Server"
        Get-IssuedCertificate -Session $session -RequestID "456" -CAName "RootCA" -CertOut "cert.cer" -CertChainOut "chain.p7b" -PKIWorkFolder "C:\Temp"

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [System.Management.Automation.Runspaces.PSSession]$Session,
        [string]$RequestID,
        [string]$CAName,
        [string]$CertOut,
        [string]$CertChainOut,
        [string]$PKIWorkFolder
    )

    function Add-Quote {
        Param(
            [string]$Text
        )
        $result = if ($Text.Contains(" ")) { "`"$Text`"" } else { $Text }
        return $result
    }

    function Remove-RemoteFile {
        Param(
            [Parameter(Mandatory)]
            [string]$Path,
            [Parameter(Mandatory)]
            [System.Management.Automation.Runspaces.PSSession]$Session
        )
        Invoke-Command -ScriptBlock { Remove-Item $args[0] } -Session $Session -ArgumentList $Path
    }

    if ($Session) {
        $oResult = Invoke-ThisFunctionRemotely -ThisFunctionName $MyInvocation.InvocationName -ThisFunctionParameters $PSBoundParameters
        if ($oResult.Success) {
            Copy-Item -Path ($PKIWorkFolder + "\" + (Split-path $CertOut -Leaf)) -Destination $CertOut -FromSession $Session
            Copy-Item -Path ($PKIWorkFolder + "\" + (Split-path $CertChainOut -Leaf)) -Destination $CertChainOut -FromSession $Session
            Remove-RemoteFile -Session $Session -Path ($PKIWorkFolder + "\" + (Split-path $CertChainOut -Leaf))
            Remove-RemoteFile -Session $Session -Path ($PKIWorkFolder + "\" + (Split-path $CertOut -Leaf))
            $oResult | Add-Member -NotePropertyName "Cert" -NotePropertyValue $CertOut
            $oResult | Add-Member -NotePropertyName "CertChain" -NotePropertyValue $CertChainOut
        }
        return $oResult
    } else {
        $aCertReqArgs = @("-retrieve")
        $aCertReqArgs += "-q"
        $aCertReqArgs += "-v"
        $aCertReqArgs += "-f"
        $aCertReqArgs += "-config"
        $aCertReqArgs += (Add-Quote ($(hostname) + "\" + $CAName))
        $aCertReqArgs += $RequestID
        $aCertReqArgs +=  (Add-Quote ($PKIWorkFolder + "\" + (Split-path $CertOut -Leaf)))
        $aCertReqArgs +=  (Add-Quote ($PKIWorkFolder + "\" + (Split-path $CertChainOut -Leaf)))
        Write-Verbose ("certreq " + ($aCertReqArgs -join " "))
        $output = $(certreq $aCertReqArgs)
        $certreqSuccess = ($LastExitCode -eq 0)
        $iExitCode = $LastExitCode
        $hResult = [ordered]@{
            Success = $certreqSuccess
            ExitCode = $iExitCode
            Output = $output
        }
        return New-Object -TypeName psobject -Property $hResult
    }
}