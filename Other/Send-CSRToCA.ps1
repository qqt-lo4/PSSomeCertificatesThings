function Send-CSRToCA {
    <#
    .SYNOPSIS
        Submits a Certificate Signing Request to a Certificate Authority

    .DESCRIPTION
        Sends a CSR file to a Windows Certificate Authority using certreq -Submit.
        Optionally specifies a certificate template and retrieves the Request ID.
        Supports remote execution via PSSession.

    .PARAMETER Session
        PSSession to execute the command remotely.

    .PARAMETER CSRPath
        Path to the CSR file to submit.

    .PARAMETER OutputCerPath
        Output path for the certificate file (if immediately issued).

    .PARAMETER PKIServer
        Name of the PKI server hosting the CA.

    .PARAMETER CAName
        Name of the Certificate Authority.

    .PARAMETER TemplateName
        Certificate template name to use for the request.

    .PARAMETER DontRemoveCSR
        If specified, the CSR file will not be deleted after submission.

    .OUTPUTS
        [PSCustomObject]. Object with Success (boolean), RequestID (int), ExitCode (int), and Output (string array) properties.

    .EXAMPLE
        Send-CSRToCA -CSRPath "C:\Temp\cert.req" -PKIServer "PKI-Server" -CAName "CompanyCA"

    .EXAMPLE
        Send-CSRToCA -CSRPath "C:\Temp\cert.req" -PKIServer "PKI-Server" -CAName "CompanyCA" -TemplateName "WebServer" -OutputCerPath "C:\Certs\cert.cer"

    .EXAMPLE
        $session = New-PSSession -ComputerName "CA-Server"
        Send-CSRToCA -Session $session -CSRPath "request.csr" -PKIServer "PKI-Server" -CAName "RootCA" -DontRemoveCSR

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.0
    #>
    [CmdletBinding()]
    Param(
        [System.Management.Automation.Runspaces.PSSession]$Session,
        [Parameter(Mandatory)]
        [string]$CSRPath,
        [string]$OutputCerPath,
        [Parameter(Mandatory)]
        [string]$PKIServer,
        [Parameter(Mandatory)]
        [string]$CAName,
        [string]$TemplateName,
        [switch]$DontRemoveCSR
    )

    function Add-Quote {
        Param(
            [string]$Text
        )
        $result = if ($Text.Contains(" ")) { "`"$Text`"" } else { $Text }
        return $result
    }

    if ($ComputerName -or $Session) {
        return Invoke-ThisFunctionRemotely -ThisFunctionName $MyInvocation.InvocationName -ThisFunctionParameters $PSBoundParameters
    } else {
        $aCertReqArgs = @("-Submit")
        $aCertReqArgs += "-q"
        $aCertReqArgs += "-v"
        if ($TemplateName) {
            $aCertReqArgs += "-attrib"
            $aCertReqArgs += ("CertificateTemplate:" + $TemplateName)
        }
        $aCertReqArgs += "-config"
        $aCertReqArgs += (Add-Quote ($(hostname) + "\" + $CAName))
        $aCertReqArgs +=  (Add-Quote $CSRPath)
        if ($OutputCerPath) {
            $aCertReqArgs += (Add-Quote $OutputCerPath)
        }
        Write-Verbose ("certreq " + ($aCertReqArgs -join " "))
        $output = $(certreq $aCertReqArgs)
        $certreqSuccess = ($LastExitCode -eq 0)
        $iExitCode = $LastExitCode
        $iRequestID = -1
        $iRequestID = foreach($item in $output) {
            if ($item -match "^RequestId: ?([0-9]+).*$") {
                [int]$Matches.1 
            }
        }
        $hResult = [ordered]@{
            Success = $certreqSuccess
            RequestID = $iRequestID
            ExitCode = $iExitCode
            Output = $output
        }
        if (-not $DontRemoveCSR) {
            Remove-Item -Path $CSRPath
        }
        return New-Object -TypeName psobject -Property $hResult
    }
}