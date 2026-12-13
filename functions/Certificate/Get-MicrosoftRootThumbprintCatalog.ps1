function Get-MicrosoftRootThumbprintCatalog {
    <#
    .SYNOPSIS
        Returns thumbprints from Microsoft's public root catalog, using a JSON cache.

    .DESCRIPTION
        Generates the Microsoft root certificate SST with Windows certutil when the
        cache is missing, invalid, expired or -Refresh is specified. The SST is
        converted to a JSON cache so later calls only read and validate thumbprints.

    .PARAMETER CachePath
        JSON cache path. Defaults to LocalAppData\Certificate_Management.

    .PARAMETER CacheMaxAgeDays
        Maximum cache age in days. Default: 365.

    .PARAMETER Refresh
        Regenerates the SST and JSON cache even when a valid cache exists.

    .OUTPUTS
        PSCustomObject with Thumbprints, CachePath, GeneratedAtUtc and RefreshWarning.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    Param(
        [string]$CachePath = (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Certificate_Management\MicrosoftRootThumbprints.json'),

        [ValidateRange(1, 3650)]
        [int]$CacheMaxAgeDays = 365,

        [switch]$Refresh
    )

    $oCachedCatalog = $null
    $bCacheValid = $false
    $sCacheWarning = $null
    $oGeneratedAtUtc = [DateTime]::MinValue
    $aThumbprints = @()

    if (Test-Path -LiteralPath $CachePath -PathType Leaf) {
        try {
            $oCachedCatalog = Get-Content -LiteralPath $CachePath -Raw | ConvertFrom-Json -ErrorAction Stop
            $aThumbprints = @($oCachedCatalog.Thumbprints | ForEach-Object { ([string]$_).ToUpperInvariant() })
            if ($oCachedCatalog.SchemaVersion -ne 1 -or $aThumbprints.Count -eq 0 -or
                @($aThumbprints | Where-Object { $_ -notmatch '^[0-9A-F]{40}$' }).Count -gt 0 -or
                -not [DateTime]::TryParse([string]$oCachedCatalog.GeneratedAtUtc, [ref]$oGeneratedAtUtc)) {
                throw 'The JSON cache has an unsupported or invalid structure.'
            }
            $bCacheValid = $true
        } catch {
            $sCacheWarning = "The cached Microsoft root thumbprints are invalid and will be regenerated: $($_.Exception.Message)"
            $oCachedCatalog = $null
            $aThumbprints = @()
            $oGeneratedAtUtc = [DateTime]::MinValue
        }
    }

    $bCacheExpired = -not $bCacheValid -or $oGeneratedAtUtc.ToUniversalTime().AddDays($CacheMaxAgeDays) -le [DateTime]::UtcNow
    if ($Refresh -or $bCacheExpired) {
        $sCacheDirectory = Split-Path -Parent $CachePath
        if (-not (Test-Path -LiteralPath $sCacheDirectory -PathType Container)) {
            New-Item -Path $sCacheDirectory -ItemType Directory -Force | Out-Null
        }

        $sTemporarySstPath = "$CachePath.$([Guid]::NewGuid().ToString('N')).tmp.sst"
        $sTemporaryJsonPath = "$CachePath.$([Guid]::NewGuid().ToString('N')).tmp.json"
        $oDownloadedCertificates = $null
        try {
            $oCertUtil = Get-Command certutil.exe -ErrorAction Stop
            $aCertUtilOutput = & $oCertUtil.Source -generateSSTFromWU $sTemporarySstPath 2>&1
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $sTemporarySstPath -PathType Leaf)) {
                throw "certutil could not generate the Microsoft root catalog: $($aCertUtilOutput -join ' ')"
            }

            $oDownloadedCertificates = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
            $oDownloadedCertificates.Import($sTemporarySstPath)
            $aNewThumbprints = @($oDownloadedCertificates | ForEach-Object { $_.Thumbprint.ToUpperInvariant() } | Sort-Object -Unique)
            if ($aNewThumbprints.Count -eq 0) { throw 'The downloaded Microsoft root catalog is empty.' }

            $oNewCatalog = [ordered]@{
                SchemaVersion = 1
                Source = 'Microsoft Trusted Root Program via Windows Update'
                GeneratedAtUtc = [DateTime]::UtcNow.ToString('o')
                Thumbprints = [string[]]$aNewThumbprints
            }
            $sJson = ConvertTo-Json -InputObject $oNewCatalog -Depth 4
            [System.IO.File]::WriteAllText($sTemporaryJsonPath, $sJson, [System.Text.Encoding]::UTF8)
            Move-Item -LiteralPath $sTemporaryJsonPath -Destination $CachePath -Force

            $oCachedCatalog = [pscustomobject]$oNewCatalog
            $aThumbprints = $aNewThumbprints
            $oGeneratedAtUtc = [DateTime]::Parse($oNewCatalog.GeneratedAtUtc).ToUniversalTime()
            $bCacheValid = $true
            $sCacheWarning = $null
        } catch {
            if (-not $bCacheValid) { throw }
            $sCacheWarning = "Catalog refresh failed; using cached thumbprints: $($_.Exception.Message)"
        } finally {
            if ($oDownloadedCertificates) {
                foreach ($oDownloadedCertificate in $oDownloadedCertificates) { $oDownloadedCertificate.Dispose() }
            }
            foreach ($sTemporaryPath in @($sTemporarySstPath, $sTemporaryJsonPath)) {
                if (Test-Path -LiteralPath $sTemporaryPath -PathType Leaf) {
                    Remove-Item -LiteralPath $sTemporaryPath -Force
                }
            }
        }
    }

    [pscustomobject]@{
        Thumbprints = [string[]]$aThumbprints
        CachePath = $CachePath
        GeneratedAtUtc = $oGeneratedAtUtc.ToUniversalTime().ToString('o')
        RefreshWarning = $sCacheWarning
    }
}