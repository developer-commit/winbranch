$ErrorActionPreference = 'Stop'

$currentVersion = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem
$packages = @(
    Get-WindowsPackage -Online |
        Where-Object {
            $_.PackageName -match '(?i)KB5027397|22631|23H2|Enablement'
        } |
        Select-Object PackageName, PackageState, ReleaseType, InstallTime
)
$editionOutput = @(
    & dism.exe /Online /Get-CurrentEdition /English 2>&1 |
        ForEach-Object { $_.ToString() }
)
$editionExitCode = $LASTEXITCODE
if ($editionExitCode -ne 0) {
    throw "DISM Get-CurrentEdition failed with exit code $editionExitCode"
}

$build = [int]$currentVersion.CurrentBuildNumber
$displayVersion = [string]$currentVersion.DisplayVersion
$releaseConsensus = if ($build -eq 22631 -and $displayVersion -eq '23H2') {
    'WINDOWS_11_23H2'
} elseif ($build -eq 22621 -and $displayVersion -eq '22H2') {
    'WINDOWS_11_22H2'
} else {
    'INCONSISTENT_OR_OTHER_RELEASE'
}

[pscustomobject]@{
    release_consensus = $releaseConsensus
    registry = [pscustomobject]@{
        product_name = [string]$currentVersion.ProductName
        display_version = $displayVersion
        release_id = [string]$currentVersion.ReleaseId
        edition_id = [string]$currentVersion.EditionID
        composition_edition_id = [string]$currentVersion.CompositionEditionID
        current_build = [string]$currentVersion.CurrentBuild
        current_build_number = [string]$currentVersion.CurrentBuildNumber
        ubr = [int]$currentVersion.UBR
        build_branch = [string]$currentVersion.BuildBranch
        build_lab_ex = [string]$currentVersion.BuildLabEx
        installation_type = [string]$currentVersion.InstallationType
    }
    cim = [pscustomobject]@{
        caption = [string]$operatingSystem.Caption
        version = [string]$operatingSystem.Version
        build_number = [string]$operatingSystem.BuildNumber
        architecture = [string]$operatingSystem.OSArchitecture
        computer_name = [string]$operatingSystem.CSName
        last_boot_up_time = $operatingSystem.LastBootUpTime.ToUniversalTime().ToString('o')
    }
    enablement_evidence = [pscustomobject]@{
        kb5027397_or_22631_package_count = $packages.Count
        packages = $packages
    }
    dism = [pscustomobject]@{
        get_current_edition_exit_code = $editionExitCode
        get_current_edition_output = $editionOutput
    }
} | ConvertTo-Json -Compress -Depth 7
