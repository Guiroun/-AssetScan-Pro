<#
.SYNOPSIS
    AssetScan-Pro - Enterprise IT Asset Management (ITAM) Scanner.

.DESCRIPTION
    Collects hardware and operating-system inventory from one or more
    Windows hosts and exports the results to CSV, XLSX and/or
    human-readable TXT reports. Supports local and remote scanning over
    CIM/WSMan.

    Designed to support the CIS Critical Security Controls:
        * Control 1 - Inventory and Control of Enterprise Assets
        * Control 2 - Inventory and Control of Software Assets
    and NIST CSF 2.0 outcomes ID.AM-1 / ID.AM-2.

    Remote collection is performed entirely over WinRM (CIM/WSMan). No
    binaries, scripts or temporary files are ever copied to the target
    machines.

    Output files are named after the asset identifier so they slot
    cleanly into a CMDB / ticketing workflow:

        InventoryScan_AssetNo_<id>_<timestamp>.csv   (single host)
        InventoryScan_AssetNo_<id>_<timestamp>.xlsx  (single host)
        InventoryScan_AssetNo_<id>_<timestamp>.txt   (per host)
        InventoryScan_Batch_<timestamp>.csv          (multi-host batch)
        InventoryScan_Batch_<timestamp>.xlsx         (multi-host batch)

    The asset identifier is resolved in priority order:
        1. -Tag parameter
        2. SMBIOS Asset Tag programmed in the BIOS
        3. Serial number
        4. Hostname

.PARAMETER ComputerName
    One or more target hostnames or IP addresses. If both -ComputerName and
    -InputFile are omitted, the local machine is scanned.

.PARAMETER InputFile
    Path to a UTF-8 text file containing one hostname per line. Empty lines
    and lines starting with '#' are ignored.

.PARAMETER OutputPath
    Directory where report files are written. Defaults to
    '<script-folder>\reports'. The folder is created if missing.
    For an enterprise share, point this at a controlled location such
    as 'C:\Scans\' or '\\fileserver\ITAM\Scans\'.

.PARAMETER Format
    Output format. One of:
        Csv   - slim 6-column CSV (Hostname, Serial_Number, Model, OS,
                CPU_RAM, MAC_Address). Comma-delimited, UTF-8.
        Txt   - per-host human-readable TXT report (same 6 essentials
                plus the resolved Asset_No).
        Xlsx  - Excel workbook with auto-fit column widths and bold header
                row. Requires Microsoft Excel installed on the scanner
                machine; falls back gracefully with a warning if not.
        Both  - Csv + Txt (default).
        All   - Csv + Txt + Xlsx.
    Default: 'Both'.

.PARAMETER Credential
    Optional PSCredential used to authenticate against remote hosts.
    For interactive prompting use:  -Credential (Get-Credential)

.PARAMETER Tag
    Optional asset number / asset tag. When supplied for a single-host
    scan it is embedded in the output file names and the TXT report's
    Asset_No field. Ignored when multiple targets are supplied (batch
    runs use the SMBIOS tag / serial / hostname per row instead).

.PARAMETER TimeoutSeconds
    Per-host CIM operation timeout. Default: 30. Range: 5-600.

.PARAMETER DryRun
    Resolves the list of targets and prints the plan, then exits without
    contacting any host or writing any files. Useful for validating an
    input file before a large run.

.EXAMPLE
    .\AssetScan.ps1
    Scans the local computer and writes a TXT + CSV report named after
    the local asset identifier.

.EXAMPLE
    .\AssetScan.ps1 -Tag 'AST-12345'
    Single-host scan that produces:
        InventoryScan_AssetNo_AST-12345_<timestamp>.csv
        InventoryScan_AssetNo_AST-12345_<timestamp>.txt

.EXAMPLE
    .\AssetScan.ps1 -ComputerName 'PC-01','PC-02' -Format Csv

.EXAMPLE
    .\AssetScan.ps1 -InputFile .\examples\computers.txt -Credential (Get-Credential)

.EXAMPLE
    .\AssetScan.ps1 -InputFile .\hosts.txt -DryRun

.EXAMPLE
    .\AssetScan.ps1 -InputFile .\hosts.txt -Format All
    Produces a batch CSV, per-host TXT files and a batch .xlsx workbook
    with auto-fit columns.

.NOTES
    Project : AssetScan-Pro
    Requires: Windows PowerShell 5.1 or PowerShell 7+
    Remote  : Targets must have WinRM enabled (TCP 5985/5986) and the
              executing account must have permission to read CIM/WMI.
#>

[CmdletBinding()]
param(
    [string[]] $ComputerName,

    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]   $InputFile,

    [string]   $OutputPath,

    [ValidateSet('Csv','Txt','Xlsx','Both','All')]
    [string]   $Format = 'Both',

    [System.Management.Automation.PSCredential]
    [System.Management.Automation.Credential()]
    $Credential = [System.Management.Automation.PSCredential]::Empty,

    [string]   $Tag,

    [ValidateRange(5, 600)]
    [int]      $TimeoutSeconds = 30,

    [switch]   $DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Resolve OutputPath default at runtime so it works under -File invocation
# in older PowerShell versions where $PSScriptRoot is not bound during
# parameter default evaluation.
if (-not $OutputPath) {
    $scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } elseif ($MyInvocation.MyCommand.Path) {
        Split-Path -Parent $MyInvocation.MyCommand.Path
    } else { (Get-Location).Path }
    $OutputPath = Join-Path -Path $scriptRoot -ChildPath 'reports'
}

# Force UTF-8 console output for clean log rendering.
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    chcp 65001 | Out-Null
} catch { }

# ---------------------------------------------------------------------------
# Logging helpers
# ---------------------------------------------------------------------------
function Write-Banner {
    Write-Host ''
    Write-Host '================================================================' -ForegroundColor Cyan
    Write-Host '   AssetScan-Pro  -  Enterprise Hardware Inventory Scanner    ' -ForegroundColor Yellow
    Write-Host '================================================================' -ForegroundColor Cyan
    Write-Host ''
}

function Write-Info  { param([string]$Message) Write-Host "  [INFO] $Message" -ForegroundColor Gray   }
function Write-Ok    { param([string]$Message) Write-Host "  [ OK ] $Message" -ForegroundColor Green  }
function Write-Warn2 { param([string]$Message) Write-Host "  [WARN] $Message" -ForegroundColor Yellow }
function Write-Err   { param([string]$Message) Write-Host "  [FAIL] $Message" -ForegroundColor Red    }

# ---------------------------------------------------------------------------
# Utility functions
# ---------------------------------------------------------------------------
function ConvertTo-SizeGB {
    param([Parameter(Mandatory)] [double]$Bytes)
    if ($Bytes -le 0) { return 0.0 }
    return [math]::Round($Bytes / 1GB, 2)
}

function Format-GB {
    param([Parameter(Mandatory)] [double]$Value)
    return $Value.ToString('0.##', [System.Globalization.CultureInfo]::InvariantCulture)
}

# ---------------------------------------------------------------------------
# Summary-projection helpers
#
# These helpers normalize raw inventory fields into the six essential
# columns used by the CSV / XLSX / TXT outputs:
#     Hostname, Serial_Number, Model, Operating_System, CPU_RAM, MAC_Address.
# Any missing or blank value is rendered as 'N/A'.
# ---------------------------------------------------------------------------
function Format-OrNa {
    param($Value)
    if ($null -eq $Value) { return 'N/A' }
    $s = "$Value".Trim()
    if ([string]::IsNullOrWhiteSpace($s)) { return 'N/A' }
    return $s
}

function Format-VendorModel {
    param([string]$Manufacturer, [string]$Model)
    $m   = if ($Manufacturer) { $Manufacturer.Trim() } else { '' }
    $mod = if ($Model)        { $Model.Trim() }        else { '' }

    # Strip noisy legal suffixes such as 'COMPUTER INC.', 'Inc.', 'Corp.',
    # 'Corporation', 'Co.', 'LLC', 'Ltd.', 'GmbH', 'AG', 'SA'.
    $m = $m -replace '(?i)\s*(COMPUTER\s+INC\.?|INCORPORATED|INC\.?|CORPORATION|CORP\.?|CO\.?|LLC\.?|LTD\.?|GmbH|AG|SA)\s*$', ''
    $m = $m.Trim()

    if (-not $m -and -not $mod) { return $null }
    if (-not $m) { return $mod }
    if (-not $mod) { return $m }

    # Avoid duplications such as 'Dell Inc. Dell OptiPlex 7090' or
    # 'ASUSTeK ASUS TUF Gaming...'. We treat the brand as duplicate when
    # the first words of manufacturer and model share a 3+ character
    # case-insensitive prefix.
    $mFirst   = ($m   -split '\s+')[0]
    $modFirst = ($mod -split '\s+')[0]
    $cmpLen   = [math]::Min([math]::Min($mFirst.Length, $modFirst.Length), 4)
    if ($cmpLen -ge 3 -and
        $mFirst.Substring(0, $cmpLen).Equals($modFirst.Substring(0, $cmpLen),
            [System.StringComparison]::OrdinalIgnoreCase)) {
        return $mod
    }

    return "$m $mod"
}

function Format-RamDisplay {
    param([double]$Bytes)
    if ($Bytes -le 0) { return $null }
    $gb = [math]::Round($Bytes / 1GB, 2)
    $rounded = [math]::Round($gb)
    if ([math]::Abs($gb - $rounded) -lt 0.05) {
        return "$([int]$rounded) GB"
    }
    return "$($gb.ToString('0.#', [System.Globalization.CultureInfo]::InvariantCulture)) GB"
}

function Format-OperatingSystem {
    param([string]$Caption, [string]$Version)
    $c = if ($Caption) { $Caption.Trim() } else { '' }
    $v = if ($Version) { $Version.Trim() } else { '' }
    if (-not $c -and -not $v) { return $null }
    if (-not $v) { return $c }
    if (-not $c) { return $v }
    return "$c ($v)"
}

function Format-CpuRam {
    param([string]$CpuName, [string]$RamDisplay)
    $cpu = if ($CpuName) { ($CpuName -replace '\s+', ' ').Trim() } else { '' }
    $ram = if ($RamDisplay) { $RamDisplay.Trim() } else { '' }
    if (-not $cpu -and -not $ram) { return $null }
    if (-not $cpu) { return $ram }
    if (-not $ram) { return $cpu }
    return "$cpu / $ram"
}

# The canonical, single-source-of-truth column schema for every tabular
# export (CSV, XLSX, TXT). Order and names defined here propagate to all
# downstream writers so the header row and every data row are guaranteed
# to have the same shape.
$Script:AssetColumns = @(
    'Hostname',
    'Serial_Number',
    'Model',
    'OS',
    'CPU_RAM',
    'MAC_Address'
)

function ConvertTo-AssetSummary {
    <#
    .SYNOPSIS
        Projects a rich Inventory record into the strict 6-column
        PSCustomObject used by every export pathway.
    .DESCRIPTION
        The returned object ALWAYS has exactly the properties listed in
        $Script:AssetColumns, in that exact order, and every value is a
        non-null, non-empty string ('N/A' when the source value is
        missing). This contract is what guarantees CSV / XLSX column
        alignment regardless of which host is being scanned.
    #>
    param([Parameter(Mandatory)] [pscustomobject] $Inventory)

    $vendorModel = Format-VendorModel -Manufacturer $Inventory.Manufacturer `
                                      -Model        $Inventory.Model
    $os          = Format-OperatingSystem -Caption $Inventory.OSName `
                                          -Version $Inventory.OSVersion
    $cpuRam      = Format-CpuRam -CpuName    $Inventory.Cpu `
                                 -RamDisplay $Inventory.RamDisplay

    $row = [ordered]@{
        'Hostname'      = Format-OrNa $Inventory.ComputerName
        'Serial_Number' = Format-OrNa $Inventory.SerialNumber
        'Model'         = Format-OrNa $vendorModel
        'OS'            = Format-OrNa $os
        'CPU_RAM'       = Format-OrNa $cpuRam
        'MAC_Address'   = Format-OrNa $Inventory.MacAddress
    }

    # Defensive cross-check: schema must always equal the canonical column
    # list. This is what prevents CSV column shifting across hosts.
    foreach ($col in $Script:AssetColumns) {
        if (-not $row.Contains($col)) { $row[$col] = 'N/A' }
    }

    return [pscustomobject]$row
}

function Resolve-Targets {
    param(
        [string[]] $ComputerName,
        [string]   $InputFile
    )

    $targets = New-Object System.Collections.Generic.List[string]

    if ($InputFile) {
        Get-Content -LiteralPath $InputFile -ErrorAction Stop |
            ForEach-Object { $_.Trim() } |
            Where-Object   { $_ -and -not $_.StartsWith('#') } |
            ForEach-Object { [void]$targets.Add($_) }
    }

    if ($ComputerName) {
        foreach ($name in $ComputerName) {
            $clean = $name.Trim()
            if ($clean) { [void]$targets.Add($clean) }
        }
    }

    if ($targets.Count -eq 0) {
        [void]$targets.Add($env:COMPUTERNAME)
    }

    return $targets | Select-Object -Unique
}

function Test-IsLocalTarget {
    param([string]$Name)
    if (-not $Name) { return $true }
    return $Name -in @('.', 'localhost', '127.0.0.1', '::1', $env:COMPUTERNAME)
}

# ---------------------------------------------------------------------------
# Core inventory collector
# ---------------------------------------------------------------------------
function Invoke-CimSafe {
    <#
    .SYNOPSIS
        Wraps Get-CimInstance with a per-class try/catch so a single
        denied permission, locked WMI provider or unsupported class never
        aborts the entire host scan. Returns $null on failure and
        appends a short note to the calling scope's $script:partialErrors
        list when one is in scope.
    .DESCRIPTION
        Real-world endpoints frequently have at least one CIM class that
        misbehaves: Win32_SystemEnclosure on virtual machines, locked
        WMI repositories, hardware-counter classes that require local
        admin, etc. By isolating each call we collect every available
        field and degrade gracefully instead of aborting after the first
        broken provider.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]    $ClassName,
        [Parameter(Mandatory)] [hashtable] $CimArgs,
        [string] $Filter
    )

    try {
        $callArgs = @{} + $CimArgs
        $callArgs['ClassName'] = $ClassName
        if ($Filter) { $callArgs['Filter'] = $Filter }
        return Get-CimInstance @callArgs
    }
    catch {
        Write-Verbose ("CIM class '{0}' unavailable: {1}" -f $ClassName, $_.Exception.Message)
        return $null
    }
}

function Get-AssetInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $ComputerName,
        [System.Management.Automation.PSCredential] $Credential,
        [int] $TimeoutSeconds = 30,
        [string] $Tag
    )

    $isLocal  = Test-IsLocalTarget -Name $ComputerName
    $session  = $null
    $startTs  = Get-Date
    $result   = [ordered]@{
        Timestamp           = $startTs.ToString('yyyy-MM-dd HH:mm:ss')
        ComputerName        = $ComputerName
        Tag                 = $Tag
        Status              = 'OK'
        ErrorMessage        = ''
        Manufacturer        = ''
        Model               = ''
        SerialNumber        = ''
        AssetTag            = ''
        Domain              = ''
        LoggedOnUser        = ''
        OSName              = ''
        OSVersion           = ''
        OSArchitecture      = ''
        OSInstallDate       = ''
        LastBootUpTime      = ''
        Cpu                 = ''
        CpuCores            = 0
        CpuLogicalProcessors= 0
        TotalRamGB          = 0
        RamDisplay          = ''
        MemoryModules       = ''
        Disks               = ''
        Volumes             = ''
        IPv4Address         = ''
        MacAddress          = ''
        ScannedFrom         = $env:COMPUTERNAME
    }

    # Stage 1: establish a CIM session (the one operation that legitimately
    # justifies failing the whole host - if we can't talk to it at all,
    # there is nothing left to do).
    try {
        $cimArgs = @{ ErrorAction = 'Stop'; OperationTimeoutSec = $TimeoutSeconds }

        if (-not $isLocal) {
            $sessionParams = @{
                ComputerName        = $ComputerName
                OperationTimeoutSec = $TimeoutSeconds
                ErrorAction         = 'Stop'
            }
            if ($Credential -and $Credential.UserName) {
                $sessionParams['Credential'] = $Credential
            }
            $session = New-CimSession @sessionParams
            $cimArgs['CimSession'] = $session
        }
    }
    catch {
        $result.Status       = 'FAIL'
        $result.ErrorMessage = "Unable to reach host: $($_.Exception.Message)"
        return [pscustomobject]$result
    }

    # Stage 2: collect each WMI class independently. A failure in any
    # single class is logged via -Verbose and leaves the corresponding
    # output field as 'N/A' downstream, instead of aborting the host.
    try {
        $cs    = Invoke-CimSafe -ClassName 'Win32_ComputerSystem'              -CimArgs $cimArgs
        $bios  = Invoke-CimSafe -ClassName 'Win32_BIOS'                        -CimArgs $cimArgs
        $sysEn = Invoke-CimSafe -ClassName 'Win32_SystemEnclosure'             -CimArgs $cimArgs
        $os    = Invoke-CimSafe -ClassName 'Win32_OperatingSystem'             -CimArgs $cimArgs
        $cpus  = @(Invoke-CimSafe -ClassName 'Win32_Processor'                 -CimArgs $cimArgs)
        $mem   = @(Invoke-CimSafe -ClassName 'Win32_PhysicalMemory'            -CimArgs $cimArgs)
        $disks = @(Invoke-CimSafe -ClassName 'Win32_DiskDrive'                 -CimArgs $cimArgs)
        $vols  = @(Invoke-CimSafe -ClassName 'Win32_LogicalDisk'               -CimArgs $cimArgs |
                    Where-Object { $_ -and $_.DriveType -eq 3 })
        $nics  = @(Invoke-CimSafe -ClassName 'Win32_NetworkAdapterConfiguration' -CimArgs $cimArgs |
                    Where-Object { $_ -and $_.IPEnabled -eq $true })

        # Strip out the all-null artifacts that Invoke-CimSafe injects when a
        # class fails (so collections like $cpus stay clean for downstream
        # measurement / iteration).
        $cpus  = @($cpus  | Where-Object { $_ })
        $mem   = @($mem   | Where-Object { $_ })
        $disks = @($disks | Where-Object { $_ })

        # --- System / chassis ------------------------------------------------
        try {
            if ($cs) {
                $result.Manufacturer = ($cs.Manufacturer  | Out-String).Trim()
                $result.Model        = ($cs.Model         | Out-String).Trim()
                $result.Domain       = ($cs.Domain        | Out-String).Trim()
                $result.LoggedOnUser = ($cs.UserName      | Out-String).Trim()
            }
        } catch { Write-Verbose "Win32_ComputerSystem fields unavailable: $($_.Exception.Message)" }

        try {
            if ($bios) { $result.SerialNumber = ($bios.SerialNumber | Out-String).Trim() }
        } catch { Write-Verbose "Win32_BIOS fields unavailable: $($_.Exception.Message)" }

        try {
            if ($sysEn -and $sysEn.SMBIOSAssetTag) {
                $result.AssetTag = ($sysEn.SMBIOSAssetTag | Out-String).Trim()
            }
        } catch { Write-Verbose "Win32_SystemEnclosure fields unavailable: $($_.Exception.Message)" }

        # --- Operating system ------------------------------------------------
        try {
            if ($os) {
                $result.OSName         = ($os.Caption        | Out-String).Trim()
                $result.OSVersion      = ($os.Version        | Out-String).Trim()
                $result.OSArchitecture = ($os.OSArchitecture | Out-String).Trim()
                if ($os.InstallDate)    { $result.OSInstallDate  = $os.InstallDate.ToString('yyyy-MM-dd HH:mm:ss') }
                if ($os.LastBootUpTime) { $result.LastBootUpTime = $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm:ss') }
            }
        } catch { Write-Verbose "Win32_OperatingSystem fields unavailable: $($_.Exception.Message)" }

        # --- CPU -------------------------------------------------------------
        try {
            if ($cpus.Count -gt 0) {
                $result.Cpu = (($cpus | Select-Object -First 1).Name | Out-String).Trim()
                $result.CpuCores             = ($cpus | Measure-Object -Property NumberOfCores            -Sum).Sum
                $result.CpuLogicalProcessors = ($cpus | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
            }
        } catch { Write-Verbose "Win32_Processor fields unavailable: $($_.Exception.Message)" }

        # --- Memory ----------------------------------------------------------
        # Prefer the sum of physical DIMM capacity (true installed RAM,
        # e.g. 16 GB) over Win32_ComputerSystem.TotalPhysicalMemory which
        # reports the OS-visible figure after hardware reservations.
        try {
            $physicalRamBytes = 0.0
            if ($mem.Count -gt 0) {
                $physicalRamBytes = [double](($mem | Measure-Object -Property Capacity -Sum).Sum)
            }
            $osRamBytes = if ($cs -and $cs.TotalPhysicalMemory) { [double]$cs.TotalPhysicalMemory } else { 0.0 }
            $ramBytes   = if ($physicalRamBytes -gt 0) { $physicalRamBytes } else { $osRamBytes }

            $result.TotalRamGB = ConvertTo-SizeGB -Bytes $ramBytes
            $result.RamDisplay = Format-RamDisplay -Bytes $ramBytes

            if ($mem.Count -gt 0) {
                $result.MemoryModules = ($mem | ForEach-Object {
                    $sizeGB = Format-GB -Value (ConvertTo-SizeGB -Bytes ([double]$_.Capacity))
                    $speed  = if ($_.Speed) { "$($_.Speed) MHz" } else { 'unknown speed' }
                    $mfg    = if ($_.Manufacturer) { $_.Manufacturer.Trim() } else { 'Unknown' }
                    "$sizeGB GB $speed ($mfg)"
                }) -join '; '
            }
        } catch { Write-Verbose "Memory fields unavailable: $($_.Exception.Message)" }

        # --- Disks -----------------------------------------------------------
        try {
            if ($disks.Count -gt 0) {
                $result.Disks = ($disks | ForEach-Object {
                    $model  = if ($_.Model) { $_.Model.Trim() } else { 'Unknown' }
                    $sizeGB = Format-GB -Value (ConvertTo-SizeGB -Bytes ([double]$_.Size))
                    "$model ($sizeGB GB)"
                }) -join '; '
            }
        } catch { Write-Verbose "Win32_DiskDrive fields unavailable: $($_.Exception.Message)" }

        try {
            if ($vols -and $vols.Count -gt 0) {
                $result.Volumes = ($vols | ForEach-Object {
                    $free  = Format-GB -Value (ConvertTo-SizeGB -Bytes ([double]$_.FreeSpace))
                    $total = Format-GB -Value (ConvertTo-SizeGB -Bytes ([double]$_.Size))
                    "$($_.DeviceID) $free/$total GB free"
                }) -join '; '
            }
        } catch { Write-Verbose "Win32_LogicalDisk fields unavailable: $($_.Exception.Message)" }

        # --- Network ---------------------------------------------------------
        try {
            if ($nics -and $nics.Count -gt 0) {
                $primary = $nics | Select-Object -First 1
                if ($primary.IPAddress) {
                    $result.IPv4Address = ($primary.IPAddress |
                        Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' }) -join ', '
                }
                if ($primary.MACAddress) {
                    $result.MacAddress = ($primary.MACAddress -replace '-', ':').ToUpper()
                }
            }
        } catch { Write-Verbose "Network fields unavailable: $($_.Exception.Message)" }
    }
    catch {
        # Last-resort safety net: an unexpected error inside the
        # field-projection block is recorded but does not crash the run.
        $result.Status       = 'PARTIAL'
        $result.ErrorMessage = "Partial inventory: $($_.Exception.Message)"
    }
    finally {
        if ($session) {
            try { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue } catch { }
        }
    }

    return [pscustomobject]$result
}

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------
function Format-AsTextReport {
    param(
        [Parameter(Mandatory)] [pscustomobject] $Inventory,
        [Parameter(Mandatory)] [pscustomobject] $Summary
    )

    $sep = '----------------------------------------------------------------'
    $sb  = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('================================================================')
    [void]$sb.AppendLine('   AssetScan-Pro  -  Hardware Inventory Report                  ')
    [void]$sb.AppendLine('================================================================')
    [void]$sb.AppendLine("Generated      : $($Inventory.Timestamp)")
    [void]$sb.AppendLine("Scanned From   : $($Inventory.ScannedFrom)")
    [void]$sb.AppendLine("Status         : $($Inventory.Status)")
    if ($Inventory.ErrorMessage) {
        [void]$sb.AppendLine("Error          : $($Inventory.ErrorMessage)")
    }
    [void]$sb.AppendLine($sep)
    [void]$sb.AppendLine("Asset_No      : $(Format-OrNa $Inventory.Tag)")
    [void]$sb.AppendLine("Hostname      : $($Summary.'Hostname')")
    [void]$sb.AppendLine("Serial_Number : $($Summary.'Serial_Number')")
    [void]$sb.AppendLine("Model         : $($Summary.'Model')")
    [void]$sb.AppendLine("OS            : $($Summary.'OS')")
    [void]$sb.AppendLine("CPU_RAM       : $($Summary.'CPU_RAM')")
    [void]$sb.AppendLine("MAC_Address   : $($Summary.'MAC_Address')")
    [void]$sb.AppendLine('================================================================')
    return $sb.ToString()
}

function Get-AssetIdentifier {
    <#
    .SYNOPSIS
        Resolves the best available asset identifier to embed in an
        output file name, in priority order:
            1. -Tag parameter (operator-provided asset number)
            2. SMBIOS Asset Tag burned into the chassis (BIOS)
            3. Serial number
            4. Hostname
            5. Literal 'UNKNOWN'
        Common BIOS placeholders ("No Asset Tag", "Default string",
        "To be filled by O.E.M.", etc.) are rejected so they never
        leak into file names. The result is always sanitized for
        filesystem safety, with whitespace collapsed to underscores.
    #>
    param([Parameter(Mandatory)] [pscustomobject] $Inventory)

    # Regex of well-known empty / placeholder values returned by various
    # BIOS vendors when the field has not been programmed.
    $placeholderPattern = '^(?i)(' +
        'n/?a|' +
        'none|' +
        'null|' +
        'unknown|' +
        'no\s+asset\s+(tag|information)|' +
        'asset[-_\s]*tag|' +
        'system\s+(serial\s+number|product\s+name)|' +
        'chassis\s+serial\s+number|' +
        'to\s*be\s*filled.*|' +
        'default\s*string|' +
        'not\s+(specified|available|applicable)|' +
        'oem|' +
        '0+|' +
        '-+' +
        ')$'

    $candidates = @(
        $Inventory.Tag,
        $Inventory.AssetTag,
        $Inventory.SerialNumber,
        $Inventory.ComputerName
    )

    foreach ($candidate in $candidates) {
        if ($null -ne $candidate) {
            $value = "$candidate".Trim()
            if ($value -and $value -notmatch $placeholderPattern) {
                # Collapse internal whitespace runs to single underscore,
                # then strip filesystem-illegal characters.
                $compact = ($value -replace '\s+', '_')
                return Get-SafeFileName -Name $compact
            }
        }
    }

    return 'UNKNOWN'
}

function Get-SafeFileName {
    param([Parameter(Mandatory)] [string] $Name)
    $invalid = [System.IO.Path]::GetInvalidFileNameChars() + @('\','/',':','*','?','"','<','>','|')
    $clean   = $Name
    foreach ($c in $invalid) { $clean = $clean.Replace($c, '_') }
    return $clean.Trim('_').Trim()
}

function Export-AssetSummaryToExcel {
    <#
    .SYNOPSIS
        Writes the slim asset summary to an .xlsx file using Excel COM
        automation, with a bold header row and auto-fit column widths.
        Returns $true on success, $false if Excel is not available.

    .DESCRIPTION
        Internally builds a single rectangular [object[,]] grid (header
        row + N data rows) and assigns it to the destination Range in
        ONE COM call. This is the canonical Excel COM pattern and is
        what eliminates cell-by-cell mis-indexing or column-shift bugs:
        every row is guaranteed to have the same number of columns
        because the array's second dimension is fixed at construction
        time. NumberFormat is forced to '@' (text) BEFORE writing so
        Excel cannot type-guess any value (e.g. coerce '0123' to 123).
    #>
    param(
        [Parameter(Mandatory)] [pscustomobject[]] $Summary,
        [Parameter(Mandatory)] [string]           $Path
    )

    $excel = $null
    try {
        $excel = New-Object -ComObject Excel.Application -ErrorAction Stop
    }
    catch {
        Write-Warn2 "Microsoft Excel is not installed; skipping XLSX export."
        return $false
    }

    $book = $null
    try {
        $excel.Visible       = $false
        $excel.DisplayAlerts = $false

        $book  = $excel.Workbooks.Add()
        $sheet = $book.Worksheets.Item(1)
        $sheet.Name = 'Inventory'

        $headers  = [string[]] $Script:AssetColumns
        [int] $colCount = $headers.Length
        [int] $rowCount = $Summary.Count
        [int] $totalRows = $rowCount + 1

        # Build a fixed-shape $totalRows x $colCount grid where row 0 is
        # the header row and rows 1..N are the data rows. Using
        # [System.Array]::CreateInstance produces a SAFEARRAY-friendly
        # 2D Object array that Excel COM marshals reliably under
        # PowerShell 5.1 (the older 'New-Object object[,]' form can
        # confuse the COM marshaller in some environments). Because the
        # dimensions are declared up-front, no row can ever be ragged.
        $grid = [System.Array]::CreateInstance([object], $totalRows, $colCount)

        for ($c = 0; $c -lt $colCount; $c++) {
            $grid.SetValue([string]$headers[$c], 0, $c)
        }
        for ($r = 0; $r -lt $rowCount; $r++) {
            $row = $Summary[$r]
            for ($c = 0; $c -lt $colCount; $c++) {
                $name = $headers[$c]
                $prop = $row.PSObject.Properties[$name]
                $val  = if ($prop) { $prop.Value } else { $null }
                if ($null -eq $val -or [string]::IsNullOrWhiteSpace("$val")) {
                    $grid.SetValue('N/A', ($r + 1), $c)
                } else {
                    $grid.SetValue([string]$val, ($r + 1), $c)
                }
            }
        }

        # Resolve the exact destination range and lock cells to text
        # BEFORE writing values, so Excel performs no type guessing
        # (e.g. coercing a serial number like '0123' into the integer 123).
        $range = $sheet.Range(
            $sheet.Cells.Item(1, 1),
            $sheet.Cells.Item($totalRows, $colCount)
        )
        $range.NumberFormat = '@'

        # Single atomic write for the whole grid.
        $range.Value2 = $grid

        # Header row formatting.
        $headerRange = $sheet.Range(
            $sheet.Cells.Item(1, 1),
            $sheet.Cells.Item(1, $colCount)
        )
        $headerRange.Font.Bold      = $true
        $headerRange.Interior.Color = 14540253   # light grey
        $headerRange.HorizontalAlignment = -4108 # xlCenter

        # Auto-fit column widths to content (header + data).
        [void]$range.EntireColumn.AutoFit()

        # Save as native xlsx (file format 51 = xlOpenXMLWorkbook).
        $book.SaveAs($Path, 51)
        return $true
    }
    catch {
        Write-Err "XLSX export failed: $($_.Exception.Message)"
        return $false
    }
    finally {
        if ($book) {
            try { $book.Close($false) } catch { }
        }
        if ($excel) {
            try { $excel.Quit() } catch { }
            try { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($excel) } catch { }
        }
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
    }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
Write-Banner

$targets = @(Resolve-Targets -ComputerName $ComputerName -InputFile $InputFile)
Write-Info ("Targets resolved: {0}" -f $targets.Count)
foreach ($t in $targets) { Write-Info "  - $t" }

if ($DryRun) {
    Write-Host ''
    Write-Warn2 'DRY RUN enabled. No hosts will be contacted and no files will be written.'
    Write-Host  ''
    Write-Info  ("Output path would be : {0}" -f $OutputPath)
    Write-Info  ("Output format would be: {0}" -f $Format)
    if ($Credential -and $Credential.UserName) {
        Write-Info ("Credential user     : {0}" -f $Credential.UserName)
    }
    Write-Host ''
    return
}

if (-not (Test-Path -LiteralPath $OutputPath)) {
    try {
        New-Item -Path $OutputPath -ItemType Directory -Force | Out-Null
        Write-Ok "Created output folder: $OutputPath"
    }
    catch {
        Write-Err "Could not create output folder '$OutputPath': $($_.Exception.Message)"
        return
    }
}

$timeStamp = Get-Date -Format 'yyyy-MM-dd_HHmmss'
$summaries = New-Object System.Collections.Generic.List[pscustomobject]
$okCount   = 0
$failCount = 0

$wantCsv  = $Format -in @('Csv','Both','All')
$wantTxt  = $Format -in @('Txt','Both','All')
$wantXlsx = $Format -in @('Xlsx','All')

# Output naming strategy:
#   * Per-host TXT files always include the asset identifier:
#         InventoryScan_AssetNo_<id>_<timestamp>.txt
#   * Single-host CSV / XLSX exports are also named by asset identifier:
#         InventoryScan_AssetNo_<id>_<timestamp>.csv / .xlsx
#   * Multi-host (batch) CSV / XLSX exports use a single batch file:
#         InventoryScan_Batch_<timestamp>.csv / .xlsx
#
# Each run produces uniquely timestamped artifacts, so there is no need
# to reset an existing file - historical scans accumulate naturally.
$isBatch    = $targets.Count -gt 1
$batchCsv   = Join-Path -Path $OutputPath -ChildPath ("InventoryScan_Batch_{0}.csv"  -f $timeStamp)
$batchXlsx  = Join-Path -Path $OutputPath -ChildPath ("InventoryScan_Batch_{0}.xlsx" -f $timeStamp)
$singleCsv  = $null
$singleXlsx = $null

foreach ($target in $targets) {
    $targetTag = if ($targets.Count -eq 1 -and $Tag) { $Tag } else { '' }

    Write-Host ''
    Write-Info "Scanning '$target' ..."

    $inv = Get-AssetInventory -ComputerName $target `
                              -Credential   $Credential `
                              -TimeoutSeconds $TimeoutSeconds `
                              -Tag          $targetTag

    $summary    = ConvertTo-AssetSummary -Inventory $inv
    $summaries.Add($summary)
    $assetId    = Get-AssetIdentifier   -Inventory $inv
    $assetStem  = "InventoryScan_AssetNo_{0}_{1}" -f $assetId, $timeStamp

    if ($inv.Status -eq 'OK') {
        $okCount++
        Write-Ok ("'{0}' scanned successfully ({1})" -f $target, $summary.'Model')
    }
    else {
        $failCount++
        Write-Err ("'{0}' could not be scanned: {1}" -f $target, $inv.ErrorMessage)
    }

    # Pre-compute the per-target single-host paths. We always know them
    # by this point (regardless of which formats the user requested), so
    # downstream writers and the XLSX-missing fallback can pick them up
    # without re-deriving the asset identifier.
    if (-not $isBatch) {
        $singleCsv  = Join-Path -Path $OutputPath -ChildPath ("{0}.csv"  -f $assetStem)
        $singleXlsx = Join-Path -Path $OutputPath -ChildPath ("{0}.xlsx" -f $assetStem)
    }

    # Stream this host's row to CSV immediately. In single-host mode we
    # name the CSV by asset identifier; in batch mode we append to the
    # shared batch CSV. Because every $summary object shares the
    # canonical $Script:AssetColumns schema (same names, same order),
    # PowerShell's -Append cannot misalign columns across hosts.
    if ($wantCsv) {
        $csvTarget = if ($isBatch) { $batchCsv } else { $singleCsv }

        try {
            $summary |
                Select-Object -Property $Script:AssetColumns |
                Export-Csv -LiteralPath $csvTarget `
                           -NoTypeInformation `
                           -Encoding UTF8 `
                           -Append `
                           -Force `
                           -Delimiter ','
        }
        catch {
            Write-Err "Failed to append CSV row for '$target': $($_.Exception.Message)"
        }
    }

    if ($wantTxt) {
        $txtPath = Join-Path -Path $OutputPath -ChildPath ("{0}.txt" -f $assetStem)
        try {
            Format-AsTextReport -Inventory $inv -Summary $summary |
                Out-File -FilePath $txtPath -Encoding UTF8 -Force
            Write-Info "TXT report written: $txtPath"
        }
        catch {
            Write-Err "Failed to write TXT report for '$target': $($_.Exception.Message)"
        }
    }

}

if ($wantCsv) {
    $finalCsv = if ($isBatch) { $batchCsv } else { $singleCsv }
    if ($finalCsv -and (Test-Path -LiteralPath $finalCsv)) {
        Write-Host ''
        Write-Ok "CSV report written: $finalCsv"
    }
}

if ($wantXlsx) {
    if ($summaries.Count -eq 0) {
        Write-Warn2 "No data to export to XLSX."
    }
    else {
        $xlsxTarget = if ($isBatch) { $batchXlsx } else { $singleXlsx }
        $ok = Export-AssetSummaryToExcel -Summary $summaries.ToArray() -Path $xlsxTarget
        if ($ok) {
            Write-Ok "XLSX report written: $xlsxTarget"
        }
        elseif (-not $wantCsv) {
            # User asked only for Xlsx and Excel was missing - guarantee
            # they still get something usable by streaming a CSV now.
            $fallbackCsv = if ($isBatch) { $batchCsv } else { $singleCsv }
            foreach ($s in $summaries) {
                try {
                    $s |
                        Select-Object -Property $Script:AssetColumns |
                        Export-Csv -LiteralPath $fallbackCsv `
                                   -NoTypeInformation `
                                   -Encoding UTF8 `
                                   -Append `
                                   -Force `
                                   -Delimiter ','
                }
                catch {
                    Write-Err "Failed to write fallback CSV row: $($_.Exception.Message)"
                }
            }
            Write-Warn2 "Wrote CSV fallback at: $fallbackCsv"
        }
    }
}

Write-Host ''
Write-Host '================================================================' -ForegroundColor Cyan
Write-Host ("   Scan complete:  {0} succeeded, {1} failed, {2} total" -f $okCount, $failCount, $targets.Count) -ForegroundColor Yellow
Write-Host '================================================================' -ForegroundColor Cyan
Write-Host ''
