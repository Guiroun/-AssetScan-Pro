# AssetScan-Pro - Enterprise IT Asset Management (ITAM) Scanner

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE?logo=powershell&logoColor=white)](https://learn.microsoft.com/powershell/)
[![Platform](https://img.shields.io/badge/platform-Windows-0078D6?logo=windows&logoColor=white)](#requirements)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![NIST CSF](https://img.shields.io/badge/NIST%20CSF-ID.AM--1%20%7C%20ID.AM--2-blueviolet)](#why-asset-visibility-matters)
[![CIS Controls](https://img.shields.io/badge/CIS%20Controls-1%20%26%202-orange)](#why-asset-visibility-matters)
[![Status](https://img.shields.io/badge/status-production%20ready-brightgreen)]()

> An agentless PowerShell scanner that produces clean, audit-ready
> hardware and operating-system inventories from Windows endpoints -
> locally or remotely, with **zero installs on the targets** and
> **asset-tagged output files** that drop straight into a CMDB or
> ticketing workflow.

---

## What this is

`AssetScan-Pro` is an **enterprise-grade IT Asset Management (ITAM)**
scanner for Windows estates. It answers the very first question every
security framework asks an organisation:

> **What devices do we own, and what is on them?**

It is built for the realities of a working IT / Security team:

- **Agentless.** No software is installed on the endpoints being
  scanned. Collection is performed entirely over the OS-native
  CIM/WSMan stack (WinRM).
- **Asset-tag-aware.** Every output file is named after the asset
  identifier it describes - e.g. `InventoryScan_AssetNo_AST-12345.csv` -
  so a generated file is *self-describing* the moment it lands in your
  share or ticketing attachment field.
- **Schema-strict.** One host = one row, always six columns, in always
  the same order. No silent column drift across hosts.
- **Failure-isolated.** A locked WMI provider, a denied permission or
  an offline machine never aborts a bulk run.
- **Portfolio-clean.** No hardcoded company names, no internal
  hostnames, no real IPs, no credentials, no leftover scan data.
  The shipped `.gitignore` enforces it.

---

## Why asset visibility matters

Asset visibility is not a "nice to have" - it is the **first
function** of every modern cybersecurity framework, because every other
control depends on it. You cannot patch what you do not know exists,
you cannot detect lateral movement on a host you never logged, and you
cannot scope an incident around endpoints you have no record of.

| Framework                                | Control                | Requirement                                                         |
|------------------------------------------|------------------------|---------------------------------------------------------------------|
| **NIST CSF 2.0**                         | `ID.AM-1`, `ID.AM-2`   | Inventories of physical devices and software platforms are maintained. |
| **CIS Critical Security Controls v8**    | **Control 1**          | Inventory and Control of Enterprise Assets.                         |
| **CIS Critical Security Controls v8**    | **Control 2**          | Inventory and Control of Software Assets.                           |
| **ISO/IEC 27001:2022**                   | `A.5.9`                | Inventory of information and other associated assets.               |
| **PCI DSS v4.0**                         | `12.5.1`               | Inventory of system components in scope is maintained.              |
| **NIST SP 800-53 Rev. 5**                | `CM-8`                 | System Component Inventory.                                         |
| **ITIL 4 / ISO/IEC 19770-1**             | SAM / Configuration Mgt| Authoritative configuration items (CIs) for change & incident mgmt. |

`AssetScan-Pro` produces the underlying evidence for all of the above
in a single, repeatable, machine-readable format.

---

## Features

- **Agentless remote scanning** over native CIM/WSMan (WinRM). Nothing
  is installed on the target. **No temporary files, scripts or binaries
  are ever written to scanned machines.**
- **Local and bulk modes** - scan a single machine, a comma-separated
  list, or a text file containing hundreds of hostnames.
- **Asset-tag-aware filenames** - every export is named with the
  asset identifier it describes, resolved in priority order:
  1. The `-Tag` parameter (operator-supplied asset number)
  2. The SMBIOS Asset Tag burned into the BIOS
  3. The serial number
  4. The hostname
  Common BIOS placeholders (`No Asset Tag`, `Default string`,
  `To be filled by O.E.M.`, etc.) are detected and skipped.
- **Comprehensive hardware fingerprint** collected internally:
  - Manufacturer, Model, Serial Number, SMBIOS Asset Tag
  - CPU model, physical cores, logical processors
  - Total RAM and per-DIMM modules (size, speed, vendor)
  - Physical disks (model + capacity) and logical volumes (free / total)
  - Primary IPv4 address and MAC address
  - Domain / workgroup and currently logged-on user
- **Clean, focused output** - exactly **six essential columns** in CSV
  and XLSX (`Hostname`, `Serial_Number`, `Model`, `OS`, `CPU_RAM`,
  `MAC_Address`). Missing values are normalised to `N/A` - never blank,
  never an error code.
- **Schema-strict, alignment-safe**:
  - Every host produces a `[pscustomobject]` with the exact same six
    properties in the exact same order - no silent column shifting.
  - CSV is written with **streaming `Export-Csv -Append`** so each
    host's row is flushed to disk the moment its scan completes
    (crash-safe for long bulk runs).
  - XLSX is built from a fixed-shape `Object[r,c]` grid and written to
    Excel in a **single atomic COM call**, with cells locked to text
    format **before** the write so identifiers like `0123` are never
    coerced into `123`.
- **Multi-format export** - slim CSV (one row per host), per-host
  human-readable TXT, or a **native .xlsx** workbook with bold header
  row and **auto-fit column widths**.
- **Dry-Run mode** (`-DryRun`) - preview the resolved target list and
  planned output without touching a single host. Perfect for
  change-control approvals.
- **Defence-in-depth error resilience** - see [Error Resilience](#error-resilience).
- **Strict-mode, parameter-validated** PowerShell, no third-party
  modules, no internet access required.
- **Credential-aware** - pass any `PSCredential` for cross-domain or
  workgroup scans.

---

## Error Resilience

Real endpoints misbehave. Inventory tools that abort on the first
hiccup are useless in the field. `AssetScan-Pro` is hardened against
the failure modes a Blue Team actually sees:

| Failure mode                                                              | Behaviour                                                                                                                                                       |
|---------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Target host is offline / unreachable / firewalled                         | The host is recorded as a `FAIL` row with the underlying exception, the loop continues to the next target.                                                      |
| Locked WMI provider (e.g. corrupted repository, antivirus interference)   | Each CIM class is wrapped in its own `try`/`catch`. The affected field is rendered as `N/A`; every other field is still collected.                              |
| Missing hardware permission (e.g. `Win32_SystemEnclosure` on a VM)        | Same per-class isolation - the missing field becomes `N/A`, everything else is collected.                                                                       |
| Locked output file (e.g. user has the CSV open in Excel)                  | The script reports the lock with a clear message and aborts cleanly without corrupting the existing file.                                                       |
| Excel not installed and `-Format Xlsx` requested                          | Detected; the script falls back to CSV output and emits a warning.                                                                                              |
| BIOS asset tag is a vendor placeholder (`No Asset Tag`, `Default string`) | Detected and rejected - the next available identifier (serial number, then hostname) is used so file names never carry meaningless placeholders.                |
| Unexpected exception inside field projection                              | Caught by a top-level safety net that records `Status = PARTIAL` plus the exception message - the run never crashes.                                            |

Pass `-Verbose` to see the per-class failure reasons inline.

---

## Requirements

| Component                            | Minimum                                                                                                                                  |
|--------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------|
| PowerShell                           | 5.1 (ships with Windows 10 / 11 / Server 2016+) or PowerShell 7+                                                                         |
| Operating system on the **scanner**  | Windows 10 / 11 / Server 2016+                                                                                                           |
| Operating system on **targets**      | Windows 7 / Server 2008 R2 or later                                                                                                      |
| Remote scans                         | WinRM enabled on the target (`Enable-PSRemoting -Force`), TCP **5985** (HTTP) or **5986** (HTTPS), and a credential with read access to CIM/WMI |
| Local scans                          | Standard user (most fields) or local admin (some BIOS fields)                                                                            |
| XLSX export (optional)               | Microsoft Excel installed on the **scanner** machine. If absent, `-Format Xlsx` falls back to CSV with a warning.                        |

> **Tip:** For workgroup scans, add targets to your `TrustedHosts` list:
> `Set-Item WSMan:\localhost\Client\TrustedHosts -Value "PC-01,PC-02"`

---

## Installation

```powershell
git clone https://github.com/<your-username>/AssetScan-Pro.git
cd AssetScan-Pro
```

There is nothing to install. The script is self-contained and uses
only built-in Windows components.

If your execution policy is restrictive, you can either:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
powershell -ExecutionPolicy Bypass -File .\AssetScan.ps1
```

A double-click launcher is also provided: `Start-AssetScan.bat`.

> **Path-portability:** The script resolves all paths relative to its
> own location via `$PSScriptRoot`. There are no hardcoded user
> directories anywhere in the codebase - clone it to any folder on any
> Windows machine and it will run unchanged.

---

## Usage

### 1. Scan the local machine (interactive)

```powershell
.\AssetScan.ps1
```

Writes both a CSV and a per-host TXT report to `.\reports\`.

### 2. Scan a single asset by tag (recommended for ticketed work)

```powershell
.\AssetScan.ps1 -Tag 'AST-12345'
```

Produces files such as:

```
reports\InventoryScan_AssetNo_AST-12345_2026-04-26_002606.csv
reports\InventoryScan_AssetNo_AST-12345_2026-04-26_002606.txt
```

Attach the file directly to the matching CMDB record or service ticket.

### 3. Scan one or more remote hosts

```powershell
.\AssetScan.ps1 -ComputerName 'PC-01','PC-02','SRV-FILE-01'
```

### 4. Bulk scan from a file (one hostname per line)

```powershell
.\AssetScan.ps1 -InputFile .\examples\computers.txt
```

### 5. Use alternate credentials (cross-domain / workgroup)

```powershell
.\AssetScan.ps1 -InputFile .\hosts.txt -Credential (Get-Credential)
```

### 6. Dry-run (preview targets, contact nothing, write nothing)

```powershell
.\AssetScan.ps1 -InputFile .\hosts.txt -DryRun
```

### 7. CSV-only output, custom destination, tighter timeout

```powershell
.\AssetScan.ps1 -InputFile .\hosts.txt `
                -Format Csv `
                -OutputPath 'C:\Scans\' `
                -TimeoutSeconds 15
```

### 8. Excel workbook with auto-fit columns (requires Microsoft Excel)

```powershell
.\AssetScan.ps1 -InputFile .\hosts.txt -Format Xlsx
```

### 9. Everything at once (CSV + per-host TXT + XLSX)

```powershell
.\AssetScan.ps1 -InputFile .\hosts.txt -Format All
```

### Full parameter reference

| Parameter         | Type                            | Default              | Description |
|-------------------|---------------------------------|----------------------|-------------|
| `-ComputerName`   | `string[]`                      | _(local machine)_    | Targets to scan. |
| `-InputFile`      | `string` (path)                 | -                    | Text file, one hostname per line, `#` comments allowed. |
| `-OutputPath`     | `string`                        | `.\reports`          | Destination folder for reports. Created if missing. Examples: `C:\Scans\`, `\\fileserver\ITAM\Scans\`. |
| `-Format`         | `Csv\|Txt\|Xlsx\|Both\|All`     | `Both`               | Which artifacts to produce. `Xlsx` and `All` require Microsoft Excel on the scanner machine. |
| `-Credential`     | `PSCredential`                  | _(current user)_     | Credential for remote authentication. |
| `-Tag`            | `string`                        | -                    | Asset number / asset tag. Embedded in output file names and the TXT `Asset_No` field. Single-host scans only. |
| `-TimeoutSeconds` | `int (5-600)`                   | `30`                 | Per-host CIM operation timeout. |
| `-DryRun`         | `switch`                        | off                  | Resolve and print targets, then exit without scanning. |

---

## Output

All tabular outputs share the same **six essential columns**. One
computer = **exactly one row**. Missing values are written as `N/A` -
never blank, never an error code. CSV is **comma-delimited UTF-8**.

### File-naming convention

Every artifact is named with the asset identifier it describes, plus
a timestamp so historical scans accumulate naturally without
overwriting each other:

| Mode                  | File pattern                                                       |
|-----------------------|--------------------------------------------------------------------|
| Single host           | `InventoryScan_AssetNo_<id>_<yyyy-MM-dd_HHmmss>.csv`               |
| Single host           | `InventoryScan_AssetNo_<id>_<yyyy-MM-dd_HHmmss>.xlsx`              |
| Per-host TXT          | `InventoryScan_AssetNo_<id>_<yyyy-MM-dd_HHmmss>.txt`               |
| Multi-host (batch)    | `InventoryScan_Batch_<yyyy-MM-dd_HHmmss>.csv`                      |
| Multi-host (batch)    | `InventoryScan_Batch_<yyyy-MM-dd_HHmmss>.xlsx`                     |

`<id>` resolves in priority order:

1. The `-Tag` parameter
2. The SMBIOS Asset Tag programmed in the BIOS
3. The serial number
4. The hostname
5. Literal `UNKNOWN` (if every source is blank or a known placeholder)

### Column schema

| # | Column          | Example                                  |
|---|-----------------|------------------------------------------|
| 1 | `Hostname`      | `PC-IT-01`                               |
| 2 | `Serial_Number` | `7Q9XYZ3`                                |
| 3 | `Model`         | `Dell OptiPlex 7090`                     |
| 4 | `OS`            | `Microsoft Windows 11 Pro (10.0.26200)`  |
| 5 | `CPU_RAM`       | `Intel Core i7-1365U / 32 GB`            |
| 6 | `MAC_Address`   | `A1:B2:C3:D4:E5:F6`                      |

### CSV (one row per host, comma-delimited UTF-8)

```csv
"Hostname","Serial_Number","Model","OS","CPU_RAM","MAC_Address"
"PC-IT-01","7Q9XYZ3","Dell OptiPlex 7090","Microsoft Windows 11 Pro (10.0.26200)","Intel Core i7-1365U / 32 GB","A1:B2:C3:D4:E5:F6"
"PC-FINANCE-01","N/A","N/A","N/A","N/A","N/A"
```

- **Comma delimited** (`-Delimiter ','` is forced explicitly).
- **UTF-8** encoding, double-quoted values.
- Each scan **streams its row immediately** via `Export-Csv -Append` -
  if the run crashes mid-way through 500 hosts, the rows scanned so far
  are already on disk.
- A row whose data fields are all `N/A` indicates the scanner could not
  reach that host; the full error is shown in the live console output
  and (if requested) in the per-host TXT report.
- Open directly in Excel / Power BI / your SIEM of choice.

> **Excel locale tip:** Excel uses the operating system's *list
> separator* when opening a `.csv` by double-click. On systems where
> the list separator is not `,` (e.g. some European locales use `;`),
> the CSV may appear collapsed into column A. Either adjust the
> regional setting, use `Data > From Text/CSV` and choose Comma, or
> use the **`-Format Xlsx`** output, which is locale-independent.

### XLSX

The Excel artifact contains the **same six columns**, written via
Excel COM in a single atomic operation:

- A **bold, light-grey, centered header row**
- Every cell formatted as **Text (`@`) before the write** so
  identifiers like serial numbers with leading zeros are never coerced
  into numerics
- **Auto-fit column widths** so nothing is truncated when the file is
  first opened
- Sheet name: `Inventory`
- Built from a fixed-shape `Object[rows, cols]` grid - no cell-by-cell
  indexing means **rows can never become ragged**

### TXT (per host, human-readable)

```
================================================================
   AssetScan-Pro  -  Hardware Inventory Report
================================================================
Generated      : 2026-04-26 18:49:47
Scanned From   : SCANNER-01
Status         : OK
----------------------------------------------------------------
Asset_No      : AST-12345
Hostname      : PC-IT-01
Serial_Number : 7Q9XYZ3
Model         : Dell OptiPlex 7090
OS            : Microsoft Windows 11 Pro (10.0.26200)
CPU_RAM       : Intel Core i7-1365U / 32 GB
MAC_Address   : A1:B2:C3:D4:E5:F6
================================================================
```

For failed scans, the same template is used with `Status: FAIL` (or
`PARTIAL` when some classes succeeded), the full exception message,
and `N/A` in every data field that could not be read.

---

## Security & Privacy Notes

- **No agents, no persistence.** All collection uses the OS-native
  CIM/WSMan stack. Nothing is copied to or left behind on scanned hosts.
- **Least-privilege friendly.** Most fields require only read access
  to the `root\cimv2` namespace. Create a dedicated read-only inventory
  account rather than running as Domain Admin.
- **Reports contain sensitive data** (serial numbers, MAC addresses,
  logged-on users). The shipped `.gitignore` excludes the entire
  `reports/` folder *and* every `*.csv`, `*.xlsx`, `*.log`, `*.tmp` and
  `InventoryScan_*.txt` artifact anywhere in the tree. Do not commit
  reports to source control.
- **Credentials are never written to disk** by this tool. If you
  script unattended runs, store credentials with `Export-CliXml` under
  a service account profile rather than in plain text.
- **Wire encryption.** WinRM HTTPS (port 5986) is recommended for any
  scan that crosses a network segment you do not fully trust.
- **No telemetry.** The script makes no outbound connections except
  the WinRM session it explicitly opens to the target you named.

---

## Troubleshooting

| Symptom                                                             | Likely cause / fix                                                                                                                                                                       |
|---------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `WinRM cannot process the request`                                  | Target is not a domain member and not in `TrustedHosts`. Add it: `Set-Item WSMan:\localhost\Client\TrustedHosts -Value "PC-01" -Concatenate`                                             |
| `Access is denied` on remote target                                 | The supplied credential lacks remote WMI / DCOM rights. Use `-Credential (Get-Credential)` with an account that does.                                                                    |
| `The RPC server is unavailable`                                     | Target is offline, blocked by firewall, or WinRM is not enabled. Run `Enable-PSRemoting -Force` on the target.                                                                           |
| Slow scans against many hosts                                       | Lower `-TimeoutSeconds` to skip dead hosts faster. A future release will add parallel scanning.                                                                                          |
| Garbled console characters                                          | Run from Windows Terminal / PowerShell 7+, or set the console font to a TrueType font (e.g. Consolas / Cascadia Mono).                                                                   |
| `Microsoft Excel is not installed; skipping XLSX export.`           | The scanner machine has no Excel install. Use `-Format Csv` instead, or run the scan from a workstation that has Office.                                                                 |
| One field shows `N/A` but others are populated                      | The corresponding WMI class refused to answer (locked provider, missing permission). Pass `-Verbose` to see which class and why - the rest of the inventory is still authoritative.      |
| Generated filename contains `UNKNOWN`                               | Neither `-Tag`, the SMBIOS Asset Tag, the serial number nor the hostname could be resolved. Re-run with `-Tag '<your-id>'` to label the file explicitly.                                  |
| OS exception messages appear in a non-English language              | The exception text emitted by Windows (e.g. WinRM errors) is localised to the operator's UI culture. Code, log prefixes and report headers are always English; the OS-emitted text is not under the script's control. |

---

## Roadmap

- [ ] Parallel scanning with `ForEach-Object -Parallel` (PS 7+)
- [ ] Optional installed-software inventory (CIS Control 2 / `ID.AM-2`)
- [ ] JSON export for ingestion into SIEMs / data lakes
- [ ] Optional Active Directory discovery (`-FromOU`) instead of static lists
- [ ] Pester test suite and GitHub Actions CI

---

## Contributing

Pull requests are welcome. Please:

1. Keep the script dependency-free (no third-party modules).
2. Preserve PowerShell 5.1 compatibility.
3. Run `Invoke-ScriptAnalyzer .\AssetScan.ps1` before submitting.
4. Never commit real scan output - the `.gitignore` is your safety net,
   not a substitute for review.

---

## License

Released under the [MIT License](LICENSE).
