<#
.SYNOPSIS
  Compare VF vs PF NIC driver versions between Windows guests and their Hyper-V hosts.
  Accepts wildcards for -ComputerName, supports AD expansion, highlights mismatches.

.PARAMETER ComputerName
  One or more computer names or wildcard patterns. Wildcards are expanded from AD (Enabled computers only).

.PARAMETER SearchBase
  Optional AD SearchBase (OU) to limit wildcard expansion.

.PARAMETER Make
  Optional NIC manufacturer filter (e.g. "Intel", "Mellanox").

.PARAMETER OnlyVF
  Limit guest-side checks to SR-IOV Virtual Function NICs.

.PARAMETER IncludeSynthetic
  Include Microsoft Hyper-V synthetic NICs in comparison (default is exclude).

.PARAMETER Highlight
  Colorize mismatched GuestVsHost rows in console.

.PARAMETER CsvPath
  Path to output CSV file or folder. Default: C:\Logs\Nic-DriverAudit

.EXAMPLE
  .\vf-compare.ps1 -ComputerName VC1-* -Make intel -OnlyVF -Highlight

.EXAMPLE
  .\vf-compare.ps1 -ComputerName BL-* -SearchBase "OU=Servers,DC=??,DC=??" -Make intel -Highlight
#>

[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [Alias('Computer')]
  [string[]]$ComputerName,

  [string]$SearchBase,
  [string]$Make,
  [pscredential]$Credential,
  [string]$CsvPath = "C:\Logs\Nic-DriverAudit",
  [switch]$OnlyVF,
  [switch]$IncludeSynthetic,
  [switch]$Highlight
)

function ts { (Get-Date).ToString('HH:mm:ss') }
function Write-Info([string]$msg) { Write-Host ("[{0}] {1}" -f (ts), $msg) }

# ---------------- Wildcard / AD resolver ----------------
function Resolve-ComputerNames {
  param(
    [string[]]$Inputs,
    [string]$SearchBase
  )

  $resolved = New-Object System.Collections.Generic.List[string]

  # Try load AD module
  $adOk = $false
  try {
    Import-Module ActiveDirectory -ErrorAction Stop
    $adOk = $true
  } catch {}

  foreach ($item in $Inputs) {
    if ($item -like '*[*?]*') {
      if ($adOk) {
        $f = "Name -like '$item' -and Enabled -eq `$true"
        $props = @('Name','DNSHostName','Enabled')
        $args = @{ Filter = $f; Properties = $props; ResultSetSize = 5000 }
        if ($SearchBase) { $args.SearchBase = $SearchBase }
        try {
          $hits = Get-ADComputer @args | Where-Object { $_.Enabled -eq $true }
          foreach ($h in $hits) {
            $name = if ($h.DNSHostName) { $h.DNSHostName } else { $h.Name }
            if ($name -and -not $resolved.Contains($name)) { [void]$resolved.Add($name) }
          }
        } catch {
          Write-Warning "AD query failed for pattern '$item': $($_.Exception.Message)"
        }
      } else {
        Write-Warning "ActiveDirectory module not available; wildcard '$item' kept literal."
        if (-not $resolved.Contains($item)) { [void]$resolved.Add($item) }
      }
    } else {
      if (-not $resolved.Contains($item)) { [void]$resolved.Add($item) }
    }
  }

  if ($resolved.Count -gt 0) {
    Write-Host "Resolved computers: $($resolved -join ', ')" -ForegroundColor Cyan
  } else {
    Write-Warning "No computers resolved from input."
  }
  return $resolved
}

# ---------------- Helpers ----------------
function Ensure-PathReady([string]$path) {
  if ([string]::IsNullOrWhiteSpace($path)) { return }
  if ($path -match '\.csv$') {
    $dir = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
  } else {
    if (-not (Test-Path -LiteralPath $path)) { New-Item -ItemType Directory -Path $path -Force | Out-Null }
  }
}

function Get-PciIdsFromPnp([string]$pnp) {
  $m = [regex]::Match($pnp, 'VEN_([0-9A-F]{4}).*?DEV_([0-9A-F]{4}).*?(SUBSYS_([0-9A-F]{8}))?', 'IgnoreCase')
  if ($m.Success) {
    return [pscustomobject]@{
      VEN    = $m.Groups[1].Value.ToUpper()
      DEV    = $m.Groups[2].Value.ToUpper()
      SUBSYS = $m.Groups[4].Value.ToUpper()
    }
  }
  [pscustomobject]@{ VEN=$null; DEV=$null; SUBSYS=$null }
}

function Invoke-Remote {
  param(
    [string]$Target,
    [scriptblock]$Script,
    [pscredential]$Cred = $null,
    [int]$TimeoutSec = 30,
    [object[]]$Args = @()
  )
  $sessOpt = New-PSSessionOption -OperationTimeout ($TimeoutSec * 1000)
  try {
    if ($Cred) {
      Invoke-Command -ComputerName $Target -Credential $Cred -SessionOption $sessOpt -ScriptBlock $Script -ArgumentList $Args -ErrorAction Stop
    } else {
      Invoke-Command -ComputerName $Target -SessionOption $sessOpt -ScriptBlock $Script -ArgumentList $Args -ErrorAction Stop
    }
  } catch { Write-Verbose "Remote to $Target failed: $($_.Exception.Message)"; return $null }
}

# ---------------- Remote ScriptBlocks ----------------

$sbGuest = {
  param($MakeFilter)
  function Get-PciIdsFromPnp([string]$pnp) {
    $m = [regex]::Match($pnp, 'VEN_([0-9A-F]{4}).*?DEV_([0-9A-F]{4}).*?(SUBSYS_([0-9A-F]{8}))?', 'IgnoreCase')
    if ($m.Success) { return New-Object psobject -Property @{ VEN=$m.Groups[1].Value.ToUpper(); DEV=$m.Groups[2].Value.ToUpper(); SUBSYS=$m.Groups[4].Value.ToUpper() } }
    New-Object psobject -Property @{ VEN=$null; DEV=$null; SUBSYS=$null }
  }

  $res=@()
  $vmReg='HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters'
  $HostHint=$null; $VmName=$null
  if (Test-Path $vmReg) { try { $p=Get-ItemProperty -LiteralPath $vmReg; $HostHint=$p.HostName; $VmName=$p.VirtualMachineName } catch {} }

  $rx = if ($MakeFilter) { [regex]::Escape($MakeFilter) } else { $null }

  $adapters = Get-WmiObject Win32_NetworkAdapter | Where-Object {
    $_.PhysicalAdapter -eq $true -and $_.NetEnabled -ne $false -and
    ( -not $rx -or $_.Manufacturer -match $rx -or $_.Name -match $rx -or $_.PNPDeviceID -match $rx )
  }

  $pnp = Get-WmiObject Win32_PnPSignedDriver | Where-Object { $_.ClassGuid -eq '{4d36e972-e325-11ce-bfc1-08002be10318}' }
  $na=@(); $sri=@(); try{$na=Get-NetAdapter -ErrorAction Stop}catch{}; try{$sri=Get-NetAdapterSriov -ErrorAction Stop}catch{}

  foreach ($nic in $adapters) {
    $pnpRow=$pnp|Where-Object{$_.DeviceID -eq $nic.PNPDeviceID}|Select-Object -First 1
    $pci=Get-PciIdsFromPnp $nic.PNPDeviceID
    $role='Guest-Physical'
    $desc=($nic.Name + ' ' + $nic.NetConnectionID)
    if ($desc -match 'Microsoft Hyper-V Network Adapter') { $role='Guest-Synthetic' }
    if ($desc -match 'Virtual Function') { $role='Guest-VF' }
    if ($sri -and $na) {
      try {
        $m=$na|Where-Object{$_.InterfaceDescription -eq $nic.Name -or $_.Name -eq $nic.NetConnectionID}
        if($m){$s=$sri|Where-Object{$_.Name -eq $m.Name};if($s -and $s.SriovSupport -eq 'Supported' -and $s.SriovUsage -match 'InUse'){$role='Guest-VF'}}
      }catch{}
    }
    $res+=[pscustomobject]@{
      Computer=$env:COMPUTERNAME;VMHostHint=$HostHint;VMNameHint=$VmName
      AdapterName=$nic.NetConnectionID;AdapterDesc=$nic.Name;Manufacturer=$nic.Manufacturer
      DriverProvider=$pnpRow.DriverProviderName;DriverVersion=$pnpRow.DriverVersion;DriverDate=$pnpRow.DriverDate
      PNPDeviceID=$nic.PNPDeviceID;PCI_VEN=$pci.VEN;PCI_DEV=$pci.DEV;PCI_SUBSYS=$pci.SUBSYS
      Role=$role;Scope='Guest'
    }
  }
  $res
}

$sbHost = {
  param($MakeFilter)
  function Get-PciIdsFromPnp([string]$pnp) {
    $m=[regex]::Match($pnp,'VEN_([0-9A-F]{4}).*?DEV_([0-9A-F]{4}).*?(SUBSYS_([0-9A-F]{8}))?','IgnoreCase')
    if($m.Success){return New-Object psobject -Property @{VEN=$m.Groups[1].Value.ToUpper();DEV=$m.Groups[2].Value.ToUpper();SUBSYS=$m.Groups[4].Value.ToUpper()}}
    New-Object psobject -Property @{VEN=$null;DEV=$null;SUBSYS=$null}
  }
  $res=@()
  $rx=if($MakeFilter){[regex]::Escape($MakeFilter)}else{$null}
  $adapters=Get-WmiObject Win32_NetworkAdapter|Where-Object{$_.PhysicalAdapter -eq $true -and $_.NetEnabled -ne $false -and(-not $rx -or $_.Manufacturer -match $rx -or $_.Name -match $rx -or $_.PNPDeviceID -match $rx)}
  $pnp=Get-WmiObject Win32_PnPSignedDriver|Where-Object{$_.ClassGuid -eq '{4d36e972-e325-11ce-bfc1-08002be10318}'}
  foreach($nic in $adapters){
    $pnpRow=$pnp|Where-Object{$_.DeviceID -eq $nic.PNPDeviceID}|Select-Object -First 1
    $pci=Get-PciIdsFromPnp $nic.PNPDeviceID
    $res+=[pscustomobject]@{
      Computer=$env:COMPUTERNAME;VMHostHint=$null;VMNameHint=$null
      AdapterName=$nic.NetConnectionID;AdapterDesc=$nic.Name;Manufacturer=$nic.Manufacturer
      DriverProvider=$pnpRow.DriverProviderName;DriverVersion=$pnpRow.DriverVersion;DriverDate=$pnpRow.DriverDate
      PNPDeviceID=$nic.PNPDeviceID;PCI_VEN=$pci.VEN;PCI_DEV=$pci.DEV;PCI_SUBSYS=$pci.SUBSYS
      Role='Host-PF';Scope='Host'
    }
  }
  $res
}

# ---------------- Main ----------------

$targets = Resolve-ComputerNames -Inputs $ComputerName -SearchBase $SearchBase
$csvFile = if ($CsvPath -match '\.csv$') { $CsvPath } else { Join-Path $CsvPath ("NicDriverAudit_{0:yyyyMMdd_HHmmss}.csv" -f (Get-Date)) }
Ensure-PathReady $csvFile

$all=@()

foreach ($c in $targets) {
  Write-Info "Processing $c ..."
  $guest=Invoke-Remote -Target $c -Cred $Credential -Script $sbGuest -TimeoutSec 40 -Args @($Make)
  if(-not $guest){Write-Host "  ? Unable to query $c" -ForegroundColor Yellow;continue}
  if($OnlyVF){$guest=$guest|Where-Object{$_.Role -eq 'Guest-VF'}}
  $all+=$guest

  $hostName=($guest|Select-Object -First 1).VMHostHint
  if($hostName){
    Write-Info "  Host detected for $c -> $hostName"
    $hostRows=Invoke-Remote -Target $hostName -Cred $Credential -Script $sbHost -TimeoutSec 40 -Args @($Make)
    if($hostRows){
      foreach($gr in $guest){
        if(-not $IncludeSynthetic -and $gr.Role -eq 'Guest-Synthetic'){continue}
        $matchedBy=$null;$hostMatch=$null
        if($gr.PCI_VEN -and $gr.PCI_DEV){
          $hostMatch=$hostRows|Where-Object{$_.PCI_VEN -eq $gr.PCI_VEN -and $_.PCI_DEV -eq $gr.PCI_DEV}
          if($hostMatch -and $hostMatch.Count){$matchedBy='PCI'}
        }
        if(-not $hostMatch -or -not $hostMatch.Count){
          $hostMatch=$hostRows|Where-Object{$_.Manufacturer -and $gr.Manufacturer -and ($_.Manufacturer -match [regex]::Escape($gr.Manufacturer))}
          if($hostMatch -and $hostMatch.Count -and -not $matchedBy){$matchedBy='Manufacturer'}
        }
        $hostVers=($hostMatch|Select-Object -ExpandProperty DriverVersion -Unique)-join '; '
        $mismatch=$null
        if($gr.DriverVersion -and $hostVers){
          $mismatch=-not(($hostVers -split '; '|ForEach-Object{$_.Trim()})-contains $gr.DriverVersion)
        }
        $all+=[pscustomobject]@{
          Computer=$gr.Computer;Scope='GuestVsHost';Role=$gr.Role;VMHostHint=$hostName;VMNameHint=$gr.VMNameHint
          AdapterName=$gr.AdapterName;AdapterDesc=$gr.AdapterDesc;Manufacturer=$gr.Manufacturer
          DriverProvider=$gr.DriverProvider;DriverVersion=$gr.DriverVersion;DriverDate=$gr.DriverDate
          PNPDeviceID=$gr.PNPDeviceID;PCI_VEN=$gr.PCI_VEN;PCI_DEV=$gr.PCI_DEV;PCI_SUBSYS=$gr.PCI_SUBSYS
          HostPFNames=($hostMatch|Select-Object -ExpandProperty AdapterDesc -Unique)-join '; '
          HostPF_PCI=(($hostMatch|ForEach-Object{"{0}:{1}({2})"-f$_.PCI_VEN,$_.PCI_DEV,$_.PCI_SUBSYS})-join '; ')
          HostVers=$hostVers;MatchedBy=$matchedBy;Mismatch=$mismatch
        }
      }
      $all+=$hostRows
    }else{
      Write-Host "  ?? Could not query host $hostName" -ForegroundColor Yellow
    }
  }else{
    Write-Info "  No Hyper-V host hint found on $c (physical or non-Hyper-V VM)."
  }
}

if(-not $all){Write-Warning "No data gathered.";return}

# ---------------- Display ----------------
Write-Host ""
Write-Host "===== NICs & Drivers (Guest / Host / Comparison) ====="

$view = $all | Sort-Object Computer, Scope, Role, Manufacturer, AdapterName |
  Select-Object Computer, Scope, Role, VMHostHint, AdapterName, AdapterDesc, Manufacturer,
    @{n='DrvVer';e={$_.DriverVersion}}, @{n='HostVers';e={$_.HostVers}},
    @{n='MatchedBy';e={$_.MatchedBy}}, @{n='Mismatch';e={$_.Mismatch}},
    @{n='PCI';e={if($_.PCI_VEN){"{0}:{1}({2})"-f$_.PCI_VEN,$_.PCI_DEV,$_.PCI_SUBSYS}}}

if($Highlight){
  foreach($row in $view){
    $line = "{0,-16} {1,-11} {2,-14} {3,-22} {4,-22} {5,-40} {6,-12} {7,-18} {8,-9} {9,-4}" -f `
      $row.Computer,$row.Scope,$row.Role,($row.VMHostHint -replace '\..*$',''),$row.AdapterName,$row.AdapterDesc,$row.MatchedBy,$row.HostVers,$row.Mismatch,$row.PCI
    if($row.Scope -eq 'GuestVsHost' -and $row.Mismatch -eq $true){
      Write-Host $line -ForegroundColor Red
    } else {
      Write-Host $line
    }
  }
}else{
  $view | Format-Table -AutoSize
}

$mismatchRows = $all | Where-Object {
  $_.Scope -eq 'GuestVsHost' -and $_.Mismatch -eq $true -and
  ( $IncludeSynthetic -or $_.Role -ne 'Guest-Synthetic' )
}

if($mismatchRows){
  Write-Host "`n===== MISMATCHES (Guest vs Host) =====" -ForegroundColor Red
  $mismatchRows | Select-Object Computer, VMHostHint, Role, Manufacturer, AdapterName,
    @{n='GuestVer';e={$_.DriverVersion}}, @{n='HostVers';e={$_.HostVers}}, MatchedBy, PCI |
    Format-Table -AutoSize
}else{
  Write-Host "`nNo Guest/Host driver version mismatches detected (with current filters)."
}
