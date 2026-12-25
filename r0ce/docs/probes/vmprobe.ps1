# RIPwned - https://t.me/ripwned
# @imwfso
$ErrorActionPreference = 'SilentlyContinue'
$out = [ordered]@{}
$out.Hostname = $env:COMPUTERNAME
$out.OS = (Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture | Out-String).Trim()
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$out.System = "$($cs.Manufacturer) | $($cs.Model) | RAM=$([math]::Round($cs.TotalPhysicalMemory/1GB,1))GB"
$out.BIOS = "$($bios.Manufacturer) $($bios.SMBIOSBIOSVersion)"
$out.CPU = $cpu.Name
$out.CPU_Fields = "VirtFirmware=$($cpu.VirtualizationFirmwareEnabled) SLAT=$($cpu.SecondLevelAddressTranslationExtensions) VMMonitor=$($cpu.VMMonitorModeExtensions) Cores=$($cpu.NumberOfCores) LP=$($cpu.NumberOfLogicalProcessors)"
$si = systeminfo 2>&1 | Out-String
$hv = ($si -split "`n") | Where-Object { $_ -match 'Hyper-V|hypervisor|Virtualization|Address Translation|DEP' }
$out.SystemInfoHyperV = ($hv | ForEach-Object { $_.Trim() }) -join ' ;; '
try { $out.SecureBoot = Confirm-SecureBootUEFI } catch { $out.SecureBoot = "ERR: $($_.Exception.Message)" }
$bcd = bcdedit /enum '{current}' 2>&1 | Out-String
$out.BCD = (($bcd -split "`n") | Where-Object { $_ -match 'testsigning|nointegritychecks|hypervisorlaunchtype|vsmlaunchtype|debug|loadoptions|hypervisordpvs' } | ForEach-Object { $_.Trim() }) -join ' ;; '
$out.DbgSettings = (bcdedit /dbgsettings 2>&1 | Out-String).Trim()
$dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard
$out.DeviceGuard = "VBS=$($dg.VirtualizationBasedSecurityStatus) HVCI/CIServiceRunning=$($dg.SecurityServicesRunning) CIEnforcement=$($dg.CodeIntegrityPolicyEnforcementStatus)"
$out.Defender = (Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, IsTamperProtected | Out-String).Trim()
$out.SerialPorts = ((Get-CimInstance Win32_SerialPort | Select-Object -ExpandProperty DeviceID) -join ',')
$out.Tools = (Test-Path 'C:\tools\ncat\ncat.exe')
$out.Builds = (Test-Path 'C:\Program Files (x86)\Windows Kits\10\Include')
$out.Kits = ((Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\Include' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name) -join ',')
$out.Drivers = ((Get-CimInstance Win32_SystemDriver | Where-Object { $_.State -eq 'Running' -and $_.Name -match 'vgk|BEDaisy|EasyAntiCheat|nvlddmkm|amdkmdag|vbox|vmci|vmx86|hvsocket' } | Select-Object -ExpandProperty Name) -join ',')
$out.OfflineDrv = ((Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -match 'vgk|BEDaisy|EasyAntiCheat' } | Select-Object -ExpandProperty Name) -join ',')
$t = Measure-Command { $x = 0; for ($i = 0; $i -lt 5000000; $i++) { $x += $i } }
$out.LoopMs = [math]::Round($t.TotalMilliseconds)
$out.GetEnumerator() | ForEach-Object { "$($_.Key): $($_.Value)" }
