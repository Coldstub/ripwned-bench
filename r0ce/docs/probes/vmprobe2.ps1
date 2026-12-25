# RIPwned - https://t.me/ripwned
# @imwfso
$ErrorActionPreference = 'SilentlyContinue'
$v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
"UBR=$($v.CurrentBuildNumber).$($v.UBR) Display=$($v.DisplayVersion) Edition=$($v.EditionID)"
$k = Get-CimInstance Win32_Processor | Select-Object -First 1
"CPUCount=$($k.NumberOfCores)/$($k.NumberOfLogicalProcessors) MaxClock=$($k.MaxClockSpeed)"
Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object { $_.IPAddress } | ForEach-Object { "NIC: $($_.Description) = $($_.IPAddress -join ',') MAC=$($_.MACAddress)" }
"Kdnet=" + (Test-Path 'C:\Windows\System32\kdnet.exe')
"KdExe=" + (Test-Path 'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\kd.exe')
"VBoxSvc=" + ((Get-Service VBox* | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ',')
"VBoxUninst=" + ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object { $_.DisplayName -match 'VirtualBox' } | ForEach-Object { $_.DisplayName }) -join ',')
"VBoxDrivers=" + ((Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -match '^VBox' } | ForEach-Object { "$($_.Name)=$($_.State)/$($_.PathName)" }) -join ' ; ')
"HyperVOptional=" + ((Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All).State)
"TestCerts=" + ((Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\TrustedPublisher | Where-Object { $_.Subject -match 'test|lab|r0ce|contoso' } | ForEach-Object { $_.Subject }) -join ',')
"SecureBootReg=" + (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State').UEFISecureBootEnabled
"HypervisorPresent=" + (Get-CimInstance Win32_ComputerSystem).HypervisorPresent
"DebuggerEnabled=" + (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Debug Control').DebuggerEnabled
