# RIPwned - https://t.me/ripwned
# @imwfso
# vbox-cleanup.ps1 - remove VirtualBox (host install + guest additions) from the bench guest.
# Records pre-state, uninstalls every VirtualBox product silently, reports post-state.
$ErrorActionPreference = 'Continue'
"=== PRE: uninstall entries ==="
$paths = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$prods = Get-ItemProperty $paths -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like '*VirtualBox*' }
$prods | ForEach-Object { "{0} | {1} | {2} | {3}" -f $_.PSChildName, $_.DisplayName, $_.DisplayVersion, $_.UninstallString }
"=== PRE: VBox services/drivers ==="
Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -like 'VBox*' } | ForEach-Object { "{0} | {1} | {2} | {3}" -f $_.Name, $_.State, $_.PathName, $_.StartMode }
Get-Service -Name 'VBox*' -ErrorAction SilentlyContinue | ForEach-Object { "svc {0} | {1}" -f $_.Name, $_.Status }
"=== PRE: network adapters ==="
Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { "{0} | {1} | {2} | {3}" -f $_.Name, $_.InterfaceDescription, $_.Status, $_.MacAddress }
Get-NetAdapterBinding -AllBindings -ErrorAction SilentlyContinue | Where-Object { $_.ComponentID -like '*VBox*' } | ForEach-Object { "binding {0} | {1} | {2}" -f $_.Name, $_.DisplayName, $_.Enabled }
"=== UNINSTALL ==="
foreach ($p in $prods) {
    $code = $p.PSChildName
    if ($code -match '^\{[0-9A-Fa-f-]+\}$') {
        "msiexec /x $code /qn /norestart"
        $proc = Start-Process msiexec.exe -ArgumentList "/x $code /qn /norestart /L*v C:\tools\vbox-uninstall-$($code.Trim('{}')).log" -Wait -PassThru
        "  -> exit {0}" -f $proc.ExitCode
    } else {
        "no msi product code for {0}, uninstall string: {1}" -f $p.DisplayName, $p.UninstallString
    }
}
"=== POST: uninstall entries ==="
Get-ItemProperty $paths -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like '*VirtualBox*' } | ForEach-Object { "{0} | {1}" -f $_.PSChildName, $_.DisplayName }
"=== POST: VBox drivers (service entries; running ones persist until reboot) ==="
Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -like 'VBox*' } | ForEach-Object { "{0} | {1} | {2} | {3}" -f $_.Name, $_.State, $_.PathName, $_.StartMode }
Get-Service -Name 'VBox*' -ErrorAction SilentlyContinue | ForEach-Object { "svc {0} | {1}" -f $_.Name, $_.Status }
"=== POST: leftovers on disk ==="
foreach ($d in 'C:\Program Files\Oracle\VirtualBox','C:\Program Files\Oracle\VirtualBox Guest Additions','C:\Windows\System32\drivers\VBoxDrv.sys','C:\Windows\System32\drivers\VBoxNetAdp.sys','C:\Windows\System32\drivers\VBoxNetLwf.sys','C:\Windows\System32\drivers\VBoxUSBMon.sys') { "{0} exists={1}" -f $d, (Test-Path $d) }
"=== REBOOT PENDING ==="
$rb = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
$rb2 = Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations'
"CBS RebootPending=$rb PendingFileRename=$rb2"
