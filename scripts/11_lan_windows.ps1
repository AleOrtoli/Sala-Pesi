<#
Sala Pesi - raggiungibilita' del server su Windows, INDIPENDENTE dalla rete (casa, universita', ecc.).
Esegui come AMMINISTRATORE:
  powershell -ExecutionPolicy Bypass -File scripts\11_lan_windows.ps1                 # uso normale
  powershell -ExecutionPolicy Bypass -File scripts\11_lan_windows.ps1 -Remove         # toglie tutto

Idea: il nome (gym.lab) e' fisso, l'IP no. Quindi:
  - su QUESTO PC  gym.lab = 127.0.0.1   (riga nel file hosts; vale su qualsiasi rete)
  - le VM (Kali, ...) raggiungono il PC dalla rete virtuale dell'ipervisore (VMware/VirtualBox/Hyper-V),
    che non cambia quando cambi rete reale; la regola firewall e' limitata a quelle sottoreti
  - NIENTE e' aperto verso la rete reale (Wi-Fi/Ethernet dell'universita' o di casa)
Per aprire anche la LAN reale: -AllowFrom LocalSubnet -Profile Private (sconsigliato in universita').

Cosa fa (ripetibile):
  1. hosts: "<Ip>  <HostName>"  (default 127.0.0.1)
  2. firewall: porte 443 e 8443 in ingresso solo da -AllowFrom (default: sottoreti delle schede virtuali
     VMware/VirtualBox/Hyper-V trovate sul PC); rimuove le vecchie regole "ZAP test ..." e "Gym LAN ..."
  3. controlli: profilo di rete e dove ascolta Apache
NON modifica i file di configurazione di Apache (si fanno a mano).
#>
param(
  [string]$HostName = "gym.localtest.me",
  [string]$Ip = "127.0.0.1",
  [string[]]$AllowFrom = @(),
  [ValidateSet("Any", "Private", "Domain", "Public")][string]$Profile = "Any",
  [switch]$Remove
)
$ErrorActionPreference = "Stop"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Error "Esegui PowerShell come amministratore."; exit 1
}
$hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
$rule  = "Gym 443 8443 reti virtuali"

function Remove-Old {
  Remove-NetFirewallRule -DisplayName "ZAP test 443","ZAP test ping","Gym LAN 443 8443",$rule -ErrorAction SilentlyContinue
}

if ($Remove) {
  (Get-Content $hosts) | Where-Object { $_ -notmatch "\s$([regex]::Escape($HostName))\s*$" } | Set-Content $hosts
  Remove-Old
  Write-Host "Rimossi: riga hosts di $HostName e regole firewall del progetto."; exit 0
}

# 1) hosts (sostituisce una riga esistente con un altro IP)
$others = (Get-Content $hosts) | Where-Object { $_ -notmatch "\s$([regex]::Escape($HostName))\s*$" }
Set-Content $hosts $others
Add-Content $hosts "$Ip  $HostName"
Write-Host "hosts: $Ip  $HostName"

# 2) firewall: sottoreti delle schede virtuali (o -AllowFrom)
function Get-Network([string]$addr, [int]$len) {
  $b = ([IPAddress]$addr).GetAddressBytes()
  $mask = [uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $len))
  $m = [BitConverter]::GetBytes($mask); [Array]::Reverse($m)
  $n = for ($i = 0; $i -lt 4; $i++) { $b[$i] -band $m[$i] }
  return ($n -join ".") + "/$len"
}
if ($AllowFrom.Count -eq 0) {
  $nets = @()
  foreach ($a in (Get-NetAdapter | Where-Object { $_.InterfaceDescription -match "VMware|VirtualBox|Hyper-V" })) {
    foreach ($ipc in (Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
      $net = Get-Network $ipc.IPAddress $ipc.PrefixLength
      $nets += $net
      Write-Host ("scheda virtuale '{0}': il PC e' {1}, rete {2}  -> nelle VM:  {1}  {3}" -f $a.Name, $ipc.IPAddress, $net, $HostName)
    }
  }
  $AllowFrom = $nets
}
Remove-Old
if ($AllowFrom.Count -gt 0) {
  New-NetFirewallRule -DisplayName $rule -Direction Inbound -Protocol TCP -LocalPort 443,8443 `
    -RemoteAddress $AllowFrom -Action Allow -Profile $Profile | Out-Null
  Write-Host ("firewall: 443 e 8443 aperte SOLO da: {0} (profilo {1})" -f ($AllowFrom -join ", "), $Profile)
} else {
  Write-Warning "Nessuna scheda virtuale trovata e nessun -AllowFrom: firewall invariato (le VM non raggiungono il PC)."
}

# 3) controlli
Get-NetConnectionProfile | ForEach-Object { Write-Host ("rete '{0}': profilo {1}" -f $_.Name, $_.NetworkCategory) }
$l = netstat -ano | Select-String ":443\s" | Select-String "LISTENING"
$l | ForEach-Object { $_.Line.Trim() }
if ($l -and ($l -notmatch "0\.0\.0\.0:443") -and ($l -match "127\.0\.0\.1:443")) {
  Write-Warning "Apache ascolta solo su 127.0.0.1: le VM non lo raggiungono. In httpd-ssl.conf serve 'Listen 443'."
}
Write-Host "Fatto. Nelle VM: aggiungere la riga indicata sopra a /etc/hosts e importare root-ca.crt."
