# Install Sysmon and the Splunk Universal Forwarder on a Windows endpoint.
# Run as administrator. win01-inputs.conf must be in the same folder.
param([Parameter(Mandatory)][string]$Indexer)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$work = 'C:\lab'
New-Item -ItemType Directory -Force $work | Out-Null

# Sysmon with the SwiftOnSecurity config
if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
  Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile $work\Sysmon.zip -UseBasicParsing
  Expand-Archive $work\Sysmon.zip $work\Sysmon -Force
  Invoke-WebRequest https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml -OutFile $work\sysmonconfig.xml -UseBasicParsing
  $sig = Get-AuthenticodeSignature $work\Sysmon\Sysmon64.exe
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft') { throw 'Sysmon signature check failed' }
  Start-Process $work\Sysmon\Sysmon64.exe "-accepteula -i $work\sysmonconfig.xml" -Wait -NoNewWindow
}

# Universal Forwarder, running as Local System so it can read the Sysmon log
$uf = 'C:\Program Files\SplunkUniversalForwarder'
if (-not (Test-Path "$uf\bin\splunk.exe")) {
  $url = 'https://download.splunk.com/products/universalforwarder/releases/10.6.2.5/windows/splunkforwarder-10.6.2.5-b07ce3b48d58-windows-x64.msi'
  Invoke-WebRequest $url -OutFile $work\uf.msi -UseBasicParsing
  if ((Get-AuthenticodeSignature $work\uf.msi).Status -ne 'Valid') { throw 'Forwarder signature check failed' }
  $p = Start-Process msiexec.exe "/i $work\uf.msi AGREETOLICENSE=Yes USE_LOCAL_SYSTEM=1 GENRANDOMPASSWORD=1 RECEIVING_INDEXER=`"${Indexer}:9997`" /quiet /l*v $work\uf.log" -Wait -PassThru
  if ($p.ExitCode -ne 0) { throw "Forwarder install failed: $($p.ExitCode)" }
}
Copy-Item "$PSScriptRoot\win01-inputs.conf" "$uf\etc\system\local\inputs.conf" -Force
Restart-Service SplunkForwarder
Get-Service Sysmon64, SplunkForwarder | Format-Table Name, Status -AutoSize
(Test-NetConnection $Indexer -Port 9997 -WarningAction SilentlyContinue).TcpTestSucceeded
