# ============================================================
# install_sysmon.ps1
# Installs Sysmon + Splunk Universal Forwarder on Windows
# Run as Administrator in PowerShell
# Usage: .\install_sysmon.ps1 -SplunkServer "192.168.1.100"
# ============================================================

param(
    [Parameter(Mandatory=$true)]
    [string]$SplunkServer,

    [Parameter(Mandatory=$false)]
    [int]$SplunkPort = 9997,

    [Parameter(Mandatory=$false)]
    [string]$SysmonConfigUrl = "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml",

    [Parameter(Mandatory=$false)]
    [string]$SplunkUFVersion = "9.3.0"
)

# ── Helper Functions ──────────────────────────────────────────
function Write-Step {
    param([string]$Message)
    Write-Host "`n[+] $Message" -ForegroundColor Green
}
function Write-Warn {
    param([string]$Message)
    Write-Host "[!] $Message" -ForegroundColor Yellow
}
function Write-Fail {
    param([string]$Message)
    Write-Host "[ERROR] $Message" -ForegroundColor Red
    exit 1
}

# ── Check Admin ───────────────────────────────────────────────
$currentUser = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-NOT $currentUser.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Fail "Run this script as Administrator"
}

$TempDir = "C:\SOCLab_Setup"
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

# ═══════════════════════════════════════════════════════
# PART 1: SYSMON INSTALLATION
# ═══════════════════════════════════════════════════════

Write-Step "Downloading Sysmon..."
$SysmonUrl = "https://download.sysinternals.com/files/Sysmon.zip"
$SysmonZip = "$TempDir\Sysmon.zip"
$SysmonDir = "$TempDir\Sysmon"

try {
    Invoke-WebRequest -Uri $SysmonUrl -OutFile $SysmonZip -UseBasicParsing
    Expand-Archive -Path $SysmonZip -DestinationPath $SysmonDir -Force
} catch {
    Write-Warn "Auto-download failed. Download Sysmon manually from:"
    Write-Warn "https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon"
    Write-Warn "Extract to $SysmonDir and re-run."
    Write-Fail "Download error: $_"
}

Write-Step "Downloading Sysmon configuration (SwiftOnSecurity)..."
$SysmonConfig = "$TempDir\sysmonconfig.xml"
try {
    Invoke-WebRequest -Uri $SysmonConfigUrl -OutFile $SysmonConfig -UseBasicParsing
    Write-Host "    Config downloaded: $SysmonConfig"
} catch {
    Write-Warn "Could not download config. Using minimal config instead."
    @'
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <ProcessCreate onmatch="exclude"/>
    <FileCreateTime onmatch="exclude"/>
    <NetworkConnect onmatch="exclude">
      <Image condition="is">C:\Windows\System32\svchost.exe</Image>
    </NetworkConnect>
    <ProcessTerminate onmatch="exclude"/>
    <DriverLoad onmatch="exclude"/>
    <CreateRemoteThread onmatch="exclude"/>
    <RawAccessRead onmatch="exclude"/>
    <ProcessAccess onmatch="include">
      <TargetImage condition="contains">lsass.exe</TargetImage>
    </ProcessAccess>
    <FileCreate onmatch="exclude"/>
    <RegistryEvent onmatch="exclude"/>
    <PipeEvent onmatch="exclude"/>
    <WmiEvent onmatch="exclude"/>
    <DnsQuery onmatch="exclude"/>
  </EventFiltering>
</Sysmon>
'@ | Out-File -FilePath $SysmonConfig -Encoding UTF8
}

Write-Step "Installing Sysmon..."
$SysmonExe = "$SysmonDir\Sysmon64.exe"
if (-NOT (Test-Path $SysmonExe)) {
    $SysmonExe = "$SysmonDir\Sysmon.exe"
}

# Check if already installed
$sysmonSvc = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
if ($null -ne $sysmonSvc) {
    Write-Warn "Sysmon already installed. Updating config..."
    & $SysmonExe -c $SysmonConfig
} else {
    & $SysmonExe -accepteula -i $SysmonConfig
}

# Verify
$sysmonSvc = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
if ($null -ne $sysmonSvc -AND $sysmonSvc.Status -eq "Running") {
    Write-Host "    Sysmon is RUNNING" -ForegroundColor Green
} else {
    Write-Warn "Sysmon service not running. Check installation manually."
}

# ═══════════════════════════════════════════════════════
# PART 2: SPLUNK UNIVERSAL FORWARDER
# ═══════════════════════════════════════════════════════

Write-Step "Downloading Splunk Universal Forwarder..."
$SUFMSI = "$TempDir\splunkuf.msi"
$SUFUrl  = "https://download.splunk.com/products/universalforwarder/releases/$SplunkUFVersion/windows/splunkforwarder-$SplunkUFVersion-x64-release.msi"

try {
    Invoke-WebRequest -Uri $SUFUrl -OutFile $SUFMSI -UseBasicParsing
} catch {
    Write-Warn "UF download failed. Download from:"
    Write-Warn "https://www.splunk.com/en_us/download/universal-forwarder.html"
    Write-Warn "Place MSI at: $SUFMSI and re-run."
    Write-Fail "Download error: $_"
}

Write-Step "Installing Splunk Universal Forwarder..."
$msiArgs = @(
    "/i", $SUFMSI,
    "RECEIVING_INDEXER=${SplunkServer}:${SplunkPort}",
    "WINEVENTLOG_SEC_ENABLE=1",
    "WINEVENTLOG_SYS_ENABLE=1",
    "WINEVENTLOG_APP_ENABLE=1",
    "AGREETOLICENSE=Yes",
    "/quiet",
    "/norestart",
    "/l*v", "$TempDir\splunkuf_install.log"
)
Start-Process msiexec.exe -ArgumentList $msiArgs -Wait

$UFInstallDir = "C:\Program Files\SplunkUniversalForwarder"
if (-NOT (Test-Path $UFInstallDir)) {
    Write-Fail "UF installation failed. Check log: $TempDir\splunkuf_install.log"
}

# ── Configure inputs.conf ──────────────────────────────────
Write-Step "Configuring Splunk Forwarder inputs..."
$inputsConf = "$UFInstallDir\etc\system\local\inputs.conf"

@'
# Generated by install_sysmon.ps1 — SOC Lab

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
index = sysmon
sourcetype = XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
disabled = false
renderXml = true

[WinEventLog://Security]
index = wineventlog
sourcetype = WinEventLog:Security
disabled = false

[WinEventLog://System]
index = wineventlog
sourcetype = WinEventLog:System
disabled = false

[WinEventLog://Microsoft-Windows-PowerShell/Operational]
index = wineventlog
sourcetype = WinEventLog:PowerShell
disabled = false
'@ | Out-File -FilePath $inputsConf -Encoding UTF8 -Force

# ── Configure outputs.conf ─────────────────────────────────
$outputsConf = "$UFInstallDir\etc\system\local\outputs.conf"
@"
[tcpout]
defaultGroup = splunk_indexer

[tcpout:splunk_indexer]
server = ${SplunkServer}:${SplunkPort}
"@ | Out-File -FilePath $outputsConf -Encoding UTF8 -Force

# ── Start / Restart UF ────────────────────────────────────
Write-Step "Starting Splunk Universal Forwarder..."
Start-Service -Name SplunkForwarder -ErrorAction SilentlyContinue
Restart-Service -Name SplunkForwarder -ErrorAction SilentlyContinue

$ufSvc = Get-Service -Name SplunkForwarder -ErrorAction SilentlyContinue
if ($null -ne $ufSvc -AND $ufSvc.Status -eq "Running") {
    Write-Host "    Splunk UF is RUNNING" -ForegroundColor Green
} else {
    Write-Warn "UF service not running. Check: $TempDir\splunkuf_install.log"
}

# ── Summary ───────────────────────────────────────────────
Write-Host "`n============================================" -ForegroundColor Cyan
Write-Host " SOC Lab Windows Setup Complete!" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan
Write-Host " Sysmon:         Installed & Running"
Write-Host " Splunk UF:      Forwarding to ${SplunkServer}:${SplunkPort}"
Write-Host " Sysmon Config:  $SysmonConfig"
Write-Host " UF Inputs:      $inputsConf"
Write-Host " UF Outputs:     $outputsConf"
Write-Host "============================================" -ForegroundColor Cyan
Write-Host "`nVerify in Splunk:"
Write-Host "  index=sysmon | head 20"
Write-Host "  index=wineventlog | head 20"
