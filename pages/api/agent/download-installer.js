/**
 * GET /api/agent/download-installer?uid=...&agentId=...&token=...
 *
 * Returns a ready-to-run install.ps1 PowerShell script that:
 *   1. Creates C:\ProgramData\SEC\
 *   2. Writes sec_agent_config.json with embedded credentials
 *   3. Downloads sec-agent.exe from GitHub Releases
 *   4. Registers it as the Windows Service "SECAgent" (start= auto)
 *   5. Starts the service immediately
 *
 * The script is pre-configured with the caller's credentials — do not share it.
 */

export default function handler(req, res) {
  if (req.method !== 'GET') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const { uid, agentId, token } = req.query;

  if (!uid || !agentId || !token) {
    return res.status(400).json({ error: 'Missing uid, agentId, or token' });
  }

  const apiUrl      = process.env.NEXT_PUBLIC_APP_URL || 'http://localhost:3000';
  const agentExeUrl = 'https://github.com/sec-platform/agent/releases/latest/download/sec-agent.exe';

  // NOTE: This is a JS template literal. Only ${uid}, ${agentId}, ${token},
  // ${apiUrl}, ${agentExeUrl} are JS substitutions. All PowerShell variables
  // use $PsVar or $PsVar syntax and are NOT substituted by JS.
  // Backticks inside the PS1 are written as \` so JS template parsing is safe.
  const script = `#Requires -RunAsAdministrator
<#
.SYNOPSIS
    SEC Agent Installer — pre-configured for your account.
    WARNING: Do NOT share this file — it contains your private credentials.

.DESCRIPTION
    Downloads the SEC Network Agent binary, writes your configuration to
    C:\\ProgramData\\SEC\\, then registers and starts a Windows Service
    (SECAgent) that heartbeats to your security dashboard every 60 seconds.

.EXAMPLE
    # Open PowerShell as Administrator, then run:
    .\\install.ps1

.NOTES
    If execution is blocked by policy, run first:
    Set-ExecutionPolicy -Scope Process Bypass
#>

Set-StrictMode -Off
$ErrorActionPreference = 'Stop'

# ═══════════════════════════════════════════════════════════════════════════
#  Pre-configured credentials  (DO NOT SHARE THIS FILE)
# ═══════════════════════════════════════════════════════════════════════════
$Uid      = '${uid}'
$AgentId  = '${agentId}'
$Token    = '${token}'
$ApiUrl   = '${apiUrl}'
$Subnet   = '192.168.1.0/24'

# ═══════════════════════════════════════════════════════════════════════════
#  Installer settings
# ═══════════════════════════════════════════════════════════════════════════
$AgentExeUrl    = '${agentExeUrl}'
$InstallDir     = 'C:\\ProgramData\\SEC'
$ExePath        = $InstallDir + '\\sec-agent.exe'
$ConfigPath     = $InstallDir + '\\sec_agent_config.json'
$LogPath        = $InstallDir + '\\sec_agent.log'
$ServiceName    = 'SECAgent'
$ServiceDisplay = 'SEC Network Agent'
$ServiceDesc    = 'SEC Platform internal network agent. Sends heartbeat and telemetry to your SEC security dashboard.'

# ═══════════════════════════════════════════════════════════════════════════
#  Helpers
# ═══════════════════════════════════════════════════════════════════════════
function Write-Banner {
    Write-Host ''
    Write-Host '  ╔══════════════════════════════════════════╗' -ForegroundColor Cyan
    Write-Host '  ║        SEC Agent Installer v1.0          ║' -ForegroundColor Cyan
    Write-Host '  ╚══════════════════════════════════════════╝' -ForegroundColor Cyan
    Write-Host ''
}

function Write-Step([int]$n, [string]$msg) {
    Write-Host ("  [{0}/4] {1}" -f $n, $msg) -ForegroundColor Yellow
}

function Write-OK([string]$msg) {
    Write-Host ("        OK  {0}" -f $msg) -ForegroundColor Green
}

function Write-Info([string]$msg) {
    Write-Host ("        {0}" -f $msg) -ForegroundColor Gray
}

# ═══════════════════════════════════════════════════════════════════════════
#  Main installation
# ═══════════════════════════════════════════════════════════════════════════
Write-Banner

# ── 1. Create install directory ─────────────────────────────────────────────
Write-Step 1 'Creating install directory...'
if (-not (Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}
Write-OK $InstallDir

# ── 2. Write config.json ────────────────────────────────────────────────────
Write-Step 2 'Writing configuration...'

$cfgObj = [ordered]@{
    api_url  = $ApiUrl
    uid      = $Uid
    agent_id = $AgentId
    token    = $Token
    subnet   = $Subnet
}
$cfgObj | ConvertTo-Json -Depth 2 | Set-Content -Path $ConfigPath -Encoding UTF8
Write-OK $ConfigPath

# ── 3. Download sec-agent.exe ───────────────────────────────────────────────
Write-Step 3 'Downloading SEC Agent binary...'
Write-Info $AgentExeUrl

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest -Uri $AgentExeUrl -OutFile $ExePath -UseBasicParsing
    $sizeMB = [math]::Round((Get-Item $ExePath).Length / 1MB, 1)
    Write-OK ("Downloaded ({0} MB) -> {1}" -f $sizeMB, $ExePath)
}
catch {
    Write-Host ''
    Write-Host '  [!] Download failed:' -ForegroundColor Red
    Write-Host ("      {0}" -f $_) -ForegroundColor Red
    Write-Host ("      Place sec-agent.exe manually at: {0}" -f $ExePath) -ForegroundColor Yellow
    Write-Host '      Then re-run this script to register the service.' -ForegroundColor Yellow
    Write-Host ''
    exit 1
}

# ── 4. Register + start Windows Service ────────────────────────────────────
Write-Step 4 'Registering Windows Service...'

$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existingSvc) {
    Write-Info 'Removing existing service registration...'
    if ($existingSvc.Status -eq 'Running') {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }
    & sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}

# sc.exe requires a space after = for each parameter
# binPath must quote the exe path (and optional args) in case of spaces
$binPath = '"' + $ExePath + '" -config "' + $ConfigPath + '"'
& sc.exe create $ServiceName binPath= $binPath DisplayName= $ServiceDisplay start= auto | Out-Null
& sc.exe description $ServiceName $ServiceDesc | Out-Null

Write-Info 'Starting service...'
& sc.exe start $ServiceName | Out-Null
Start-Sleep -Seconds 3

$svc     = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
$running = $svc -and ($svc.Status -eq 'Running')

Write-Host ''
if ($running) {
    Write-Host '  ╔══════════════════════════════════════════╗' -ForegroundColor Green
    Write-Host '  ║   SEC Agent installed and running!       ║' -ForegroundColor Green
    Write-Host '  ╚══════════════════════════════════════════╝' -ForegroundColor Green
    Write-Host ''
    Write-Host ("  Service  : {0}" -f $ServiceName)    -ForegroundColor Gray
    Write-Host '  Status   : Running'                   -ForegroundColor Green
    Write-Host ("  Binary   : {0}" -f $ExePath)         -ForegroundColor Gray
    Write-Host ("  Config   : {0}" -f $ConfigPath)      -ForegroundColor Gray
    Write-Host ("  Log      : {0}" -f $LogPath)         -ForegroundColor Gray
    Write-Host ("  Platform : {0}" -f $ApiUrl)          -ForegroundColor Cyan
    Write-Host ''
    Write-Host '  The agent heartbeats every 60 s.' -ForegroundColor Gray
    Write-Host '  View live status in your SEC Agent dashboard.' -ForegroundColor Gray
}
else {
    Write-Host '  [!] Service may not have started. Check with:' -ForegroundColor Yellow
    Write-Host ("      Get-Service {0}" -f $ServiceName)           -ForegroundColor Gray
    Write-Host ("      Get-Content '{0}' -Tail 50" -f $LogPath)    -ForegroundColor Gray
}

Write-Host ''
Write-Host '  Management commands:' -ForegroundColor DarkGray
Write-Host ("    Stop      : Stop-Service {0}" -f $ServiceName)          -ForegroundColor DarkGray
Write-Host ("    Start     : Start-Service {0}" -f $ServiceName)         -ForegroundColor DarkGray
Write-Host ("    Logs      : Get-Content '{0}' -Tail 50" -f $LogPath)    -ForegroundColor DarkGray
Write-Host ("    Uninstall : sc.exe delete {0}" -f $ServiceName)         -ForegroundColor DarkGray
Write-Host ''
`;

  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="install.ps1"');
  return res.status(200).send(script);
}
