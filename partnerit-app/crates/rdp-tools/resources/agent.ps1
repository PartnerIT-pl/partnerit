# agent.ps1: the PowerShell worker of the tmux_rdp_exec tool (PartnerIT; port of agent.ps1 of the win-rdp skill).
#
# Started ONCE in the RDP session (the application presses Win+R and types:
#   powershell -ExecutionPolicy Bypass -WindowStyle Minimized -File \\tsclient\ai\agent.ps1
# ). The window is minimised: nobody has to watch it or keep it active.
#
# Loop: every 300 ms it reads new lines of the ledger \\tsclient\ai\queue.txt (the application appends the id of each
# job and the generation of the worker it is for AFTER it has written the file queue\<id>.<generation>.job) and
# claims the job by renaming it to .ps1 (atomic, so two workers never run it twice). A ledger instead of listing the
# directory: Windows keeps the listing of a network directory in a cache for about 10 s, so new .job files showed up
# late; the listing stays as a fallback every 5 s. The job runs dot-sourced in the worker's OWN session (cd,
# variables and modules survive from one exec to the next, as in one console) and writes its output to
# \\tsclient\ai\<id>.out and its exit code to <id>.done. A separate thread (runspace) refreshes agent.alive every
# second (heartbeat: "<epoch_s> <generation> <pid> idle|busy:<id>"), also during a long command, so the application
# can tell a busy worker from a dead one.
#
# Generation: the application writes a new id to agent.gen at every worker start (<epoch_s>-<8 hex digits>); the
# worker remembers its own at start and ENDS when the id changes (a new worker after a hung command, a stop). It takes
# only the jobs that carry its own generation. The heartbeat thread watches the file: a worker that hangs on a command
# and was replaced stops writing the heartbeat, which is the new worker's then, and ends after its command.
#
# Variable names start with __ai: jobs run in the same scope, so ordinary names ($job, $out, $share) could be overwritten
# by the user's command.
#
# The file names and markers below are the constants of crates/rdp-tools/src/worker.rs (checked by its tests).
param([string]$Share = '\\tsclient\ai')

# The heartbeat (thread below) overwrites the bytes in place and only then truncates the file: WriteAllText truncates
# first and writes the data with a separate operation; over the redirected drive that gap lasted up to half a second
# and the reader saw an empty file. The fields "<epoch> <generation>" have a fixed length and come first.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$__aiShare = $Share
$__aiPerson = $false
$__aiQueue = Join-Path $__aiShare 'queue'
$__aiLedger = Join-Path $__aiShare 'queue.txt'
$__aiGenFile = Join-Path $__aiShare 'agent.gen'
$__aiAlive = Join-Path $__aiShare 'agent.alive'
$__aiGen = Get-Content $__aiGenFile -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $__aiGen) { $__aiGen = '0' }
try { $Host.UI.RawUI.WindowTitle = "PartnerIT: PowerShell worker for tmux_rdp_exec (generation $__aiGen) - do not close" } catch {}
# The heartbeat in its own thread: the main loop can be busy with a command for minutes, and the file must stay fresh.
$__aiSync = [hashtable]::Synchronized(@{ job = ''; stop = $false; gen = $__aiGen; pid = $PID; alive = $__aiAlive; genFile = $__aiGenFile; next = '' })
$__aiRs = [runspacefactory]::CreateRunspace(); $__aiRs.Open(); $__aiRs.SessionStateProxy.SetVariable('sync', $__aiSync)
$__aiBeatPs = [powershell]::Create(); $__aiBeatPs.Runspace = $__aiRs
[void]$__aiBeatPs.AddScript({
  function W([string]$p, [string]$t) {
    $b = [Text.Encoding]::ASCII.GetBytes($t)
    $fs = [IO.File]::Open($p, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
    try { $fs.Write($b, 0, $b.Length); $fs.SetLength($b.Length) } finally { $fs.Close() }
  }
  $genAt = 0
  while (-not $sync.stop) {
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if (($now - $genAt) -ge 3) {   # every 3 s: every read over the redirected drive costs
      $genAt = $now
      $cur = Get-Content $sync.genFile -ErrorAction SilentlyContinue | Select-Object -First 1
      if ($cur -and $cur -ne $sync.gen) { $sync.next = [string]$cur }
    }
    # Replaced: the file belongs to the next worker. After a 'stop' this one goes on until its command has ended.
    if ($sync.next -and $sync.next -ne 'stop') { return }
    $st = if ($sync.job) { "busy:$($sync.job)" } else { 'idle' }
    try { W $sync.alive "$now $($sync.gen) $($sync.pid) $st`n" } catch {}
    Start-Sleep -Milliseconds 1000
  }
  try { W $sync.alive "0000000000 $($sync.gen) $($sync.pid) exit`n" } catch {}
})
$__aiBeatHandle = $__aiBeatPs.BeginInvoke()
# The ledger is read from where it was at start (earlier entries are jobs already done, or removed by the application
# after their time limit); an unfinished line waits for the rest.
$__aiPos = 0
try { $__aiPos = (Get-Item $__aiLedger -ErrorAction Stop).Length } catch {}
$__aiPending = New-Object System.Collections.Queue
$__aiTail = ''
$__aiScanAt = 0
# For the application's own scripts (key.ps1, password.ps1, clean.ps1): set, so that reading them is no error after a job
# ran Set-StrictMode, which stays in this scope.
$__aiRsa = $null
$__aiKept = $null
# `finally`, so that the last heartbeat says that the worker ended also when the script is stopped (Ctrl+C, and a closed
# window as far as Windows leaves the time for it). A killed process says nothing; its heartbeat grows old.
try {
while ($true) {
  if ($__aiSync.next) { break }
  $__aiNow = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  if ($__aiPending.Count -eq 0) {
    try {
      $__aiFs = [IO.File]::Open($__aiLedger, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
      try {
        if ($__aiFs.Length -lt $__aiPos) { $__aiPos = 0; $__aiTail = '' }   # the ledger was created anew
        if ($__aiFs.Length -gt $__aiPos) {
          [void]$__aiFs.Seek($__aiPos, [IO.SeekOrigin]::Begin)
          $__aiBuf = New-Object byte[] ($__aiFs.Length - $__aiPos)
          $__aiRead = $__aiFs.Read($__aiBuf, 0, $__aiBuf.Length)
          $__aiPos += $__aiRead
          $__aiText = $__aiTail + [Text.Encoding]::ASCII.GetString($__aiBuf, 0, $__aiRead)
          $__aiLines = $__aiText -split "`n"
          $__aiTail = $__aiLines[-1]
          foreach ($__aiL in $__aiLines[0..($__aiLines.Length - 2)]) { $__aiL = $__aiL.Trim() -split ' '; if ($__aiL.Length -eq 2 -and $__aiL[1] -eq $__aiGen) { $__aiPending.Enqueue($__aiL[0]) } }
        }
      } finally { $__aiFs.Close() }
    } catch {}
  }
  if ($__aiPending.Count -eq 0 -and ($__aiNow - $__aiScanAt) -ge 5) {
    # Fallback: jobs whose id did not arrive through the ledger (for example the ledger disappeared).
    $__aiScanAt = $__aiNow
    try { Get-ChildItem -Path $__aiQueue -Filter "*.$__aiGen.job" -ErrorAction Stop | Sort-Object Name | ForEach-Object { $__aiPending.Enqueue(($_.Name -split '\.')[0]) } } catch {}
  }
  if ($__aiPending.Count -eq 0) { Start-Sleep -Milliseconds 300; continue }
  $__aiId = [string]$__aiPending.Dequeue()
  $__aiScript = Join-Path $__aiQueue "$__aiId.ps1"
  # No .job file = the application removed the job after its time limit (or another worker claimed it): skip.
  try { Rename-Item -Path (Join-Path $__aiQueue "$__aiId.$__aiGen.job") -NewName "$__aiId.ps1" -ErrorAction Stop } catch { continue }
  $__aiOut = Join-Path $__aiShare "$__aiId.out"
  # $global:__airc = 1 BEFORE the run: a parse error stops the dot-source, and the job sets the code itself only
  # when it reaches its last line.
  $global:__airc = 1
  # The person's command (its id is one digit longer: new_person_job_id in worker.rs) may stay in $Error when it fails; no
  # other command finds it there.
  if ($__aiId.Length -gt 15) { $__aiPerson = $true } elseif ($__aiPerson) { $Error.Clear(); $__aiPerson = $false }
  $__aiSync.job = $__aiId
  try { . $__aiScript *>&1 | Out-String -Width 300 | Out-File $__aiOut -Encoding utf8 }
  catch { $_ | Out-String -Width 300 | Out-File $__aiOut -Encoding utf8 }
  $global:__airc | Out-File (Join-Path $__aiShare "$__aiId.done") -Encoding utf8
  $__aiSync.job = ''
  # The .ps1 file is removed by the application (free on the workstation side); here it would cost one more operation.
}
} finally {
  $__aiSync.stop = $true
  try { $__aiBeatPs.EndInvoke($__aiBeatHandle) } catch {}
  $__aiRs.Close()
}
