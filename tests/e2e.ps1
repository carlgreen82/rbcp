<#
.SYNOPSIS
  End-to-end tests for rbcp, for Windows (PowerShell 5.1 or 7+).
  Also runs under PowerShell 7 on Linux and macOS.

.DESCRIPTION
  Covers: local copy (TCP and QUIC), standalone server push and pull over TCP
  and QUIC, wrong-key and root-escape rejection, and interrupt + resume.
  With -SshTarget it also tests SSH mode against a real SSH server
  (e.g. the Windows OpenSSH Server on localhost).

.EXAMPLE
  .\tests\e2e.ps1
  .\tests\e2e.ps1 -SshTarget "$env:USERNAME@localhost"
  .\tests\e2e.ps1 -Bin C:\tools\rbcp.exe
#>
param(
    [string]$Bin,          # path to rbcp(.exe); default: build target\release\rbcp
    [string]$SshTarget,    # optional: user@host for SSH-mode tests
    [string]$RemoteCmd,    # optional: rbcp path on the SSH host (passed as -T)
    [int]$Port = 5077
)

$ErrorActionPreference = 'Continue'   # native stderr must not abort the script
$onWindows = ($env:OS -eq 'Windows_NT')
$repo = Split-Path -Parent $PSScriptRoot

if (-not $Bin) {
    Push-Location $repo
    cargo build --release
    $code = $LASTEXITCODE
    Pop-Location
    if ($code -ne 0) { Write-Host "cargo build failed" -ForegroundColor Red; exit 1 }
    $Bin = Join-Path $repo 'target/release/rbcp'
}
if ($onWindows -and -not $Bin.EndsWith('.exe') -and (Test-Path "$Bin.exe")) { $Bin = "$Bin.exe" }
if (-not (Test-Path -LiteralPath $Bin)) { Write-Host "rbcp binary not found: $Bin" -ForegroundColor Red; exit 1 }
$Bin = (Resolve-Path -LiteralPath $Bin).Path
Write-Host "Testing $Bin"

$script:failed = 0
function Check([string]$Name, [bool]$Ok) {
    if ($Ok) { Write-Host "PASS: $Name" -ForegroundColor Green }
    else { Write-Host "FAIL: $Name" -ForegroundColor Red; $script:failed++ }
}

# Run rbcp with the given arguments; returns its exit code.
# (A simple function, so arguments like -q and -r pass straight through.)
function Invoke-Rbcp {
    & $script:Bin @args | Out-Host
    return $LASTEXITCODE
}

function Quote([string]$s) { return '"' + $s + '"' }

function New-RandomFile([string]$Path, [long]$Size) {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $fs = [System.IO.File]::Create($Path)
    try {
        $buf = New-Object byte[] (1MB)
        $left = $Size
        while ($left -gt 0) {
            $n = [int][Math]::Min($left, [long]$buf.Length)
            $rng.GetBytes($buf)
            $fs.Write($buf, 0, $n)
            $left -= $n
        }
    } finally { $fs.Dispose(); $rng.Dispose() }
}

function Get-TreeHashes([string]$Dir) {
    $root = (Resolve-Path -LiteralPath $Dir).Path.TrimEnd('\', '/')
    $map = @{}
    Get-ChildItem -LiteralPath $root -Recurse -File | ForEach-Object {
        $rel = $_.FullName.Substring($root.Length).TrimStart('\', '/').Replace('\', '/')
        $map[$rel] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
    }
    return $map
}

# True if directory $B has exactly the same files (paths and contents) as $A.
function Test-SameTree([string]$A, [string]$B) {
    if (-not (Test-Path -LiteralPath $B)) { return $false }
    $ha = Get-TreeHashes $A
    $hb = Get-TreeHashes $B
    if ($ha.Count -ne $hb.Count) { return $false }
    foreach ($k in $ha.Keys) { if ($hb[$k] -ne $ha[$k]) { return $false } }
    return $true
}

function Test-SameFile([string]$A, [string]$B) {
    if (-not (Test-Path -LiteralPath $B)) { return $false }
    return (Get-FileHash -LiteralPath $A).Hash -eq (Get-FileHash -LiteralPath $B).Hash
}

# ---------------------------------------------------------------- test data
$T = Join-Path ([System.IO.Path]::GetTempPath()) ("rbcp-e2e-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
$src = Join-Path $T 'src'
$data = Join-Path $src 'data'
$remote = Join-Path $T 'remote'
New-Item -ItemType Directory -Force -Path (Join-Path $data 'sub/deep'), $remote | Out-Null
Write-Host "Working in $T"

$big = Join-Path $data 'big.bin'
New-RandomFile $big 100MB
$r = New-Object System.Random
for ($i = 1; $i -le 40; $i++) { New-RandomFile (Join-Path $data "sub/f$i.dat") ($r.Next(0, 200000)) }
New-Item -ItemType File -Path (Join-Path $data 'sub/deep/empty.txt') | Out-Null
Set-Content -LiteralPath (Join-Path $data 'sub/deep/hello.txt') -Value 'hello from rbcp'

$server = $null
try {
    # ------------------------------------------------------------ local copies
    $dst = Join-Path $T 'local'
    $c = Invoke-Rbcp -q -r -e -s 8 $data $dst
    Check 'local copy (TCP)' (($c -eq 0) -and (Test-SameTree $data $dst))

    $dst = Join-Path $T 'local-quic'
    $c = Invoke-Rbcp -q -t quic -r -e -s 8 $data $dst
    Check 'local copy (QUIC)' (($c -eq 0) -and (Test-SameTree $data $dst))

    # ------------------------------------------------------------ standalone server
    $keyFile = Join-Path $T 'rbcp.key'
    $badKey = Join-Path $T 'bad.key'
    Set-Content -LiteralPath $keyFile -Value ((& $Bin keygen) | Out-String).Trim() -Encoding ascii
    Set-Content -LiteralPath $badKey -Value ((& $Bin keygen) | Out-String).Trim() -Encoding ascii

    $srvLog = Join-Path $T 'server.log'
    $server = Start-Process -FilePath $Bin -PassThru -NoNewWindow -RedirectStandardError $srvLog `
        -ArgumentList @('serve', '--listen', "127.0.0.1:$Port", '-k', (Quote $keyFile), '--root', (Quote $remote))
    Start-Sleep -Seconds 1
    Check 'server started' (-not $server.HasExited)

    $url = "rbcp://127.0.0.1:$Port"
    $c = Invoke-Rbcp -q -r -e -k $keyFile $data "$url/direct"
    Check 'direct push (TCP)' (($c -eq 0) -and (Test-SameTree $data (Join-Path $remote 'direct')))

    $pulled = Join-Path $T 'pulled'
    New-Item -ItemType Directory -Path $pulled | Out-Null
    $c = Invoke-Rbcp -q -r -e -k $keyFile "$url/direct" "$pulled/"
    Check 'direct pull (TCP)' (($c -eq 0) -and (Test-SameTree $data (Join-Path $pulled 'direct')))

    $c = Invoke-Rbcp -q -r -e -t quic -k $keyFile $data "$url/qdirect"
    Check 'direct push (QUIC)' (($c -eq 0) -and (Test-SameTree $data (Join-Path $remote 'qdirect')))

    $qpulled = Join-Path $T 'qpulled'
    New-Item -ItemType Directory -Path $qpulled | Out-Null
    $c = Invoke-Rbcp -q -r -e -t quic -k $keyFile "$url/qdirect" "$qpulled/"
    Check 'direct pull (QUIC)' (($c -eq 0) -and (Test-SameTree $data (Join-Path $qpulled 'qdirect')))

    Write-Host "(the next three tests expect an error message)" -ForegroundColor DarkGray
    $c = Invoke-Rbcp -q -k $badKey $big "$url/x"
    Check 'wrong key rejected (TCP)' ($c -ne 0)
    $c = Invoke-Rbcp -q -t quic -k $badKey $big "$url/x"
    Check 'wrong key rejected (QUIC)' ($c -ne 0)
    $c = Invoke-Rbcp -q -k $keyFile $big "$url/../x"
    Check 'root escape rejected' ($c -ne 0)

    # ------------------------------------------------------------ compression
    $log = Join-Path $data 'app.log'
    $line = "2026-12-05T10:00:00Z INFO [api] request completed in 12ms`n"
    [System.IO.File]::WriteAllText($log, ($line * 400000))
    $dst = Join-Path $T 'clocal'
    $c = Invoke-Rbcp -q -c -r -e $data $dst
    Check 'compressed local copy (mixed data)' (($c -eq 0) -and (Test-SameTree $data $dst))
    $cpull = Join-Path $T 'cpull'
    New-Item -ItemType Directory -Path $cpull | Out-Null
    $c = Invoke-Rbcp -q -t quic -c -r -e -k $keyFile "$url/qdirect" "$cpull/"
    Check 'compressed quic pull' (($c -eq 0) -and (Test-SameTree (Join-Path $remote 'qdirect') (Join-Path $cpull 'qdirect')))

    # ------------------------------------------------------------ interrupt + resume
    foreach ($transport in @('tcp', 'quic')) {
        $res = Join-Path $T "resume-$transport"
        New-Item -ItemType Directory -Path $res | Out-Null
        $p = Start-Process -FilePath $Bin -PassThru -NoNewWindow `
            -ArgumentList @('-q', '-t', $transport, '-x', '40M', (Quote $big), (Quote $res))
        Start-Sleep -Milliseconds 1500
        if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
        $p.WaitForExit()
        $state = Join-Path $res 'big.bin.rbcp-state'
        $hadState = Test-Path -LiteralPath $state
        $c = Invoke-Rbcp -q -a -e -t $transport $big $res
        $ok = ($c -eq 0) -and $hadState -and (Test-SameFile $big (Join-Path $res 'big.bin')) -and -not (Test-Path -LiteralPath $state)
        Check "interrupt + resume ($transport)" $ok
    }

    # ------------------------------------------------------------ optional SSH mode
    if ($SshTarget) {
        $tArgs = @()
        if ($RemoteCmd) { $tArgs = @('-T', $RemoteCmd) }
        $rdir = 'rbcp-e2e-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        foreach ($transport in @('tcp', 'quic')) {
            $c = Invoke-Rbcp -q -r -e -t $transport @tArgs $data "${SshTarget}:$rdir-$transport/"
            $back = Join-Path $T "ssh-back-$transport"
            New-Item -ItemType Directory -Path $back | Out-Null
            $c2 = Invoke-Rbcp -q -r -e -t $transport @tArgs "${SshTarget}:$rdir-$transport/data" "$back/"
            Check "ssh push + pull ($transport)" (($c -eq 0) -and ($c2 -eq 0) -and (Test-SameTree $data (Join-Path $back 'data')))
        }
        Write-Host "Note: left test folders $rdir-tcp and $rdir-quic in the remote home directory." -ForegroundColor DarkGray
    }
}
finally {
    if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id -Force }
    Start-Sleep -Milliseconds 300
    Remove-Item -LiteralPath $T -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:failed -gt 0) {
    Write-Host "$($script:failed) test(s) FAILED" -ForegroundColor Red
    exit 1
}
Write-Host "all tests passed" -ForegroundColor Green
exit 0
