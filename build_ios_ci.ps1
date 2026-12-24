<#
.SYNOPSIS
    LumaIOS 一键发布与远程 CI 闭环验证工具（低 Token、结构化结果）。
    仅用于 LumaIOS；严禁将 Luma 或 LumaAndroid 推送至 GitHub。

.DESCRIPTION
    将 LumaIOS 的「可选提交 -> rust-core 本地预检 -> 推送 GitHub -> 静默等待 macOS Actions
    (含 runner 容量分配失败自动重试) -> 校验并原子下载 Luma-unsigned.ipa / 提取精简失败诊断」
    封装为单一工具调用，避免多轮手工命令与刷屏日志消耗 Token。

    退出码：
      0 = CI 通过且 Luma-unsigned.ipa 已下载并校验完整
      1 = 预检失败、编译/单测/打包失败或产物下载失败（可立即按 DIAGNOSTICS 修复后重跑）
      2 = GitHub macOS runner 基础设施故障或等待超时（非代码缺陷，可用 -Trigger 重试）

.EXAMPLE
    .\build_ios_ci.ps1 -Push
    .\build_ios_ci.ps1 -CommitMessage "fix(capture): converge point focus under anti-blur"
    .\build_ios_ci.ps1 -Trigger
    .\build_ios_ci.ps1 -RunId 51521308610 -Json
#>
[CmdletBinding()]
param(
    [switch]$Push,
    [string]$CommitMessage = "",
    [switch]$Trigger,
    [switch]$SkipRustCheck,
    [long]$RunId = 0,
    [int]$PollSeconds = 12,
    [int]$TimeoutMinutes = 45,
    [int]$MaxInfraRetries = 1,
    [string]$OutputDir = (Join-Path $PSScriptRoot "build\ipa"),
    [switch]$Json
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

function Invoke-Cmd {
    param(
        [Parameter(Mandatory)][string]$File,
        [string[]]$Args = @()
    )
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $raw = & $File @Args 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    $stdout = [System.Collections.Generic.List[string]]::new()
    $stderr = [System.Collections.Generic.List[string]]::new()
    foreach ($item in @($raw)) {
        if ($item -is [System.Management.Automation.ErrorRecord]) {
            $stderr.Add($item.ToString())
        } elseif ($null -ne $item) {
            $stdout.Add($item.ToString())
        }
    }
    return [pscustomobject]@{
        ExitCode = $code
        StdOut   = ($stdout -join "`n")
        StdErr   = ($stderr -join "`n")
        Lines    = @($stdout)
        AllLines = @($stdout) + @($stderr)
    }
}

function Emit-Result {
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Payload
    )
    if ($Json) {
        [Console]::Out.WriteLine(($Payload | ConvertTo-Json -Depth 6 -Compress))
        return
    }
    foreach ($key in $Payload.Keys) {
        $val = $Payload[$key]
        if ($null -eq $val) { continue }
        if ($val -is [System.Array] -or $val -is [System.Collections.IList]) {
            $items = @($val)
            if ($items.Count -eq 0) { continue }
            [Console]::Out.WriteLine("${key}:")
            foreach ($line in $items) {
                [Console]::Out.WriteLine("  $line")
            }
        } else {
            $text = "$val"
            if ($text.Length -eq 0) { continue }
            [Console]::Out.WriteLine("${key}: $text")
        }
    }
}

function Format-Duration {
    param(
        [string]$StartIso,
        [string]$EndIso,
        [TimeSpan]$Fallback
    )
    try {
        if ($StartIso -and $EndIso) {
            $span = ([DateTimeOffset]::Parse($EndIso) - [DateTimeOffset]::Parse($StartIso))
            if ($span.TotalSeconds -ge 0) {
                $totalSec = [int][Math]::Round($span.TotalSeconds)
                $mins = [int][Math]::Floor($totalSec / 60)
                $secs = $totalSec % 60
                if ($mins -gt 0) { return ("{0}m{1:D2}s" -f $mins, $secs) }
                return "${secs}s"
            }
        }
    } catch { }
    $totalSec = [int][Math]::Round($Fallback.TotalSeconds)
    $mins = [int][Math]::Floor($totalSec / 60)
    $secs = $totalSec % 60
    if ($mins -gt 0) { return ("{0}m{1:D2}s" -f $mins, $secs) }
    return "${secs}s"
}

function Strip-LogPrefix {
    param([string]$Line)
    if ($null -eq $Line) { return "" }
    $clean = $Line -replace "`r", ""
    $clean = $clean -replace "\x1b\[[0-9;]*[A-Za-z]", ""
    $clean = $clean -replace "^[^\t]+\t[^\t]+\t\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z\s?", ""
    return $clean.Trim()
}

function Truncate-Line {
    param(
        [string]$Line,
        [int]$MaxLen = 320
    )
    if ($Line.Length -le $MaxLen) { return $Line }
    return ($Line.Substring(0, $MaxLen) + " ... [truncated; see FULL_LOG]")
}

function Get-RunsForCommit {
    param(
        [string]$RepoSlug,
        [string]$CommitSha
    )
    $res = Invoke-Cmd -File "gh" -Args @(
        "run", "list",
        "--repo", $RepoSlug,
        "--workflow", "ios.yml",
        "--commit", $CommitSha,
        "--limit", "10",
        "--json", "databaseId,status,conclusion,createdAt,event"
    )
    if ($res.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($res.StdOut)) {
        return @()
    }
    $parsed = $res.StdOut | ConvertFrom-Json
    return @($parsed | Sort-Object -Property databaseId -Descending)
}

function Get-RunDetail {
    param(
        [string]$RepoSlug,
        [long]$TargetRunId
    )
    $res = Invoke-Cmd -File "gh" -Args @(
        "run", "view", "$TargetRunId",
        "--repo", $RepoSlug,
        "--json", "databaseId,attempt,headSha,status,conclusion,url,createdAt,updatedAt,jobs"
    )
    if ($res.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($res.StdOut)) {
        return $null
    }
    return ($res.StdOut | ConvertFrom-Json)
}

function Get-CheckAnnotations {
    param(
        [string]$RepoSlug,
        [object]$RunObj
    )
    $list = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($job in @($RunObj.jobs)) {
        if (-not $job.databaseId) { continue }
        $res = Invoke-Cmd -File "gh" -Args @("api", "/repos/$RepoSlug/check-runs/$($job.databaseId)/annotations")
        if ($res.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($res.StdOut)) { continue }
        try {
            $anns = @($res.StdOut | ConvertFrom-Json)
            foreach ($a in $anns) {
                if ([string]::IsNullOrWhiteSpace($a.message)) { continue }
                $entry = "[$($a.annotation_level)] $($a.message.Trim())"
                if ($seen.Add($entry)) {
                    $list.Add((Truncate-Line -Line $entry -MaxLen 300))
                }
            }
        } catch { }
    }
    return @($list)
}

function Test-IsInfraRunnerFailure {
    param(
        [object]$RunObj,
        [string[]]$Annotations
    )
    if ($RunObj.conclusion -eq "success") { return $false }
    foreach ($ann in @($Annotations)) {
        if ($ann -match "(?i)not acquired by Runner|runner.*lost|could not be acquired") {
            return $true
        }
    }
    $jobs = @($RunObj.jobs)
    if ($jobs.Count -gt 0 -and $RunObj.conclusion -eq "failure") {
        $anyStep = $false
        foreach ($j in $jobs) {
            if (@($j.steps).Count -gt 0) {
                $anyStep = $true
                break
            }
        }
        if (-not $anyStep) { return $true }
    }
    return $false
}

function Extract-FailureDiagnostics {
    param(
        [string[]]$RawLines,
        [string[]]$FailedSteps
    )
    $cleaned = [System.Collections.Generic.List[string]]::new()
    foreach ($r in @($RawLines)) {
        $c = Strip-LogPrefix -Line $r
        if ([string]::IsNullOrWhiteSpace($c)) { continue }
        if ($c -match "appintentsmetadataprocessor|Using the first of multiple matching destinations:|IDETestOperationsObserverDebug") {
            continue
        }
        $cleaned.Add($c)
    }

    $isRustFailure = (@($FailedSteps) -join " ") -match "(?i)rust|clippy|cargo"
    $selected = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new()

    $addLine = {
        param([string]$text)
        $t = Truncate-Line -Line $text -MaxLen 320
        if ($seen.Add($t)) {
            $selected.Add($t)
        }
    }

    $executedLine = ""
    for ($i = 0; $i -lt $cleaned.Count; $i++) {
        $line = $cleaned[$i]
        if ($line -match "^Executed \d+ tests?, with [1-9]\d* failure") {
            $executedLine = $line
            continue
        }
        $matched = $false
        if ($line -match "(?i)(^|\s)(fatal\s+)?error(\[E\d+\])?:") { $matched = $true }
        elseif ($line -match "XCTAssert|Test Case .* failed|Failing tests:|\*\* (TEST|ARCHIVE|BUILD) FAILED \*\*|##\[error\]|Undefined symbols|ld: .*error|no such module|cannot find .* in scope|Process completed with exit code") { $matched = $true }
        elseif ($isRustFailure -and $line -match "^(warning:|error:|-->\s+\S+:\d+:\d+)") { $matched = $true }

        if ($matched) {
            & $addLine $line
            if (($i + 1) -lt $cleaned.Count) {
                $next = $cleaned[$i + 1]
                if ($next -match ":\d+:\d+:\s*note:|^\s*\^|-->\s+\S+:\d+:\d+") {
                    & $addLine $next
                }
            }
        }
    }
    if ($executedLine) {
        & $addLine $executedLine
    }

    if ($selected.Count -lt 3 -and $cleaned.Count -gt 0) {
        $startIdx = [Math]::Max(0, $cleaned.Count - 20)
        for ($i = $startIdx; $i -lt $cleaned.Count; $i++) {
            & $addLine $cleaned[$i]
        }
    }

    $bounded = [System.Collections.Generic.List[string]]::new()
    $charBudget = 3500
    $usedChars = 0
    foreach ($line in $selected) {
        if ($bounded.Count -ge 40) { break }
        if (($usedChars + $line.Length + 2) -gt $charBudget -and $bounded.Count -gt 0) { break }
        $bounded.Add($line)
        $usedChars += $line.Length + 2
    }
    return @($bounded)
}

function Extract-SuccessSummary {
    param(
        [string]$RepoSlug,
        [long]$TargetRunId
    )
    $testsLine = ""
    $swiftWarnings = [System.Collections.Generic.List[string]]::new()
    $seenWarn = [System.Collections.Generic.HashSet[string]]::new()

    $res = Invoke-Cmd -File "gh" -Args @("run", "view", "$TargetRunId", "--repo", $RepoSlug, "--log")
    if ($res.ExitCode -ne 0) {
        return [pscustomobject]@{
            Tests         = "unavailable"
            SwiftWarnings = -1
            WarningLines  = @()
        }
    }

    foreach ($raw in @($res.Lines)) {
        $line = Strip-LogPrefix -Line $raw
        if ($line -match "Executed \d+ tests?, with \d+ failures?.*") {
            $testsLine = $Matches[0].Trim()
        } elseif ($line -match "\.swift:\d+:\d+:\s*warning:") {
            $trimmed = Truncate-Line -Line $line.Trim() -MaxLen 260
            if ($seenWarn.Add($trimmed)) {
                $swiftWarnings.Add($trimmed)
            }
        }
    }

    return [pscustomobject]@{
        Tests         = $(if ($testsLine) { $testsLine } else { "passed (summary line not found)" })
        SwiftWarnings = $swiftWarnings.Count
        WarningLines  = @($swiftWarnings | Select-Object -First 5)
    }
}

function Download-And-VerifyIpa {
    param(
        [string]$RepoSlug,
        [long]$TargetRunId,
        [string]$TargetDir
    )
    New-Item -ItemType Directory -Force $TargetDir | Out-Null
    $stageDir = Join-Path $TargetDir (".tmp-ipa-" + $TargetRunId + "-" + ([Guid]::NewGuid().ToString("N").Substring(0, 8)))
    New-Item -ItemType Directory -Force $stageDir | Out-Null

    try {
        $dl = Invoke-Cmd -File "gh" -Args @(
            "run", "download", "$TargetRunId",
            "--repo", $RepoSlug,
            "--name", "Luma-unsigned-ipa",
            "--dir", $stageDir
        )
        if ($dl.ExitCode -ne 0) {
            throw ("gh run download 失败: " + ($dl.StdErr.Trim()))
        }

        $stagedIpa = Join-Path $stageDir "Luma-unsigned.ipa"
        if (-not (Test-Path $stagedIpa)) {
            throw "产物目录缺少 Luma-unsigned.ipa"
        }

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($stagedIpa)
        try {
            $hasApp = ($zip.Entries | Where-Object { $_.FullName -like "Payload/Luma.app/*" } | Select-Object -First 1) -ne $null
            if (-not $hasApp) {
                throw "下载的 Luma-unsigned.ipa 缺少 Payload/Luma.app/ 内容，产物可能损坏"
            }
        } finally {
            $zip.Dispose()
        }

        $finalIpa = Join-Path $TargetDir "Luma-unsigned.ipa"
        Move-Item -Path $stagedIpa -Destination $finalIpa -Force
        $item = Get-Item $finalIpa
        $sha256 = (Get-FileHash -Path $finalIpa -Algorithm SHA256).Hash

        return [pscustomobject]@{
            Path   = $item.FullName
            Bytes  = $item.Length
            SizeMB = ("{0:N2}" -f ($item.Length / 1MB))
            Sha256 = $sha256
        }
    } finally {
        if (Test-Path $stageDir) {
            Remove-Item -Recurse -Force $stageDir -ErrorAction SilentlyContinue
        }
    }
}

function Wait-ForCommitRun {
    param(
        [string]$RepoSlug,
        [string]$CommitSha,
        [long]$AfterRunId = 0L,
        [int]$Attempts = 20
    )
    for ($i = 0; $i -lt $Attempts; $i++) {
        Start-Sleep -Seconds 3
        $runs = Get-RunsForCommit -RepoSlug $RepoSlug -CommitSha $CommitSha
        $newer = @($runs | Where-Object { [long]$_.databaseId -gt $AfterRunId })
        if ($newer.Count -gt 0) {
            return [long]$newer[0].databaseId
        }
    }
    return 0L
}

function Emit-PreflightFail {
    param(
        [string]$Message,
        [string]$Commit = ""
    )
    $p = [ordered]@{
        RESULT       = "FAILED"
        FAILURE_KIND = "preflight_failed"
    }
    if ($Commit) { $p["COMMIT"] = $Commit }
    $p["ERROR"] = $Message
    Emit-Result $p
}

function Invoke-Main {
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

    # 1. Verify GitHub isolation guardrail (LumaIOS only)
    $remoteRes = Invoke-Cmd -File "git" -Args @("remote", "get-url", "origin")
    $remoteUrl = $remoteRes.StdOut.Trim()
    if ($remoteRes.ExitCode -ne 0 -or $remoteUrl -notmatch "github\.com[:/]([^/]+)/LumaIOS(\.git)?$") {
        Emit-PreflightFail "origin 必须指向 GitHub LumaIOS 仓库，当前值: '$remoteUrl'"
        return 1
    }
    $repoSlug = "$($Matches[1])/LumaIOS"

    $branchRes = Invoke-Cmd -File "git" -Args @("rev-parse", "--abbrev-ref", "HEAD")
    $branch = $branchRes.StdOut.Trim()
    if ($branchRes.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($branch) -or $branch -eq "HEAD") {
        Emit-PreflightFail "当前处于分离 HEAD 或无效分支状态，请先切回具名分支（如 main）。"
        return 1
    }

    $doPush = [bool]$Push -or (-not [string]::IsNullOrWhiteSpace($CommitMessage))
    $targetRunId = $RunId
    $headSha = (Invoke-Cmd -File "git" -Args @("rev-parse", "HEAD")).StdOut.Trim()
    $shortSha = $headSha.Substring(0, [Math]::Min(7, $headSha.Length))

    if ($targetRunId -le 0) {
        # 2. Optional auto-commit when -CommitMessage is explicitly provided
        $statusRes = Invoke-Cmd -File "git" -Args @("status", "--porcelain")
        $isDirty = -not [string]::IsNullOrWhiteSpace($statusRes.StdOut)

        if (-not [string]::IsNullOrWhiteSpace($CommitMessage)) {
            if ($isDirty) {
                $addRes = Invoke-Cmd -File "git" -Args @("add", "-A")
                if ($addRes.ExitCode -ne 0) {
                    Emit-PreflightFail ("git add -A 失败: " + $addRes.StdErr.Trim())
                    return 1
                }
                if ((Invoke-Cmd -File "git" -Args @("diff", "--cached", "--quiet")).ExitCode -ne 0) {
                    $commitRes = Invoke-Cmd -File "git" -Args @("commit", "-m", $CommitMessage, "--quiet")
                    if ($commitRes.ExitCode -ne 0) {
                        Emit-PreflightFail ("git commit 失败: " + ($commitRes.StdErr + " " + $commitRes.StdOut).Trim())
                        return 1
                    }
                    $headSha = (Invoke-Cmd -File "git" -Args @("rev-parse", "HEAD")).StdOut.Trim()
                    $shortSha = $headSha.Substring(0, [Math]::Min(7, $headSha.Length))
                }
            }
        } elseif ($doPush -and $isDirty) {
            Emit-PreflightFail "工作区存在未提交改动，请先提交或使用 -CommitMessage '<msg>' 一键提交并推送。"
            return 1
        }

        # 3. Fast local rust-core preflight when rust-core/ changed relative to origin/<branch>
        $remoteRefRes = Invoke-Cmd -File "git" -Args @("rev-parse", "--verify", "refs/remotes/origin/$branch")
        $remoteShaBefore = if ($remoteRefRes.ExitCode -eq 0) { $remoteRefRes.StdOut.Trim() } else { "" }

        if ($doPush -and -not $SkipRustCheck -and (Test-Path (Join-Path $PSScriptRoot "rust-core\Cargo.toml"))) {
            $rustChanged = if ($remoteShaBefore) {
                -not [string]::IsNullOrWhiteSpace((Invoke-Cmd -File "git" -Args @("diff", "--name-only", "$remoteShaBefore..HEAD", "--", "rust-core")).StdOut)
            } else { $true }

            if ($rustChanged) {
                $cargoBin = if ($env:CARGO_HOME) { Join-Path $env:CARGO_HOME "bin" } else { Join-Path $HOME ".cargo\bin" }
                if (Test-Path (Join-Path $cargoBin "cargo.exe")) { $env:PATH = "$cargoBin;$env:PATH" }
                $cargoRes = Invoke-Cmd -File "cargo" -Args @("check", "--manifest-path", "rust-core/Cargo.toml", "--no-default-features", "--features", "mobile")
                if ($cargoRes.ExitCode -ne 0) {
                    Emit-Result ([ordered]@{
                        RESULT       = "FAILED"
                        FAILURE_KIND = "rust_preflight_failed"
                        COMMIT       = "$shortSha ($branch)"
                        DIAGNOSTICS  = (Extract-FailureDiagnostics -RawLines $cargoRes.AllLines -FailedSteps @("rust-core local cargo check"))
                        NEXT_ACTION  = "Fix the rust-core compilation error locally before pushing to GitHub."
                    })
                    return 1
                }
            }
        }

        # Snapshot highest existing run ID for HEAD before push/trigger to prevent stale-run latch
        $existingRunsBefore = Get-RunsForCommit -RepoSlug $repoSlug -CommitSha $headSha
        $minNewRunId = if ($existingRunsBefore.Count -gt 0) { [long]$existingRunsBefore[0].databaseId } else { 0L }

        # 4. Push to origin (LumaIOS only)
        $pushedNewCommit = $false
        if ($doPush) {
            $pushRes = Invoke-Cmd -File "git" -Args @("push", "-u", "origin", $branch, "--quiet")
            if ($pushRes.ExitCode -ne 0) {
                Emit-PreflightFail ("git push 失败: " + ($pushRes.StdErr + " " + $pushRes.StdOut).Trim()) "$shortSha ($branch)"
                return 1
            }
            $pushedNewCommit = ($remoteShaBefore -ne $headSha)
        }

        # 5. Locate or trigger GitHub Actions run cleanly
        if ($Trigger) {
            $wfRes = Invoke-Cmd -File "gh" -Args @("workflow", "run", "ios.yml", "--repo", $repoSlug, "--ref", $branch)
            if ($wfRes.ExitCode -ne 0) {
                Emit-PreflightFail ("gh workflow run 失败: " + ($wfRes.StdErr + " " + $wfRes.StdOut).Trim()) "$shortSha ($branch)"
                return 1
            }
            $targetRunId = Wait-ForCommitRun -RepoSlug $repoSlug -CommitSha $headSha -AfterRunId $minNewRunId
        } elseif ($pushedNewCommit) {
            $targetRunId = Wait-ForCommitRun -RepoSlug $repoSlug -CommitSha $headSha -AfterRunId $minNewRunId
            if ($targetRunId -le 0) {
                $wfRes = Invoke-Cmd -File "gh" -Args @("workflow", "run", "ios.yml", "--repo", $repoSlug, "--ref", $branch)
                if ($wfRes.ExitCode -eq 0) {
                    $targetRunId = Wait-ForCommitRun -RepoSlug $repoSlug -CommitSha $headSha -AfterRunId $minNewRunId
                }
            }
        } elseif ($existingRunsBefore.Count -gt 0) {
            $targetRunId = [long]$existingRunsBefore[0].databaseId
        } else {
            $wfRes = Invoke-Cmd -File "gh" -Args @("workflow", "run", "ios.yml", "--repo", $repoSlug, "--ref", $branch)
            if ($wfRes.ExitCode -eq 0) {
                $targetRunId = Wait-ForCommitRun -RepoSlug $repoSlug -CommitSha $headSha -AfterRunId 0L
            }
        }

        if ($targetRunId -le 0) {
            Emit-PreflightFail "未找到提交 $shortSha 对应的 GitHub Actions 运行记录，请确认分支已推送且 workflow 已启用。" "$shortSha ($branch)"
            return 1
        }
    }

    # 6. Quiet polling loop until completion (with bounded infra auto-retry)
    $deadline = [DateTimeOffset]::UtcNow.AddMinutes($TimeoutMinutes)
    $infraRetriesUsed = 0
    $consecutiveQueryErrors = 0
    $run = $null
    $annotations = @()

    while ($true) {
        $run = Get-RunDetail -RepoSlug $repoSlug -TargetRunId $targetRunId
        if ($null -eq $run) {
            $consecutiveQueryErrors++
            if ($consecutiveQueryErrors -ge 5) {
                Emit-Result ([ordered]@{
                    RESULT       = "FAILED"
                    FAILURE_KIND = "network_or_api_error"
                    COMMIT       = "$shortSha ($branch)"
                    RUN          = "#$targetRunId"
                    ERROR        = "连续 5 次查询 GitHub Actions 状态失败，请检查网络或 gh 登录状态。"
                })
                return 2
            }
            Start-Sleep -Seconds $PollSeconds
            continue
        }
        $consecutiveQueryErrors = 0

        if ($run.headSha) {
            $headSha = "$($run.headSha)"
            $shortSha = $headSha.Substring(0, [Math]::Min(7, $headSha.Length))
        }

        if ($run.status -eq "completed") {
            if ($run.conclusion -eq "success") {
                break
            }

            $annotations = Get-CheckAnnotations -RepoSlug $repoSlug -RunObj $run
            $isInfra = Test-IsInfraRunnerFailure -RunObj $run -Annotations $annotations
            if ($isInfra -and $infraRetriesUsed -lt $MaxInfraRetries) {
                $prevAttempt = if ($run.attempt) { [int]$run.attempt } else { 1 }
                $rerunRes = Invoke-Cmd -File "gh" -Args @("run", "rerun", "$targetRunId", "--repo", $repoSlug, "--failed")
                if ($rerunRes.ExitCode -eq 0) {
                    $infraRetriesUsed++
                    # Wait for GitHub to register the new attempt before resuming poll
                    for ($w = 0; $w -lt 20; $w++) {
                        Start-Sleep -Seconds 3
                        $probe = Get-RunDetail -RepoSlug $repoSlug -TargetRunId $targetRunId
                        if ($null -ne $probe) {
                            $curAttempt = if ($probe.attempt) { [int]$probe.attempt } else { 1 }
                            if ($curAttempt -gt $prevAttempt -or $probe.status -ne "completed") {
                                break
                            }
                        }
                    }
                    continue
                }
            }
            break
        }

        if ([DateTimeOffset]::UtcNow -ge $deadline) {
            Emit-Result ([ordered]@{
                RESULT       = "FAILED"
                FAILURE_KIND = "timeout"
                COMMIT       = "$shortSha ($branch)"
                RUN          = "#$targetRunId ($($run.url))"
                DURATION     = (Format-Duration -StartIso $run.createdAt -EndIso $null -Fallback $stopwatch.Elapsed)
                ERROR        = "等待 GitHub Actions 超过 $TimeoutMinutes 分钟（当前状态: $($run.status)）。"
                NEXT_ACTION  = "稍后可执行 .\build_ios_ci.ps1 -RunId $targetRunId 继续跟进该次构建。"
            })
            return 2
        }

        Start-Sleep -Seconds $PollSeconds
    }

    $durationText = Format-Duration -StartIso $run.createdAt -EndIso $run.updatedAt -Fallback $stopwatch.Elapsed

    # 7. Handle success: extract test/warning summary + atomically download & verify IPA
    if ($run.conclusion -eq "success") {
        $metrics = Extract-SuccessSummary -RepoSlug $repoSlug -TargetRunId $targetRunId
        $ipa = Download-And-VerifyIpa -RepoSlug $repoSlug -TargetRunId $targetRunId -TargetDir $OutputDir

        $payload = [ordered]@{
            RESULT         = "SUCCESS"
            COMMIT         = "$shortSha ($branch)"
            RUN            = "#$targetRunId ($($run.url))"
            DURATION       = $durationText
            TESTS          = $metrics.Tests
            SWIFT_WARNINGS = $metrics.SwiftWarnings
            IPA_PATH       = $ipa.Path
            IPA_SIZE       = "$($ipa.SizeMB) MB ($($ipa.Bytes) bytes)"
            IPA_SHA256     = $ipa.Sha256
        }
        if ($infraRetriesUsed -gt 0) {
            $payload["INFRA_RETRIES"] = $infraRetriesUsed
        }
        if ($metrics.WarningLines.Count -gt 0) {
            $payload["WARNING_SAMPLE"] = $metrics.WarningLines
        }
        Emit-Result $payload
        return 0
    }

    # 8. Handle failure: classify infra vs cancelled vs code/test failure and extract compact diagnostics
    if ($annotations.Count -eq 0) {
        $annotations = Get-CheckAnnotations -RepoSlug $repoSlug -RunObj $run
    }
    $isInfraFinal = Test-IsInfraRunnerFailure -RunObj $run -Annotations $annotations

    if ($isInfraFinal) {
        Emit-Result ([ordered]@{
            RESULT        = "FAILED"
            FAILURE_KIND  = "infra_runner_unavailable"
            COMMIT        = "$shortSha ($branch)"
            RUN           = "#$targetRunId ($($run.url))"
            DURATION      = $durationText
            INFRA_RETRIES = $infraRetriesUsed
            ANNOTATIONS   = $annotations
            NEXT_ACTION   = "GitHub macOS runner 容量分配失败（非代码问题），稍后执行 .\build_ios_ci.ps1 -Trigger 重试。"
        })
        return 2
    }

    if ($run.conclusion -eq "cancelled") {
        Emit-Result ([ordered]@{
            RESULT       = "FAILED"
            FAILURE_KIND = "cancelled"
            COMMIT       = "$shortSha ($branch)"
            RUN          = "#$targetRunId ($($run.url))"
            DURATION     = $durationText
            ANNOTATIONS  = $annotations
            NEXT_ACTION  = "本次运行已取消（可能被更新推送覆盖），如需重跑可执行 .\build_ios_ci.ps1 -Trigger。"
        })
        return 2
    }

    $failedSteps = [System.Collections.Generic.List[string]]::new()
    foreach ($job in @($run.jobs)) {
        foreach ($step in @($job.steps)) {
            if ($step.conclusion -in @("failure", "timed_out")) {
                $failedSteps.Add("$($step.name)")
            }
        }
    }

    $logRes = Invoke-Cmd -File "gh" -Args @("run", "view", "$targetRunId", "--repo", $repoSlug, "--log-failed")
    $rawLogLines = @($logRes.Lines)
    if ($rawLogLines.Count -eq 0) {
        $fullRes = Invoke-Cmd -File "gh" -Args @("run", "view", "$targetRunId", "--repo", $repoSlug, "--log")
        if ($fullRes.ExitCode -eq 0 -and $fullRes.Lines.Count -gt 0) {
            if ($failedSteps.Count -gt 0) {
                $pattern = ($failedSteps | ForEach-Object { [Regex]::Escape($_) }) -join "|"
                $rawLogLines = @($fullRes.Lines | Where-Object { $_ -match $pattern })
            }
            if ($rawLogLines.Count -eq 0) {
                $rawLogLines = @($fullRes.Lines | Select-Object -Last 200)
            }
        }
    }

    $fullLogPath = ""
    if ($rawLogLines.Count -gt 0) {
        $ciLogDir = Join-Path $PSScriptRoot "build\ci"
        New-Item -ItemType Directory -Force $ciLogDir | Out-Null
        $fullLogPath = Join-Path $ciLogDir ("run-" + $targetRunId + "-failed.log")
        [System.IO.File]::WriteAllLines($fullLogPath, [string[]]$rawLogLines, [System.Text.UTF8Encoding]::new($false))
    }

    $diagnostics = Extract-FailureDiagnostics -RawLines $rawLogLines -FailedSteps @($failedSteps)
    $importantAnns = @($annotations | Where-Object { $_ -notmatch "^\[notice\]" })

    $failPayload = [ordered]@{
        RESULT       = "FAILED"
        FAILURE_KIND = "build_or_test_failed"
        COMMIT       = "$shortSha ($branch)"
        RUN          = "#$targetRunId ($($run.url))"
        DURATION     = $durationText
        FAILED_STEPS = $(if ($failedSteps.Count -gt 0) { ($failedSteps -join ", ") } else { "unknown" })
    }
    if ($fullLogPath) {
        $failPayload["FULL_LOG"] = $fullLogPath
    }
    if ($importantAnns.Count -gt 0) {
        $failPayload["ANNOTATIONS"] = $importantAnns
    }
    if ($diagnostics.Count -gt 0) {
        $failPayload["DIAGNOSTICS"] = $diagnostics
    }
    $failPayload["NEXT_ACTION"] = "按 DIAGNOSTICS（必要时读 FULL_LOG）定位并修复问题，提交后重跑 .\build_ios_ci.ps1 -Push 直至通过。"

    Emit-Result $failPayload
    return 1
}

$exitCode = 1
Push-Location $PSScriptRoot
try {
    $exitCode = [int](Invoke-Main)
} catch {
    Emit-Result ([ordered]@{
        RESULT       = "FAILED"
        FAILURE_KIND = "unexpected_error"
        ERROR        = $_.Exception.Message
    })
    $exitCode = 1
} finally {
    Pop-Location
}

exit $exitCode
