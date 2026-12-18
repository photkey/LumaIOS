<#
.SYNOPSIS
    通过 GitHub Actions (macOS) 对 LumaIOS 执行远程编译与单测，并将产物 Luma-unsigned.ipa 下载回本地。
    仅用于 LumaIOS；严禁将 Luma 或 LumaAndroid 推送至 GitHub。
#>
param(
    [switch]$Push,
    [switch]$Trigger,
    [string]$OutputDir = (Join-Path $PSScriptRoot "build\ipa")
)

$ErrorActionPreference = "Stop"

Push-Location $PSScriptRoot
try {
    $remoteUrl = (git remote get-url origin 2>$null)
    if (-not $remoteUrl -or $remoteUrl -notmatch "github\.com[:/].*/LumaIOS(\.git)?$") {
        throw "origin 必须指向 GitHub LumaIOS 仓库，当前值: '$remoteUrl'"
    }

    $branch = (git rev-parse --abbrev-ref HEAD).Trim()
    if ($Push) {
        if (git status --porcelain) {
            throw "工作区存在未提交改动，请先提交后再使用 -Push 触发远端编译。"
        }
        Write-Host "[LumaIOS CI] Pushing branch '$branch' to origin..." -ForegroundColor Cyan
        git push -u origin $branch
        if ($LASTEXITCODE -ne 0) { throw "git push 失败" }
    }

    $headSha = (git rev-parse HEAD).Trim()
    if ($Trigger) {
        Write-Host "[LumaIOS CI] Dispatching ios.yml on '$branch' ($headSha)..." -ForegroundColor Cyan
        gh workflow run ios.yml --ref $branch
        if ($LASTEXITCODE -ne 0) { throw "gh workflow run 失败" }
    }

    $runId = $null
    for ($attempt = 0; $attempt -lt 15; $attempt++) {
        $runs = gh run list --workflow ios.yml --commit $headSha --limit 5 --json databaseId,status,createdAt | ConvertFrom-Json
        if ($runs -and $runs.Count -gt 0) {
            $runId = ($runs | Sort-Object createdAt -Descending | Select-Object -First 1).databaseId
            break
        }
        Start-Sleep -Seconds 2
    }

    if (-not $runId) {
        Write-Host "[LumaIOS CI] No existing run for $headSha, triggering workflow_dispatch..." -ForegroundColor Yellow
        gh workflow run ios.yml --ref $branch
        if ($LASTEXITCODE -ne 0) { throw "gh workflow run 失败" }
        for ($attempt = 0; $attempt -lt 15; $attempt++) {
            Start-Sleep -Seconds 2
            $runs = gh run list --workflow ios.yml --commit $headSha --limit 5 --json databaseId,status,createdAt | ConvertFrom-Json
            if ($runs -and $runs.Count -gt 0) {
                $runId = ($runs | Sort-Object createdAt -Descending | Select-Object -First 1).databaseId
                break
            }
        }
    }

    if (-not $runId) {
        throw "未找到提交 $headSha 对应的 GitHub Actions 运行记录，请确认已推送到 GitHub。"
    }

    Write-Host "[LumaIOS CI] Watching run #$runId ($headSha)..." -ForegroundColor Cyan
    gh run watch $runId --exit-status
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[LumaIOS CI] Run #$runId failed. Fetching failed step logs:" -ForegroundColor Red
        gh run view $runId --log-failed
        throw "GitHub Actions 构建失败 (run #$runId)"
    }

    New-Item -ItemType Directory -Force $OutputDir | Out-Null
    $oldIpa = Join-Path $OutputDir "Luma-unsigned.ipa"
    if (Test-Path $oldIpa) { Remove-Item $oldIpa -Force }

    Write-Host "[LumaIOS CI] Downloading artifact 'Luma-unsigned-ipa' to $OutputDir ..." -ForegroundColor Cyan
    gh run download $runId --name Luma-unsigned-ipa --dir $OutputDir
    if ($LASTEXITCODE -ne 0) { throw "gh run download 失败" }

    $ipa = Get-Item (Join-Path $OutputDir "Luma-unsigned.ipa")
    Write-Host ("[LumaIOS CI] Ready: {0} ({1:N2} MB, run #{2})" -f $ipa.FullName, ($ipa.Length / 1MB), $runId) -ForegroundColor Green
} finally {
    Pop-Location
}
