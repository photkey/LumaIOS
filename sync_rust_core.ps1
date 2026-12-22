<#
.SYNOPSIS
    将同级 Luma\crates\luma-net 同步镜像到 LumaIOS\rust-core，
    并重新生成 LumaKit\Sources\LumaCore\luma.swift UniFFI 绑定。
#>
param(
    [string]$Source = (Join-Path (Split-Path $PSScriptRoot -Parent) "Luma\crates\luma-net"),
    [string]$Dest = (Join-Path $PSScriptRoot "rust-core"),
    [switch]$SkipBindings
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path (Join-Path $Source "Cargo.toml"))) {
    throw "未找到 luma-net 核心库目录: $Source"
}

New-Item -ItemType Directory -Force $Dest | Out-Null

foreach ($file in @("Cargo.toml", "Cargo.lock", "build.rs")) {
    $srcFile = Join-Path $Source $file
    if (Test-Path $srcFile) {
        Copy-Item $srcFile (Join-Path $Dest $file) -Force
    }
}

$iosToolchain = @"
[toolchain]
channel = "stable"
components = ["rustfmt", "clippy"]
targets = ["aarch64-apple-ios"]
"@
Set-Content -Path (Join-Path $Dest "rust-toolchain.toml") -Value $iosToolchain -NoNewline -Encoding utf8

$srcCargoCfg = Join-Path $Source ".cargo\config.toml"
if (Test-Path $srcCargoCfg) {
    $dstCargoDir = Join-Path $Dest ".cargo"
    New-Item -ItemType Directory -Force $dstCargoDir | Out-Null
    Copy-Item $srcCargoCfg (Join-Path $dstCargoDir "config.toml") -Force
}

$srcCode = Join-Path $Source "src"
$dstCode = Join-Path $Dest "src"
robocopy $srcCode $dstCode /MIR /NFL /NDL /NJH /NJS /NC /NS /NP | Out-Null
if ($LASTEXITCODE -ge 8) {
    throw "robocopy 同步 src 失败: exitCode=$LASTEXITCODE"
}

Write-Host "[OK] 已同步 luma-net 至 $Dest"

if (-not $SkipBindings) {
    $cargoBin = if ($env:CARGO_HOME) { Join-Path $env:CARGO_HOME "bin" } else { Join-Path $HOME ".cargo\bin" }
    if (Test-Path (Join-Path $cargoBin "cargo.exe")) {
        $env:PATH = "$cargoBin;$env:PATH"
    }
    $tmpOut = $null
    Push-Location $Source
    try {
        cargo rustc --lib --crate-type cdylib --no-default-features --features mobile
        if ($LASTEXITCODE -ne 0) { throw "cargo build host debug lib 失败" }

        $targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $Source "target" }
        $libName = if ($IsMacOS) { "libluma.dylib" } elseif ($IsLinux) { "libluma.so" } else { "luma.dll" }
        $debugLib = Join-Path (Join-Path $targetDir "debug") $libName
        if (-not (Test-Path $debugLib)) {
            throw "未找到宿主机调试库: $debugLib"
        }

        $tmpOut = Join-Path $PSScriptRoot "build-swift-tmp"
        New-Item -ItemType Directory -Force $tmpOut | Out-Null
        cargo run --no-default-features --features uniffi-cli --bin uniffi-bindgen -- `
            generate --library $debugLib --language swift --out-dir $tmpOut
        if ($LASTEXITCODE -ne 0) { throw "uniffi-bindgen swift 生成失败" }

        $swiftDestDir = Join-Path $PSScriptRoot "LumaKit\Sources\LumaCore"
        New-Item -ItemType Directory -Force $swiftDestDir | Out-Null
        Copy-Item (Join-Path $tmpOut "luma.swift") (Join-Path $swiftDestDir "luma.swift") -Force
        Write-Host "[OK] 已重新生成 UniFFI Swift 绑定: $swiftDestDir\luma.swift"
    } finally {
        if ($tmpOut -and (Test-Path $tmpOut)) {
            Remove-Item -Recurse -Force $tmpOut -ErrorAction SilentlyContinue
        }
        Pop-Location
    }
}
