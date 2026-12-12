# 构建 fort-tunnel，并把二进制统一输出到仓库根目录的 bin 文件夹。
[CmdletBinding()]
param(
    [string]$OutputDir,
    [string]$Version
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot

if (-not $OutputDir) {
    $OutputDir = Join-Path $repoRoot 'bin'
}

if (-not $Version) {
    $versionFile = Join-Path $repoRoot 'VERSION'
    if (Test-Path $versionFile) {
        $Version = (Get-Content -Raw $versionFile).Trim()
    }
}
if (-not $Version) {
    $Version = 'dev'
}

$commit = 'unknown'
$git = Get-Command git -ErrorAction SilentlyContinue
if ($git -and (Test-Path (Join-Path $repoRoot '.git'))) {
    $candidate = & git -C $repoRoot rev-parse --short HEAD 2>&1
    if ($LASTEXITCODE -eq 0 -and $candidate) {
        $commit = ($candidate | Select-Object -Last 1).ToString().Trim()
    }
}
$buildTime = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

$binaryName = 'fort-tunnel'
if ($env:OS -eq 'Windows_NT') {
    $binaryName += '.exe'
}

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
$outputPath = Join-Path $OutputDir $binaryName
$ldflags = "-X fort-tunnel/internal/version.Version=$Version -X fort-tunnel/internal/version.Commit=$commit -X fort-tunnel/internal/version.BuildTime=$buildTime"

Push-Location $repoRoot
try {
    # -s -w 去掉符号表与 DWARF 调试信息，可减小约 30% 体积；Go 运行时回溯不依赖 DWARF。
    & go build -trimpath -ldflags "-s -w $ldflags" -o $outputPath .
    if ($LASTEXITCODE -ne 0) {
        throw "go build failed with exit code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}

Write-Host "built $outputPath ($Version, commit $commit, built $buildTime)"
