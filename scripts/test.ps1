# 运行格式检查、静态检查和单元测试；使用 -Race 时额外开启竞态检测。
[CmdletBinding()]
param(
    [switch]$Race
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot

function Invoke-Go {
    & go @args
    if ($LASTEXITCODE -ne 0) {
        throw "go $($args -join ' ') failed with exit code $LASTEXITCODE"
    }
}

Push-Location $repoRoot
try {
    $unformatted = & gofmt -l .
    if ($LASTEXITCODE -ne 0) {
        throw "gofmt failed with exit code $LASTEXITCODE"
    }
    if ($unformatted) {
        throw "gofmt reported unformatted files:`n$($unformatted -join [Environment]::NewLine)"
    }

    Invoke-Go vet ./...

    $testArgs = @('test', './...', '-count=1')
    if ($Race.IsPresent) {
        $testArgs += '-race'
    }
    Invoke-Go @testArgs
} finally {
    Pop-Location
}
