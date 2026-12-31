# cormorant 发布构建。用法：pwsh ./build.ps1 [-Out cormorant.exe]
# -H windowsgui 写死在这里，别手敲 go build 打包：漏了它双击 GUI 弹黑框，
# 关黑框还会把 GUI 一起关掉（0.3.1 就是这么翻的车）。
param([string]$Out = "cormorant.exe")

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

# 版本号三处必须一致，不一致直接报错，不产包
function Read-Version($file, $pattern) {
    $m = Select-String -Path $file -Pattern $pattern | Select-Object -First 1
    if (-not $m) { throw "在 $file 里找不到版本号，检查 $pattern" }
    return $m.Matches[0].Groups[1].Value
}
$verApp     = Read-Version "internal/app/app.go"            'const Version = "([^"]+)"'
$verService = Read-Version "internal/service/service.go"    'DefaultEngineVersion = "([^"]+)"'
$verTest    = Read-Version "internal/cli/rawfirst_cli_test.go" 'Contains\(verOut, "([^"]+)"\)'
if ($verApp -ne $verService -or $verApp -ne $verTest) {
    throw "版本号三处不一致：app.go=$verApp service.go=$verService rawfirst_cli_test.go=$verTest，先改齐再构建"
}
$buildTime = [DateTimeOffset]::Now.ToString("yyyy-MM-ddTHH:mm:sszzz")
Write-Host "版本 $verApp，build $buildTime"

$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"

go vet ./...
if ($LASTEXITCODE -ne 0) { throw "go vet (windows/amd64) 没过" }

go build -trimpath -ldflags "-s -w -H windowsgui -X cormorant/internal/app.BuildTime=$buildTime" -o $Out ./cmd/cormorant
if ($LASTEXITCODE -ne 0) { throw "go build 失败" }

# 读 PE 头查子系统：2=GUI，3=Console。不是 2 就删掉产出、报错退出
$bytes = [IO.File]::ReadAllBytes((Resolve-Path $Out))
$peOff = [BitConverter]::ToInt32($bytes, 0x3C)
$subsystem = [BitConverter]::ToUInt16($bytes, $peOff + 92)
if ($subsystem -ne 2) {
    Remove-Item $Out
    throw "PE 子系统是 $subsystem（应为 2=GUI），多半漏了 -H windowsgui，已删除 $Out，不产包"
}

$size = (Get-Item $Out).Length
Write-Host "OK：$Out，$size 字节，PE 子系统 2 (GUI)，版本 $verApp (build $buildTime)"
