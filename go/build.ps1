$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root
# The workspace toolchain uses writable caches under the repository. Override any of these for a normal Go install.
$tools = Join-Path (Split-Path -Parent $root) '.tmp-tools'
if ((Test-Path (Join-Path $tools 'go\bin\go.exe')) -and -not (Get-Command go -ErrorAction SilentlyContinue)) {
  $env:Path = "$(Join-Path $tools 'go\bin');$env:Path"
  if (-not $env:GOMODCACHE) { $env:GOMODCACHE = Join-Path $tools 'gomodcache' }
  if (-not $env:GOPATH) { $env:GOPATH = Join-Path $tools 'gopath' }
  if (-not $env:GOCACHE) { $env:GOCACHE = Join-Path $tools 'gocache' }
  if (-not $env:GOTOOLCHAIN) { $env:GOTOOLCHAIN = 'local' }
  if (-not $env:GOWORK) { $env:GOWORK = 'off' }
  if (-not (Test-Path (Join-Path $tools 'tmp'))) { New-Item -ItemType Directory -Force (Join-Path $tools 'tmp') | Out-Null }
  $env:TMP = Join-Path $tools 'tmp'
  $env:TEMP = $env:TMP
}
$out = Join-Path $root 'bin\linux-amd64'
New-Item -ItemType Directory -Force $out | Out-Null
$env:CGO_ENABLED = '0'
$env:GOOS = 'linux'
$env:GOARCH = 'amd64'
foreach ($name in @('vantage-guardd', 'vantage-ctl', 'vantage-api')) {
  Write-Host "building $name (linux/amd64 static)"
  & go build -trimpath -ldflags '-s -w -buildid=' -o (Join-Path $out $name) "./cmd/$name"
  if ($LASTEXITCODE -ne 0) { throw "build failed: $name" }
}
# Optional local browser acceptance binary; never deployed to the router.
$win = Join-Path $root 'bin\windows-amd64'
New-Item -ItemType Directory -Force $win | Out-Null
$env:GOOS = 'windows'
& go build -trimpath -ldflags '-s -w -buildid=' -o (Join-Path $win 'vantage-api.exe') './cmd/vantage-api'
if ($LASTEXITCODE -ne 0) { throw 'windows build failed' }
Write-Host 'Go binaries built successfully.'
