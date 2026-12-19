param(
    [ValidateSet("verify", "test", "test-orgonly", "test-race", "build-personal", "build-org", "build-admin", "build-all", "clean")]
    [string]$Task = "test",
    [string]$AdminPubHex = ""
)

$ErrorActionPreference = "Stop"

function Resolve-GoBin {
    $cmd = Get-Command go -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    if (Test-Path "D:\Go\bin\go.exe") { return "D:\Go\bin\go.exe" }
    if (Test-Path "C:\Program Files\Go\bin\go.exe") { return "C:\Program Files\Go\bin\go.exe" }
    throw "Go binary not found on PATH or standard install locations."
}

$Go = Resolve-GoBin
$DistDir = Join-Path $PSScriptRoot "..\dist"
$BaseLdFlags = "-s -w"
$OrgLdFlags = $BaseLdFlags
if ($AdminPubHex -ne "") {
    $OrgLdFlags = "$BaseLdFlags -X keyline6/internal/org.PinnedAdminPubHex=$AdminPubHex"
}

function Invoke-Build {
    param(
        [string]$Os,
        [string]$Arch,
        [string]$OutFile,
        [string]$Pkg,
        [string]$LdFlags,
        [string]$Tags = ""
    )
    New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
    $env:CGO_ENABLED = "0"
    $env:GOOS = $Os
    $env:GOARCH = $Arch
    try {
        $args = @("build", "-trimpath", "-buildvcs=false", "-ldflags", $LdFlags)
        if ($Tags -ne "") { $args += @("-tags", $Tags) }
        $args += @("-o", (Join-Path $DistDir $OutFile), $Pkg)
        & $Go @args
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally {
        Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
        Remove-Item Env:GOOS -ErrorAction SilentlyContinue
        Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
    }
}

function Write-Checksums {
    $files = Get-ChildItem -Path $DistDir -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } | Sort-Object Name
    $lines = foreach ($f in $files) {
        $h = (Get-FileHash -Path $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$h  $($f.Name)"
    }
    Set-Content -Path (Join-Path $DistDir "SHA256SUMS.txt") -Value $lines -Encoding ASCII
}

switch ($Task) {
    "verify" {
        & $Go mod verify
        exit $LASTEXITCODE
    }
    "test" {
        $env:CGO_ENABLED = "0"
        try {
            & $Go test -count=1 ./...
            exit $LASTEXITCODE
        } finally {
            Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
        }
    }
    "test-orgonly" {
        $env:CGO_ENABLED = "0"
        try {
            & $Go test -tags orgonly -count=1 ./...
            exit $LASTEXITCODE
        } finally {
            Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
        }
    }
    "test-race" {
        & $Go test -race ./...
        exit $LASTEXITCODE
    }
    "build-personal" {
        Invoke-Build -Os "windows" -Arch "amd64" -OutFile "keyline6-personal-windows-amd64.exe" -Pkg "./cmd/keyline6" -LdFlags $BaseLdFlags
        Invoke-Build -Os "linux"   -Arch "amd64" -OutFile "keyline6-personal-linux-amd64" -Pkg "./cmd/keyline6" -LdFlags $BaseLdFlags
        Invoke-Build -Os "windows" -Arch "amd64" -OutFile "keyline6-personal-windows-amd64-clionly.exe" -Pkg "./cmd/keyline6" -LdFlags $BaseLdFlags -Tags "clionly"
        Invoke-Build -Os "linux"   -Arch "amd64" -OutFile "keyline6-personal-linux-amd64-clionly" -Pkg "./cmd/keyline6" -LdFlags $BaseLdFlags -Tags "clionly"
        Write-Checksums
    }
    "build-org" {
        Invoke-Build -Os "windows" -Arch "amd64" -OutFile "keyline6-org-windows-amd64.exe" -Pkg "./cmd/keyline6" -LdFlags $OrgLdFlags -Tags "orgonly"
        Invoke-Build -Os "linux"   -Arch "amd64" -OutFile "keyline6-org-linux-amd64" -Pkg "./cmd/keyline6" -LdFlags $OrgLdFlags -Tags "orgonly"
        Invoke-Build -Os "windows" -Arch "amd64" -OutFile "keyline6-org-windows-amd64-clionly.exe" -Pkg "./cmd/keyline6" -LdFlags $OrgLdFlags -Tags "orgonly clionly"
        Invoke-Build -Os "linux"   -Arch "amd64" -OutFile "keyline6-org-linux-amd64-clionly" -Pkg "./cmd/keyline6" -LdFlags $OrgLdFlags -Tags "orgonly clionly"
        Write-Checksums
    }
    "build-admin" {
        Invoke-Build -Os "windows" -Arch "amd64" -OutFile "keyline6-admin-windows-amd64.exe" -Pkg "./cmd/keyline6-admin" -LdFlags $BaseLdFlags
        Invoke-Build -Os "linux"   -Arch "amd64" -OutFile "keyline6-admin-linux-amd64" -Pkg "./cmd/keyline6-admin" -LdFlags $BaseLdFlags
        Write-Checksums
    }
    "build-all" {
        & $Go mod verify
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        if (Test-Path $DistDir) { Remove-Item -Recurse -Force $DistDir }
        Invoke-Build -Os "windows" -Arch "amd64" -OutFile "keyline6-personal-windows-amd64.exe" -Pkg "./cmd/keyline6" -LdFlags $BaseLdFlags
        Invoke-Build -Os "linux"   -Arch "amd64" -OutFile "keyline6-personal-linux-amd64" -Pkg "./cmd/keyline6" -LdFlags $BaseLdFlags
        Invoke-Build -Os "windows" -Arch "amd64" -OutFile "keyline6-personal-windows-amd64-clionly.exe" -Pkg "./cmd/keyline6" -LdFlags $BaseLdFlags -Tags "clionly"
        Invoke-Build -Os "linux"   -Arch "amd64" -OutFile "keyline6-personal-linux-amd64-clionly" -Pkg "./cmd/keyline6" -LdFlags $BaseLdFlags -Tags "clionly"
        Invoke-Build -Os "windows" -Arch "amd64" -OutFile "keyline6-org-windows-amd64.exe" -Pkg "./cmd/keyline6" -LdFlags $OrgLdFlags -Tags "orgonly"
        Invoke-Build -Os "linux"   -Arch "amd64" -OutFile "keyline6-org-linux-amd64" -Pkg "./cmd/keyline6" -LdFlags $OrgLdFlags -Tags "orgonly"
        Invoke-Build -Os "windows" -Arch "amd64" -OutFile "keyline6-org-windows-amd64-clionly.exe" -Pkg "./cmd/keyline6" -LdFlags $OrgLdFlags -Tags "orgonly clionly"
        Invoke-Build -Os "linux"   -Arch "amd64" -OutFile "keyline6-org-linux-amd64-clionly" -Pkg "./cmd/keyline6" -LdFlags $OrgLdFlags -Tags "orgonly clionly"
        Invoke-Build -Os "windows" -Arch "amd64" -OutFile "keyline6-admin-windows-amd64.exe" -Pkg "./cmd/keyline6-admin" -LdFlags $BaseLdFlags
        Invoke-Build -Os "linux"   -Arch "amd64" -OutFile "keyline6-admin-linux-amd64" -Pkg "./cmd/keyline6-admin" -LdFlags $BaseLdFlags
        Write-Checksums
    }
    "clean" {
        if (Test-Path $DistDir) { Remove-Item -Recurse -Force $DistDir }
    }
}
