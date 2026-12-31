$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$androidSdk = if ($env:ANDROID_HOME) {
    $env:ANDROID_HOME
} elseif ($env:ANDROID_SDK_ROOT) {
    $env:ANDROID_SDK_ROOT
} else {
    Join-Path $env:LOCALAPPDATA "Android\Sdk"
}
$ndkBin = Join-Path $androidSdk "ndk\27.2.12479018\toolchains\llvm\prebuilt\windows-x86_64\bin"
$readelf = Join-Path $ndkBin "llvm-readelf.exe"
$buildToolsBin = Join-Path $androidSdk "build-tools\36.0.0"
$zipalign = Join-Path $buildToolsBin "zipalign.exe"
$apksigner = Join-Path $buildToolsBin "apksigner.bat"

$mergedJniDir = Join-Path $repoRoot "app\build\intermediates\merged_native_libs\release\mergeReleaseNativeLibs\out\lib"
if (-not (Test-Path $mergedJniDir)) {
    throw "Merged release native-library tree not found at $mergedJniDir (run assembleRelease first)"
}

$abiMatrix = @(
    @{ Abi = "arm64-v8a";   Machine = "AArch64";                       MinLoadHex = 0x4000 },
    @{ Abi = "x86_64";      Machine = "Advanced Micro Devices X86-64"; MinLoadHex = 0x4000 },
    @{ Abi = "armeabi-v7a"; Machine = "ARM";                           MinLoadHex = 0x1000 },
    @{ Abi = "x86";         Machine = "Intel 80386";                   MinLoadHex = 0x1000 }
)

$shippedLibs = @("libvelacore.so", "libmirrlyengine.so", "libmasquevpn.so", "libvelaxray.so")
$coreExports = Get-Content (Join-Path $repoRoot "rust-core\expected-exports.txt") |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ -ne "" } |
    Sort-Object -Unique
$expectedExportsByLib = @{
    "libvelacore.so" = $coreExports
    "libvelaxray.so" = @(
        "Java_app_velamirel_xraylab_NativeBridge_open",
        "Java_app_velamirel_xraylab_NativeBridge_close",
        "Java_app_velamirel_xraylab_NativeBridge_healthEch"
    )
}

foreach ($row in $abiMatrix) {
    $abi = $row.Abi
    foreach ($lib in $shippedLibs) {
        $soPath = Join-Path (Join-Path $mergedJniDir $abi) $lib
        if (-not (Test-Path $soPath)) {
            throw "Missing shipped library: $soPath"
        }

        # 1. ELF Header & Machine check
        $hdr = & $readelf -h $soPath
        if (-not ($hdr | Select-String "Type:\s+DYN")) {
            throw "$abi/$lib is not an ELF DYN shared object"
        }
        $machineLine = ($hdr | Select-String "Machine:\s+(.+)").Matches[0].Groups[1].Value.Trim()
        if ($machineLine -ne $row.Machine) {
            throw "$abi/$lib Machine mismatch: expected '$($row.Machine)', got '$machineLine'"
        }

        # 2. LOAD segment alignment check
        $loadAligns = & $readelf -lW $soPath |
            Select-String "^\s*LOAD\s+" |
            ForEach-Object { ($_ -split "\s+")[-1] } |
            Select-Object -Unique
        foreach ($al in $loadAligns) {
            $val = [Convert]::ToInt32($al, 16)
            if ($val -lt $row.MinLoadHex) {
                throw "$abi/$lib LOAD alignment $al is smaller than required 0x$($row.MinLoadHex.ToString('x'))"
            }
        }

        if ($expectedExportsByLib.ContainsKey($lib)) {
            $expectedExports = $expectedExportsByLib[$lib]
            # 3. DT_NEEDED system-only check
            $needed = & $readelf -d $soPath |
                Select-String "\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]" |
                ForEach-Object { $_.Matches[0].Groups[1].Value }
            $allowedSystemLibs = @("libc.so", "libm.so", "libdl.so", "liblog.so")
            foreach ($dep in $needed) {
                if ($dep -notin $allowedSystemLibs) {
                    throw "$abi/$lib has non-system DT_NEEDED dependency: $dep"
                }
            }

            # 4. Build-ID check
            $notes = & $readelf -n $soPath
            if (-not ($notes | Select-String "Build ID:\s+[0-9a-fA-F]{16,}")) {
                throw "$abi/$lib is missing GNU Build-ID (--build-id=sha1)"
            }

            # 5. Exported JNI boundary allowlist check
            $actualExports = & $readelf --dyn-syms --wide $soPath |
                ForEach-Object {
                    $parts = $_.Trim() -split "\s+"
                    if ($parts.Count -ge 8 -and
                        ($lib -eq "libvelaxray.so" -or $parts[3] -in @("FUNC", "OBJECT")) -and
                        $parts[4] -in @("GLOBAL", "WEAK") -and
                        $parts[6] -ne "UND") {
                        # Strip optional @version suffix if present
                        $symbol = ($parts[7] -split "@")[0]
                        if ($lib -eq "libvelaxray.so" -and $parts[3] -ne "FUNC") {
                            throw "$abi/$lib exports non-function symbol: $symbol"
                        }
                        $symbol
                    }
                } |
                Where-Object { $_ -and ($lib -eq "libvelaxray.so" -or $_ -notin @("__bss_start", "_edata", "_end")) } |
                Sort-Object -CaseSensitive -Unique

            $missing = $expectedExports | Where-Object { $_ -cnotin $actualExports }
            $unexpected = $actualExports | Where-Object { $_ -cnotin $expectedExports }
            if ($missing.Count -gt 0) {
                throw "$abi/$lib is missing expected JNI exports: $($missing -join ', ')"
            }
            if ($unexpected.Count -gt 0) {
                throw "$abi/$lib leaked unexpected dynamic exports: $($unexpected -join ', ')"
            }
        }

        $sizeKb = [Math]::Round((Get-Item $soPath).Length / 1024.0, 1)
        Write-Host "PASS [$abi/$lib] Machine=$machineLine LOAD=$($loadAligns -join ',') Size=${sizeKb}KB"
    }
}

# 6. Final Release APK 16 KiB ZIP alignment check across all split + universal APKs
$apkDir = Join-Path $repoRoot "app\build\outputs\apk\release"
$apks = Get-ChildItem -Path $apkDir -Filter "*.apk"
if ($apks.Count -lt 5) {
    throw "Expected 5 release APKs in $apkDir, found $($apks.Count)"
}
foreach ($apk in $apks) {
    & $zipalign -c -P 16 4 $apk.FullName
    if ($LASTEXITCODE -ne 0) {
        throw "16 KiB zipalign check failed for $($apk.Name) (AGP packaging alignment check)"
    }
    Write-Host "PASS [APK 16 KiB zipalign] $($apk.Name) ($([Math]::Round($apk.Length / 1048576.0, 2)) MB)"
    if (Test-Path (Join-Path $repoRoot "keystore.properties")) {
        if ($apk.Name -like "*-unsigned.apk") {
            throw "Unexpected unsigned APK found while release signing is configured: $($apk.Name)"
        }
        & $apksigner verify --min-sdk-version 24 $apk.FullName
        if ($LASTEXITCODE -ne 0) {
            throw "apksigner cryptographic verification failed for $($apk.Name)"
        }
        Write-Host "PASS [APK v1/v2/v3 signed] $($apk.Name)"
    }
}

Write-Host "ALL NATIVE 16 KiB ELF, BUILD-ID, SYMBOL BOUNDARY, SIGNATURE & APK GATES PASSED!"
