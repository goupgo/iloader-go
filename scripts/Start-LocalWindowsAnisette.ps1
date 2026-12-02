$ErrorActionPreference = 'Stop'

if (-not (Get-Command docker.exe -ErrorAction SilentlyContinue)) {
    throw 'Install and start Docker Desktop using WSL 2, then open PowerShell again.'
}

$dockerMode = & docker.exe info --format '{{.OSType}}'
if ($LASTEXITCODE -ne 0) { throw 'Docker Desktop is not ready.' }
if ($dockerMode -ne 'linux') { throw 'Switch Docker Desktop to Linux containers.' }

$revision = '6c3c7ba75152587c37c476ddd29386fcb2fb8138'
$source = "https://raw.githubusercontent.com/tignioj/auto-sign/$revision/SelfHostedAnisette"
$work = Join-Path $env:LOCALAPPDATA 'iLoader-LocalWindowsADI\6c3c7ba7'
$image = 'iloader-windows-adi:autosign-6c3c7ba7'
$container = 'iloader-windows-adi-6971'

$imageId = & docker.exe image ls $image --format '{{.ID}}'
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the local image list.' }

if (-not $imageId) {
    New-Item -ItemType Directory -Force $work | Out-Null
    foreach ($file in @('Dockerfile', 'coreadi-helper.c', 'server.py', 'test_server.py')) {
        & curl.exe --fail --location --proto '=https' --proto-redir '=https' --retry 2 "$source/$file" -o (Join-Path $work $file)
        if ($LASTEXITCODE -ne 0) { throw "Could not download AutoSign file $file." }
    }

    $installer = Join-Path $work 'iTunes64Setup.exe'
    $expected = '25b28905a81406a5edbf482f7f3ee4831a8641d32d29dceda5d1eb3e8d534c08'
    if (-not (Test-Path -LiteralPath $installer) -or
        (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash -ne $expected) {
        $appleUrl = 'https://secure-appldnld.apple.com/itunes12/140-75773-20260908-6e5e0165-99cb-4b30-b541-1b615fccfc1a/iTunes64Setup.exe'
        & curl.exe --fail --location --proto '=https' --proto-redir '=https' --retry 2 --max-time 600 $appleUrl -o $installer
        if ($LASTEXITCODE -ne 0) { throw 'Apple download failed.' }
    }
    if ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash -ne $expected) {
        throw 'Apple download checksum differs from the pinned AutoSign checksum.'
    }

    & docker.exe build --platform linux/amd64 --tag $image $work
    if ($LASTEXITCODE -ne 0) { throw 'AutoSign container build failed.' }
}

$existing = & docker.exe container ls -a --filter "name=^/$container$" --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the local container list.' }
if ($existing) {
    $rawConfiguration = & docker.exe container inspect $container
    if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the existing container.' }
    $configuration = @(($rawConfiguration | Out-String | ConvertFrom-Json))[0]
    $binding = @($configuration.HostConfig.PortBindings.'6969/tcp')
    if ($configuration.Config.Image -ne $image -or $binding.Count -ne 1 -or
        $binding[0].HostIp -ne '127.0.0.1' -or $binding[0].HostPort -ne '6971') {
        throw 'Container name already exists with a different image or port binding.'
    }
    if (-not $configuration.State.Running) {
        & docker.exe start $container | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not start the existing local container.' }
    }
} else {
    $dockerArgs = @(
        'run', '-d', '--init', '--platform', 'linux/amd64', '--name', $container,
        '--publish', '127.0.0.1:6971:6969', '--cap-drop', 'ALL',
        '--security-opt', 'no-new-privileges', '--memory=768m', '--cpus=1',
        '--tmpfs', '/opt/autosign/wine/drive_c/ProgramData/Apple Computer/iTunes/adi:rw,nosuid,noexec,size=32m,mode=0700',
        $image
    )
    & docker.exe @dockerArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not start the local container.' }
}

for ($attempt = 0; $attempt -lt 30; $attempt++) {
    $probe = & curl.exe --fail --silent --noproxy '*' --max-time 2 'http://127.0.0.1:6971/v3/client_info'
    if ($LASTEXITCODE -eq 0) {
        $info = $probe | ConvertFrom-Json
        if ($info.client_info -match '<Windows;' -and $info.user_agent) {
            Write-Host 'Windows ADI health check passed. In iLoader Custom, enter http://127.0.0.1:6971'
            return
        }
    }
    Start-Sleep -Seconds 1
}
throw "Local Anisette did not become ready. Run docker logs $container."
