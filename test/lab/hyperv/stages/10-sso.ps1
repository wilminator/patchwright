# 10-sso.ps1 - single sign-on against a real Keycloak. Dot-sourced by
# Invoke-LabTests.ps1. Runs test\sso\keycloak\run.ps1 (Docker only, no lab
# VM) as a child process and turns its PASS/FAIL lines into results. Its
# stack is the compose project pw-sso with no published ports and its own
# image tag (ssotest), so the lab's patchwright-lab stack is not involved.

# Ids and start times of the lab stack's running containers, to show that the
# stage left them alone.
function Get-SsoLabStackState {
    $ErrorActionPreference = 'Continue'
    $ids = @(& docker ps -q --no-trunc --filter 'label=com.docker.compose.project=patchwright-lab' 2>$null)
    if (-not $ids.Count) { return '' }
    (@(& docker inspect --format '{{.Id}} {{.State.StartedAt}}' $ids 2>$null) | Sort-Object) -join ';'
}

# Removes what a run that was cut off left of the throwaway pw-sso project,
# including its test container, which is not part of the compose project.
function Remove-SsoStack {
    $ErrorActionPreference = 'Continue'
    $attached = @(& docker ps -aq --filter 'network=pw-sso_default' 2>$null)
    if ($attached.Count) { $null = & docker rm -f -v $attached 2>&1 }
    $null = & docker compose -p pw-sso down -v --remove-orphans 2>&1
}

Invoke-Stage 'sso' 'single sign-on against a real Keycloak (test\sso\keycloak)' {
    $ErrorActionPreference = 'Continue'   # docker writes to stderr
    $timeoutMin = 30                      # includes building the image
    $runner = Join-Path $PSScriptRoot '..\..\..\sso\keycloak\run.ps1'   # from stages\
    if (-not (Test-Path $runner)) { Add-Result SKIP 'single sign-on' 'test\sso\keycloak\run.ps1 is not in this checkout'; return }
    $runner = (Resolve-Path $runner).Path
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Add-Result SKIP 'single sign-on' 'docker is not installed'; return }
    $null = & docker info 2>&1
    if ($LASTEXITCODE -ne 0) { Add-Result SKIP 'single sign-on' 'the Docker engine is not running'; return }

    $labBefore = Get-SsoLabStackState
    Remove-SsoStack

    $logDir = Join-Path $LabRoot 'test-results'
    New-Item -ItemType Directory -Force $logDir | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $outLog = Join-Path $logDir "sso-$stamp.log"
    $errLog = Join-Path $logDir "sso-$stamp.err.log"
    $started = Get-Date
    # Every image here is public, so the child gets an empty Docker config:
    # the saved-credential helper fails in the scheduled task's logon session
    # ("A specified logon session does not exist") and stops the build.
    $dockerConfig = Join-Path $env:TEMP 'pwlab-docker-config'
    New-Item -ItemType Directory -Force $dockerConfig | Out-Null
    [IO.File]::WriteAllText((Join-Path $dockerConfig 'config.json'), '{}')
    $oldDockerConfig = $env:DOCKER_CONFIG
    $env:DOCKER_CONFIG = $dockerConfig
    # Building here needs the Docker credential helper, which the scheduled task's
    # logon session cannot use even with an empty Docker config, so the run uses
    # the image Start-LabStack.ps1 built from this checkout, tagged for the test.
    $noBuild = ''
    $null = & docker tag ghcr.io/wilminator/patchwright:main ghcr.io/wilminator/patchwright:ssotest 2>&1
    if ($LASTEXITCODE -eq 0) { $noBuild = ' -NoBuild' }
    $p = Start-Process powershell.exe -ArgumentList "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$runner`"$noBuild" `
        -NoNewWindow -PassThru -RedirectStandardOutput $outLog -RedirectStandardError $errLog
    $env:DOCKER_CONFIG = $oldDockerConfig   # the child has its own copy
    $null = $p.Handle   # without this ExitCode stays empty
    $finished = $p.WaitForExit($timeoutMin * 60000)
    if (-not $finished) {
        # Only the process tree started here.
        $null = & taskkill.exe /PID $p.Id /T /F 2>&1
        $null = $p.WaitForExit(30000)
        Remove-SsoStack
        # run.ps1 did not get to delete its directory of throwaway secrets.
        Get-ChildItem ([IO.Path]::GetTempPath()) -Directory -Filter 'pw-sso-*' -ErrorAction SilentlyContinue |
            Where-Object { $_.CreationTime -ge $started } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }

    $lines = @(foreach ($f in @($outLog, $errLog)) { if (Test-Path $f) { Get-Content $f } })
    foreach ($l in $lines) {
        if ($l -cmatch '^PASS (.+)$') { Add-Result PASS "sso: $($Matches[1])" }
        elseif ($l -cmatch '^FAIL (.+)$') { Add-Result FAIL "sso: $($Matches[1])" }
    }
    $null = Test-Step 'sso: run.ps1 finished with all checks passed' {
        Assert-True $finished "no end after $timeoutMin minutes; killed. Log: $outLog"
        # The summary line too: a script that stops early can still exit 0.
        $summary = @($lines | Where-Object { $_ -cmatch '^(OK|FAILED): \d+ failed' }) | Select-Object -Last 1
        if ($p.ExitCode -ne 0 -or $summary -cnotmatch '^OK: ') {
            $tail = @($lines | Where-Object { $_.Trim() -and $_ -notmatch 'password|secret|token|_key' } | Select-Object -Last 5) -join ' | '
            throw "exit code $($p.ExitCode), summary '$summary'. Logs: $outLog, $errLog. Last lines: $tail"
        }
        "$summary in $([int]((Get-Date) - $started).TotalSeconds) s"
    }
    $null = Test-Step 'sso: the lab''s own compose stack was left alone' {
        Assert-True ((Get-SsoLabStackState) -eq $labBefore) 'the containers of patchwright-lab changed or restarted during the run'
        if ($labBefore) { 'same containers, not restarted' } else { 'no patchwright-lab containers were running' }
    }
}
