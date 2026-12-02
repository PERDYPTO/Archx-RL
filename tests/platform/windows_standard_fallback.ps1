# Disposable hosted runner only: exercise fallback as a temporary non-admin.
# Never log the account, credential, synthetic identifier or temporary paths.
$ErrorActionPreference = 'Stop'
$stage = 'initialize'
$failed = $false
$created = $false
$folderCreated = $false
$secure = $null
$accountName = 'axf' + [Guid]::NewGuid().ToString('N').Substring(0, 12)
$folder = Join-Path $env:PUBLIC ('axf-' + [Guid]::NewGuid().ToString('N'))
try {
    $stage = 'create-account'
    $bytes = [byte[]]::new(32)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    $password = 'Ax9!' + [Convert]::ToBase64String($bytes)
    [Array]::Clear($bytes, 0, $bytes.Length)
    $secure = ConvertTo-SecureString $password -AsPlainText -Force
    $password = $null
    $account = New-LocalUser -Name $accountName -Password $secure -AccountExpires (Get-Date).AddHours(1)
    $created = $true
    if (-not (Get-LocalGroupMember -SID 'S-1-5-32-545' | Where-Object { $_.SID -eq $account.SID })) {
        Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $accountName
    }
    if (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID -eq $account.SID }) { throw 'unexpected group' }
    $stage = 'prepare'
    New-Item -ItemType Directory -Path $folder | Out-Null
    $folderCreated = $true
    $access = [System.Security.AccessControl.DirectorySecurity]::new()
    $access.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($account.SID, [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18'),
                        [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) {
        $access.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    Set-Acl -Path $folder -AclObject $access
    $exe = Join-Path $folder 'fixture.exe'
    Copy-Item 'build/platform/Release/archx_private_fallback.exe' $exe
    $probe = Join-Path $folder 'probe.exe'
    Copy-Item 'build/native-relocated/bin/archx-probe.exe' $probe
    Copy-Item 'build/native-relocated/bin/archx.dll' (Join-Path $folder 'archx.dll')
    $data = Join-Path $folder 'data'
    New-Item -ItemType Directory -Path $data | Out-Null
    function Invoke-Child([string] $file, [string] $arguments) {
        $start = [System.Diagnostics.ProcessStartInfo]::new()
        $start.FileName = $file
        $start.Arguments = $arguments
        $start.WorkingDirectory = $folder
        $start.UseShellExecute = $false
        $start.UserName = $accountName
        $start.Domain = '.'
        $start.Password = $secure
        $start.LoadUserProfile = $false
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.Environment.Clear()
        $start.Environment['SystemRoot'] = $env:SystemRoot
        $start.Environment['LOCALAPPDATA'] = $data
        $proc = [System.Diagnostics.Process]::Start($start)
        try {
            $out = $proc.StandardOutput.ReadToEndAsync()
            $err = $proc.StandardError.ReadToEndAsync()
            if (-not $proc.WaitForExit(20000)) { $proc.Kill(); throw 'timeout' }
            if ($proc.ExitCode -ne 0 -or $out.Result.Length -gt 2048) { throw 'child failed' }
            return $out.Result.Trim()
        } finally { $proc.Dispose() }
    }
    $stage = 'standard-user-persistence'
    $first = Invoke-Child $exe '--require-standard-user'
    $second = Invoke-Child $exe '--require-standard-user'
    if ($first -cnotmatch '^[0-9a-f]{64}$' -or $first -cne $second) { throw 'unstable fallback' }
    $first = $null; $second = $null
    $stage = 'standard-user-native-collector'
    $collection = (Invoke-Child $probe 'collect') | ConvertFrom-Json
    if ($collection.platform -cne 'windows' -or $collection.signals.Count -ne 3) { throw 'invalid collection' }
    $identifier = (Invoke-Child $probe 'identify --pepper synthetic-pepper') | ConvertFrom-Json
    if ($identifier.device_hash -cnotmatch '^[0-9a-f]{64}$') { throw 'invalid result' }
    $identifier = $null; $collection = $null
    $stage = 'remove-user-owned-data'
    $cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $null = Invoke-Child $cmd ('/d /c rmdir /s /q "' + (Join-Path $data 'archx') + '"')
    Write-Output '::notice title=Standard-user fallback::Synthetic private persistence passed without administrator membership.'
} catch {
    Write-Output "::error title=Standard-user fallback failed::Phase: $stage"
    $failed = $true
} finally {
    try {
        if ($secure -and $data -and (Test-Path (Join-Path $data 'archx')) -and (Get-Command Invoke-Child -ErrorAction SilentlyContinue)) {
            $cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
            $null = Invoke-Child $cmd ('/d /c rmdir /s /q "' + (Join-Path $data 'archx') + '"')
        }
    } catch { $failed = $true }
    if ($secure) { $secure.Dispose() }
    try { if ($folderCreated) { Remove-Item $folder -Recurse -Force } } catch { $failed = $true }
    try { if ($created) { Remove-LocalUser -Name $accountName } } catch { $failed = $true }
}
if ($failed) { Write-Output '::error title=Standard-user fallback failed::Test or cleanup failed.'; exit 1 }
