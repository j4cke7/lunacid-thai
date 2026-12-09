[CmdletBinding()]
param(
    [ValidateSet('Install','Uninstall','Status')][string]$Action = 'Status',
    [string]$GameRoot
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$maximumAssetBytes = 536870912
$Game = @{Title='Lunacid'; Process='LUNACID'; AppId='1745510'; Build='24780950'; AnyLocation=$true}
# Shared installer steps. The game part sets $Game (Title, Process, AppId, Build, AnyLocation), $GameRoot and $maximumAssetBytes.
function Assert-Hash($Value) {
    if ($Value -isnot [string] -or $Value -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid SHA-256 format.' }
}
function Assert-PositiveInteger($Value, [long]$Maximum) {
    if (($Value -isnot [int] -and $Value -isnot [long]) -or $Value -le 0 -or $Value -gt $Maximum) {
        throw 'Manifest resource bound/type violation.'
    }
}
function Assert-TrueBoolean($Value) {
    if ($Value -isnot [bool] -or $Value -cne $true) { throw 'Runtime attestation requires exact true booleans.' }
}
function Assert-Keys($Object, [string[]]$Keys) {
    if ($null -eq $Object -or $Object -isnot [pscustomobject]) { throw 'Invalid object type.' }
    $actual = @($Object.PSObject.Properties.Name)
    if ($actual.Count -ne $Keys.Count) { throw 'Unsupported object properties.' }
    foreach ($key in $Keys) { if ($actual -cnotcontains $key) { throw "Missing exact property: $key" } }
}
function Read-Json([string]$Path) {
    if ((Get-Item -LiteralPath $Path).Length -gt 1048576) { throw 'JSON resource bound exceeded.' }
    $raw = [IO.File]::ReadAllText($Path)
    # ConvertFrom-Json silently keeps the last of duplicate property names, so they are refused first.
    $sets = New-Object 'Collections.Generic.Stack[object]'
    foreach ($token in [regex]::Matches($raw, '"(?:[^"\\]|\\.)*"|[{}]')) {
        if ($token.Value -eq '{') { $sets.Push((New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase))) }
        elseif ($token.Value -eq '}') { if ($sets.Count -eq 0) { throw 'Invalid JSON nesting.' }; $null = $sets.Pop() }
        elseif ($raw.Substring($token.Index + $token.Length).TrimStart().StartsWith(':')) {
            $name = $token.Value | ConvertFrom-Json
            if ($sets.Count -eq 0 -or !$sets.Peek().Add([string]$name)) { throw 'Duplicate JSON property.' }
        }
    }
    return ($raw | ConvertFrom-Json)
}
function Assert-Identity($Identity) {
    Assert-Keys $Identity @('sha256','size')
    Assert-Hash $Identity.sha256
    Assert-PositiveInteger $Identity.size $maximumAssetBytes
}
function Read-PinnedList([string]$Json) {
    # Assign before @(): PowerShell 5.1 emits a parsed JSON array as one object, so @(ConvertFrom-Json '[]') has one element.
    $list = ConvertFrom-Json $Json
    return ,@($list)
}
function ConvertTo-Map($Object) {
    $map = @{}
    foreach ($property in $Object.PSObject.Properties) { $map[$property.Name] = $property.Value }
    return $map
}
# A new release always installs over an earlier one of the same mod, and its Uninstall removes any of them (user 2026-10-29).
# A package names the earlier releases it knows (ui/shipped_releases.json at build time). What is installed counts as ours
# only when its own evidence matches the current release or exactly one of those; anything else is refused unchanged.
function Find-OwnRelease($Releases, [string]$Key, [string]$Value) {
    $found = @(@($Releases) | Where-Object { $_.$Key -ceq $Value })
    if ($found.Count -eq 1) { return $found[0] }
    return $null
}
function Assert-OwnedFolder([string]$Directory, [hashtable]$Members, [string[]]$Extra = @(), [bool]$Partial = $false) {
    # The folder holds exactly a release's files (name to SHA-256) plus the files its installer writes itself; Partial allows
    # missing ones (an interrupted copy or removal).
    Assert-SafePath $Directory
    $items = @(Get-ChildItem -Force -LiteralPath $Directory)
    foreach ($item in $items) {
        Assert-SafePath $item.FullName
        if ($item.PSIsContainer -or (!$Members.ContainsKey($item.Name) -and @($Extra) -cnotcontains $item.Name)) { throw "Owned folder holds a file this mod did not write: $($item.FullName). Nothing was changed." }
        if ($Members.ContainsKey($item.Name) -and (Get-Sha $item.FullName) -cne $Members[$item.Name]) { throw "Changed file refused: $($item.Name) differs from the release that installed it. Nothing was changed." }
    }
    if (!$Partial -and $items.Count -ne $Members.Count + @($Extra).Count) { throw "Owned folder $Directory has missing files; it is left unchanged." }
}
function Assert-Previous($Previous, [string]$PinnedJson) {
    $pinned = Read-PinnedList $PinnedJson
    $Previous = @($Previous)
    if ($Previous.Count -ne $pinned.Count) { throw 'Unsupported previous output identity.' }
    for ($i = 0; $i -lt $pinned.Count; $i++) {
        if ($Previous[$i].sha256 -cne $pinned[$i].sha256 -or $Previous[$i].size -ne $pinned[$i].size) { throw 'Unsupported previous output identity.' }
    }
}
function Assert-SafePath([string]$Path) {
    $itemPath = [IO.Path]::GetFullPath($Path)
    while ($itemPath) {
        $pathItem = Get-Item -Force -LiteralPath $itemPath -ErrorAction SilentlyContinue
        if ($pathItem -and ($pathItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Reparse point refused: $itemPath"
        }
        $parent = [IO.Path]::GetDirectoryName($itemPath)
        if ($parent -eq $itemPath) { break }
        $itemPath = $parent
    }
}
function Assert-Contained([string]$Root, [string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    if (!$full.StartsWith($Root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw 'Path escape refused.' }
    Assert-SafePath $full
    return $full
}
function Get-Sha([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($hasher.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
    finally { $hasher.Dispose(); $stream.Dispose() }
}
function Get-BytesSha([byte[]]$Bytes) {
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($hasher.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant() }
    finally { $hasher.Dispose() }
}
function Assert-File([string]$Path, $Identity) {
    Assert-SafePath $Path
    if (!(Test-Path -LiteralPath $Path -PathType Leaf) -or (Get-Item -LiteralPath $Path).Length -ne $Identity.size -or (Get-Sha $Path) -cne $Identity.sha256) {
        throw "File missing or corrupt: $Path"
    }
}
function Assert-GameStopped {
    foreach ($gameProcess in @(Get-Process -Name $Game.Process -ErrorAction SilentlyContinue)) {
        # Elevated processes hide their path, so an unknown path counts as this game.
        if ($Game.AnyLocation -or !$gameProcess.Path -or [IO.Path]::GetDirectoryName($gameProcess.Path) -eq $GameRoot) {
            throw "Close $($Game.Title) before changing files."
        }
    }
}
function Find-SteamGame {
    $roots = @()
    foreach ($key in @('HKCU:\Software\Valve\Steam','HKLM:\SOFTWARE\WOW6432Node\Valve\Steam')) {
        $entry = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        if ($entry) { foreach ($property in @('SteamPath','InstallPath')) { if ($entry.PSObject.Properties.Name -contains $property) { $roots += $entry.$property } } }
    }
    $libraries = @($roots)
    foreach ($root in $roots) {
        $file = Join-Path $root 'steamapps\libraryfolders.vdf'
        if (Test-Path -LiteralPath $file) { foreach ($match in [regex]::Matches([IO.File]::ReadAllText($file), '"path"\s+"([^"]+)"')) { $libraries += $match.Groups[1].Value.Replace('\\','\') } }
    }
    $games = @()
    foreach ($library in @($libraries | Select-Object -Unique)) {
        $file = Join-Path $library ('steamapps\appmanifest_' + $Game.AppId + '.acf')
        if (Test-Path -LiteralPath $file) {
            $match = [regex]::Match([IO.File]::ReadAllText($file), '"installdir"\s+"([^"]+)"')
            if ($match.Success) { $games += Join-Path (Join-Path $library 'steamapps\common') $match.Groups[1].Value }
        }
    }
    if ($games.Count -eq 1) { return $games[0] }
    # Install.cmd and Uninstall.cmd set THAI_MOD_PICK, so a player picks the folder instead of typing a PowerShell command;
    # a direct or scripted run keeps the error and never waits on a dialog.
    if ($env:THAI_MOD_PICK -eq '1') {
        $picked = Resolve-PickedPath (Select-GameFolder @(Get-GameGuesses $libraries $games))
        if ($picked) { return $picked }
    }
    throw "Cannot identify one Steam installation. Pass -GameRoot with the $($Game.Title) folder (Steam > Manage > Browse local files)."
}
function Get-GameGuesses([string[]]$Libraries, [string[]]$Found) {
    # Steam's own answers first, then any steamapps\common folder holding the game's exe (a missing or stale appmanifest).
    $guesses = @($Found)
    foreach ($library in @($Libraries)) {
        $common = Join-Path $library 'steamapps\common'
        foreach ($folder in @(Get-ChildItem -LiteralPath $common -Directory -ErrorAction SilentlyContinue)) {
            if (Test-Path -LiteralPath (Join-Path $folder.FullName ($Game.Process + '.exe'))) { $guesses += $folder.FullName }
        }
    }
    return @($guesses | Where-Object { $_ } | Select-Object -Unique)
}
function Resolve-PickedPath([string]$Text) {
    # A pasted path may carry quotes or name the exe itself.
    if (!$Text) { return $null }
    $path = $Text.Trim().Trim('"').Trim()
    if (!$path) { return $null }
    if (Test-Path -LiteralPath $path -PathType Leaf) { $path = [IO.Path]::GetDirectoryName($path) }
    if ($path.Length -gt 3) { $path = $path.TrimEnd('\') }
    return $path
}
function Select-GameFolder([string[]]$Guesses) {
    # User 2026-10-28: the folder tree alone was hard to use; a box to paste a path, prefilled with the best guess.
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "$($Game.Title) Thai mod: game folder"
    $form.ClientSize = New-Object System.Drawing.Size(600, 170)
    $form.FormBorderStyle = 'FixedDialog'; $form.MaximizeBox = $false; $form.MinimizeBox = $false
    $form.StartPosition = 'CenterScreen'; $form.TopMost = $true
    $help = New-Object System.Windows.Forms.Label
    $help.Text = "Paste or type the $($Game.Title) folder, or click Browse.`nIn Steam: right-click the game > Manage > Browse local files, then copy the address bar."
    $help.SetBounds(12, 10, 576, 36)
    $box = New-Object System.Windows.Forms.ComboBox
    $box.DropDownStyle = 'DropDown'; $box.SetBounds(12, 52, 480, 24)
    foreach ($guess in @($Guesses)) { [void]$box.Items.Add($guess) }
    if (@($Guesses).Count -gt 0) { $box.Text = @($Guesses)[0] }
    $browse = New-Object System.Windows.Forms.Button
    $browse.Text = 'Browse...'; $browse.SetBounds(500, 51, 88, 26)
    $status = New-Object System.Windows.Forms.Label
    $status.SetBounds(12, 84, 576, 20)
    $update = {
        $path = Resolve-PickedPath $box.Text
        if ($path -and (Test-Path -LiteralPath (Join-Path $path ($Game.Process + '.exe')))) { $status.ForeColor = 'DarkGreen'; $status.Text = "Found $($Game.Process).exe in this folder." }
        else { $status.ForeColor = 'DarkRed'; $status.Text = "$($Game.Process).exe is not in this folder." }
    }
    $box.add_TextChanged($update); $box.add_SelectedIndexChanged($update)
    $browse.add_Click({
        $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
        $dialog.Description = "Select the $($Game.Title) game folder."
        $dialog.ShowNewFolderButton = $false
        $start = Resolve-PickedPath $box.Text
        if ($start -and (Test-Path -LiteralPath $start -PathType Container)) { $dialog.SelectedPath = $start }
        try { if ($dialog.ShowDialog($form) -eq [System.Windows.Forms.DialogResult]::OK) { $box.Text = $dialog.SelectedPath } } finally { $dialog.Dispose() }
    })
    $ok = New-Object System.Windows.Forms.Button
    $ok.Text = 'OK'; $ok.SetBounds(412, 128, 84, 28); $ok.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $cancel = New-Object System.Windows.Forms.Button
    $cancel.Text = 'Cancel'; $cancel.SetBounds(504, 128, 84, 28); $cancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.AcceptButton = $ok; $form.CancelButton = $cancel
    $form.Controls.AddRange(@($help, $box, $browse, $status, $ok, $cancel))
    & $update
    try { if ($form.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { return $box.Text } } finally { $form.Dispose() }
    return $null
}
function Read-SteamBuild {
    # User decision 2026-10-26: the Steam build label only warns. File hashes decide what may be patched.
    $library = [IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($GameRoot))
    $label = $null
    if ($library) {
        $acf = Join-Path $library ('appmanifest_' + $Game.AppId + '.acf')
        Assert-SafePath $acf
        if (Test-Path -LiteralPath $acf -PathType Leaf) {
            if ((Get-Item -LiteralPath $acf).Length -gt 1048576) { throw 'Steam app manifest bound exceeded.' }
            $text = [IO.File]::ReadAllText($acf)
            $apps = [regex]::Matches($text, '"appid"\s+"([^"\r\n]+)"')
            if ($apps.Count -ne 1 -or $apps[0].Groups[1].Value -cne $Game.AppId) { throw 'Steam app mismatch.' }
            $builds = [regex]::Matches($text, '"buildid"\s+"([^"\r\n]+)"')
            if ($builds.Count -eq 1) { $label = $builds[0].Groups[1].Value }
        }
    }
    if ($label -cne $Game.Build) {
        $seen = if ($label) { "Steam reports build $label" } else { 'Steam build is unknown' }
        Write-Warning "$seen, not the tested build $($Game.Build). Continuing with file hash checks."
    }
    return [pscustomobject]@{Label = $label; Changed = ($null -ne $label -and $label -cne $Game.Build)}
}
# One Unity data file patched by a CBDLT001 delta from its verified original backup. Needs installer_core.ps1 and $Action.
$copyBuffer = New-Object byte[] 1048576
function Copy-Count($Source, $Destination, [long]$Count) {
    while ($Count -gt 0) {
        $take = [int][Math]::Min($copyBuffer.Length, $Count)
        $got = $Source.Read($copyBuffer, 0, $take)
        if ($got -eq 0) { throw 'Truncated delta/source.' }
        $Destination.Write($copyBuffer, 0, $got)
        $Count -= $got
    }
}
function Expand-Delta([string]$SourcePath, [string]$StagePath, $member, [string]$patchPath) {
    $sourceStream = $null; $patchStream = $null; $writer = $null; $reader = $null
    try {
        $sourceStream = [IO.File]::Open($SourcePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        $patchStream = [IO.File]::Open($patchPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        $reader = New-Object IO.BinaryReader($patchStream)
        if ([Text.Encoding]::ASCII.GetString($reader.ReadBytes(8)) -ne 'CBDLT001') { throw 'Unsupported delta magic.' }
        $count = $reader.ReadUInt32()
        if ($count -ne $member.patch.operations -or $count -gt 1000000 -or
            $count -gt [Math]::Floor(($patchStream.Length - 12) / 17)) { throw 'Invalid operation count.' }
        $writer = [IO.File]::Open($StagePath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        for ($i = 0; $i -lt $count; $i++) {
            $kind = $reader.ReadByte(); $offset = $reader.ReadUInt64(); $length = $reader.ReadUInt64()
            if ($length -gt $member.output.size -or $writer.Position -gt $member.output.size - $length) { throw 'Delta output bounds exceeded.' }
            if ($kind -eq 0) {
                if ($offset -gt $sourceStream.Length -or $length -gt $sourceStream.Length - $offset) { throw 'Delta COPY bounds exceeded.' }
                $sourceStream.Position = [long]$offset
                Copy-Count $sourceStream $writer ([long]$length)
            } elseif ($kind -eq 1 -and $offset -eq 0) {
                Copy-Count $patchStream $writer ([long]$length)
            } else { throw 'Unsupported delta instruction.' }
        }
        if ($patchStream.Position -ne $patchStream.Length -or $writer.Length -ne $member.output.size) { throw 'Delta length mismatch.' }
        $writer.Flush($true)
    } finally {
        if ($writer) { $writer.Dispose() }
        if ($reader) { $reader.Dispose() }
        if ($patchStream) { $patchStream.Dispose() }
        if ($sourceStream) { $sourceStream.Dispose() }
    }
}
function Open-Shared([string]$Path) {
    return [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
}
function Assert-Known([string]$Path, [string]$Sha, $Identity) {
    if (!(Test-Path -LiteralPath $Path -PathType Leaf) -or (Get-Item -LiteralPath $Path).Length -ne $Identity.size -or $Sha -cne $Identity.sha256) {
        throw "File missing or corrupt: $Path"
    }
}
function Get-SeenSha([string]$Path, [hashtable]$Hashes) {
    if (!$Hashes.ContainsKey($Path)) { $Hashes[$Path] = Get-Sha $Path }
    return $Hashes[$Path]
}
function Get-DeltaRefusal([string]$Action, [string]$State, [bool]$BackupExists, [bool]$SteamChanged, $Plan) {
    $name = [IO.Path]::GetFileName($Plan.Target)
    if ($State -eq 'updated' -and !$SteamChanged) { return "$name is unknown or modified, and Steam does not report a newer build. The Thai backup is kept. Run Steam > Verify integrity of game files, then try again." }
    if ($State -eq 'updated' -and $Action -eq 'Install') { return "$name changed in a Steam update; this release cannot patch it. Wait for an updated Thai release." }
    # User 2026-10-28 met this after a test install made outside the installer; say how to recover.
    if ($State -in 'patched','previous' -and !$BackupExists -and !$Plan.OriginalBackup) { return 'The game file is already modified and this mod has no backup of the original. In Steam: right-click the game > Properties > Installed Files > Verify integrity of game files, then run Install.cmd again.' }
}
# A build that writes several files gives one plan per file. Every file is checked in Status first, so a missing or unknown
# file refuses before any file changes; then each is installed or restored in turn, and a rerun finishes an interrupted one.
function Invoke-DeltaInstallSet($Plans) {
    $hashes = @{}
    $states = @(foreach ($plan in @($Plans)) { Invoke-DeltaInstall $plan 'Status' $hashes })
    if ($Action -eq 'Status') { return ($states -join [Environment]::NewLine) }
    for ($i = 0; $i -lt $states.Count; $i++) {
        $seen = [regex]::Match($states[$i], '^State=(\w+); backup=(\w+); steam_changed=(\w+);').Groups
        $refusal = Get-DeltaRefusal $Action $seen[1].Value ($seen[2].Value -eq 'True') ($seen[3].Value -eq 'True') @($Plans)[$i]
        if ($refusal) { throw "$refusal Nothing was changed." }
    }
    return (@(foreach ($plan in @($Plans)) { Invoke-DeltaInstall $plan $Action $hashes }) -join [Environment]::NewLine)
}
# $Plan: Target, Backup, Stage, BackupStage, Lock (full paths), Member (original/output/patch), Previous (every earlier release's output),
# PatchPath, Support (@{path; identity} the mod reads but never writes), OriginalBackup (optional), Suffix (Status/result tag).
# $Hashes: path -> sha256 the Status pass of this run read, so the second pass classifies without reading again; before any
# change it re-reads the target under the operation lock and the backup once it holds it open.
function Invoke-DeltaInstall($Plan, [string]$Mode = $Action, [hashtable]$Hashes = @{}) {
    $target = $Plan.Target; $backup = $Plan.Backup; $stage = $Plan.Stage; $backupStage = $Plan.BackupStage; $member = $Plan.Member
    foreach ($path in @($target,$backup,$stage,$backupStage,$Plan.Lock)) { Assert-SafePath $path }
    if (!(Test-Path -LiteralPath $target -PathType Leaf)) { throw 'Game target file missing.' }
    $name = [IO.Path]::GetFileName($target)
    $lock = $null; $held = @(); $ownStage = $false; $ownBackupStage = $false
    try {
        $held += Open-Shared $Plan.PatchPath
        $steam = Read-SteamBuild
        Assert-GameStopped
        $support = @()
        foreach ($file in @($Plan.Support)) {
            $path = Assert-Contained $GameRoot (Join-Path $GameRoot $file.path)
            $seen = $null
            if (Test-Path -LiteralPath $path -PathType Leaf) { $held += Open-Shared $path; $seen = Get-Sha $path }
            $support += [pscustomobject]@{path=$file.path; full=$path; seen=$seen; tested=($seen -ceq $file.identity.sha256 -and (Get-Item -LiteralPath $path).Length -eq $file.identity.size)}
        }
        $changed = @($support | Where-Object { !$_.tested } | ForEach-Object { $_.path })
        if ($changed.Count -and $Mode -eq 'Install') { Write-Warning (($changed -join ', ') + ' differs from the tested build. Thai text may misbehave; run Uninstall if it does.') }
        $targetSha = Get-SeenSha $target $Hashes
        $backupExists = Test-Path -LiteralPath $backup
        if ($backupExists) { Assert-Known $backup (Get-SeenSha $backup $Hashes) $member.original }
        if ($targetSha -ceq $member.original.sha256) { Assert-Known $target $targetSha $member.original; $state = 'original' }
        elseif ($targetSha -ceq $member.output.sha256) { Assert-Known $target $targetSha $member.output; $state = 'patched' }
        elseif ($prior = Find-OwnRelease $Plan.Previous 'sha256' $targetSha) {
            # An earlier release's output is replaced only from the verified original backup, on any Steam build label.
            Assert-Known $target $targetSha $prior; $state = 'previous'
        }
        # Only this mod writes this backup, so beside it an unknown file on the same Steam build is an older release's
        # output; it is rebuilt from the backup (user 2026-10-28: 1.0.5 refused a machine that had an older version).
        elseif ($backupExists -and !$steam.Changed) { $state = 'previous' }
        else { $state = 'updated' }
        if ($Mode -eq 'Status') { return "State=$state; backup=$backupExists; steam_changed=$([bool]$steam.Changed); tested_support=$($changed.Count -eq 0); build=$($Game.Build)$($Plan.Suffix)" }
        $refusal = Get-DeltaRefusal $Mode $state $backupExists $steam.Changed $Plan
        if ($refusal) { throw $refusal }
        $lock = [IO.File]::Open($Plan.Lock, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        if ($lock.Length -ne 0) { throw 'Unknown lock content; refusing ownership.' }
        if ((Get-Sha $target) -cne $targetSha) { throw 'Target changed before operation lock.' }
        if ($state -eq 'updated') {
            # Steam replaced the patched file in a new build; only the verified backup is ours to remove.
            if (!$backupExists) { return 'Steam already replaced the patched file. Nothing to remove.' }
            Assert-File $backup $member.original; [IO.File]::Delete($backup)
            return 'Steam already replaced the patched file. Removed the Thai backup; game files are untouched.'
        }
        # An interrupted stage is ours only when its complete bytes match a pinned identity.
        foreach ($temporary in @($stage,$backupStage)) {
            if (Test-Path -LiteralPath $temporary) {
                $temporarySha = Get-Sha $temporary
                if ($temporarySha -cne $member.original.sha256 -and ($temporary -cne $stage -or $temporarySha -cne $member.output.sha256)) { throw 'Unknown/partial recovery stage; preserve for manual inspection.' }
                [IO.File]::Delete($temporary)
            }
        }
        if ($state -ne 'original' -and !$backupExists) { Assert-File $Plan.OriginalBackup $member.original }
        if ($Mode -eq 'Uninstall' -and $state -eq 'original') { return 'Already original.' }
        if (!$backupExists) {
            $source = if ($state -eq 'original') { $target } else { $Plan.OriginalBackup }
            $ownBackupStage = $true
            [IO.File]::Copy($source, $backupStage, $false)
            Assert-File $backupStage $member.original
            [IO.File]::Move($backupStage, $backup)
            $ownBackupStage = $false
        }
        $held += Open-Shared $backup
        Assert-File $backup $member.original
        if ($Mode -eq 'Install' -and $state -eq 'patched') { return 'Already installed.' }
        $ownStage = $true
        if ($Mode -eq 'Install') { Expand-Delta $backup $stage $member $Plan.PatchPath; $expected = $member.output }
        else { [IO.File]::Copy($backup, $stage, $false); $expected = $member.original }
        Assert-File $stage $expected
        Assert-GameStopped
        if ((Get-Sha $target) -cne $targetSha) { throw 'Target changed during operation.' }
        foreach ($file in $support) {
            if ($file.seen -and (Get-Sha $file.full) -cne $file.seen) { throw "Game file changed during operation: $($file.path)" }
        }
        [IO.File]::Replace($stage, $target, [NullString]::Value)
        $ownStage = $false
        Assert-File $target $expected
        return "$Mode complete. SHA256=$($expected.sha256)$($Plan.Suffix)"
    } finally {
        if ($ownStage -and [IO.File]::Exists($stage)) { [IO.File]::Delete($stage) }
        if ($ownBackupStage -and [IO.File]::Exists($backupStage)) { [IO.File]::Delete($backupStage) }
        foreach ($handle in $held) { $handle.Dispose() }
        if ($lock) { $lock.Dispose() }
    }
}
# Each game file the Thai build writes is one delta from its pinned original. Every file is checked before any changes, and
# each original is kept beside its file as a verified backup that Uninstall restores.
$Files = Read-PinnedList '[{"target":"LUNACID_Data/resources.assets","original":{"sha256":"77a7123bdc8d56f40446756de45e3720e960130c7fed4a7600955145d53e498a","size":38288952},"output":{"sha256":"feb21e32b94734c348f42e0b2c1d1a26831b1efbed6afa5d7e7aea912ae1797d","size":38615944},"patch":{"file":"resources.cbd","sha256":"5a051700d46abe276111ecfaabbdb1988fa92ecc1f554bd69ad6a54fa82c18af","size":2393832,"operations":4},"previous":[{"sha256":"43c725f76072c71e71e8342907a9e6551886cac9e59399c1938ed5e75565a919","size":38615896}]},{"target":"LUNACID_Data/sharedassets0.assets","original":{"sha256":"4dec350432ccef6ee9a5a8a4301053ad632df64d52b865bb1d7d178a23df21ae","size":224884360},"output":{"sha256":"a620bd71c1a04890fd5658be5e5eba2d4097e0551833a20196ade7b969bfda1f","size":231306740},"patch":{"file":"sharedassets0.cbd","sha256":"e084e47af67da2c5f2f00f58874b83a9e6394684bc41223967738f17e6046ff9","size":6504553,"operations":9},"previous":[]},{"target":"LUNACID_Data/level0","original":{"sha256":"c1535a5556a097fcf1d4f48ef7efcd33c23fe2c3b01fde2f717473533d47570b","size":4334596},"output":{"sha256":"b9947594f139ece830272e4268e105550562f7168f6061bde20beb4eb7a3d688","size":4334612},"patch":{"file":"level0.cbd","sha256":"218ee60522bcd93573be3b58280422868944a4c66f74e39e7431448f1f9bde09","size":207448,"operations":4},"previous":[]},{"target":"LUNACID_Data/Resources/unity default resources","original":{"sha256":"8da70977e96d8cc279c51cc97cb472508b37376a5ec2faf63e7ecb1c3dbeeac0","size":4844912},"output":{"sha256":"42b3dff1e3c7f504e55e42c800a5c7f8ae76b779373a85e06203ea316309a537","size":5044166},"patch":{"file":"unity default resources.cbd","sha256":"44aa338f035cb8b25f0d9d6f9c4eb226956fc09169ceedabec0bdef68d80680d","size":203735,"operations":5},"previous":[]}]'
$Package = @{ManifestSha='b635ea9ff7ca54baf5214677091dde4f97df9dcc48957883900e9712336e515d'; Test=$false; Suffix=''}

try {
    if ($Package.Test) { Write-Warning 'TEST PACKAGE: for the in-game check only, not a release.' }
    Assert-SafePath $PSScriptRoot
    $manifestPath = Join-Path $PSScriptRoot 'manifest.json'
    Assert-SafePath $manifestPath
    if (!(Test-Path -LiteralPath $manifestPath -PathType Leaf) -or (Get-Sha $manifestPath) -cne $Package.ManifestSha) { throw 'manifest.json is not the one this installer was built with.' }
    if (!$GameRoot) { $GameRoot = Find-SteamGame }
    $GameRoot = [IO.Path]::GetFullPath($GameRoot).TrimEnd([char[]]@('\','/'))
    Assert-SafePath $GameRoot
    $plans = @(foreach ($file in $Files) {
        Assert-Identity $file.original; Assert-Identity $file.output
        $patchPath = Join-Path $PSScriptRoot $file.patch.file
        Assert-File $patchPath ([pscustomobject]@{sha256=$file.patch.sha256; size=$file.patch.size})
        $target = Assert-Contained $GameRoot (Join-Path $GameRoot $file.target)
        $data = [IO.Path]::GetDirectoryName($target); $name = [IO.Path]::GetFileName($target)
        @{Target=$target; Backup=(Join-Path $data ".$name.thai-original-$($Game.Build).bak"); Stage=(Join-Path $data ".$name.thai-stage.tmp")
          BackupStage=(Join-Path $data ".$name.thai-backup.tmp"); Lock=(Join-Path $data ".$name.thai.lock"); Member=$file
          Previous=@($file.previous); PatchPath=$patchPath; Support=@(); OriginalBackup=$null; Suffix=$Package.Suffix}
    })
    Write-Output (Invoke-DeltaInstallSet $plans)
} catch {
    Write-Error -ErrorAction Continue $_
    exit 1
}
