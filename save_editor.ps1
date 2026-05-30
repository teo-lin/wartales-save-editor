# patch_tavern.ps1
# Standalone, self-contained patcher for tavern recruits.
# Performs in ONE load/repack cycle:
#   1. Sets Willpower delta for every detected tavern recruit (default +5).
#   2. Replaces visible traits per recruit (interactive selection unless
#      -NewTraits is supplied as a same-for-all shortcut).
#
# Recruits are auto-detected: any unit whose 200-byte pre-context contains
# "Recruit". Profession / personality traits are preserved.
#
# Designed for right-click -> Run with PowerShell. Prompts for SaveFile if not
# given, walks through trait selection per recruit, then pauses on
# "Press Enter to close" so the console stays open for review.
#
# Usage:
#   .\patch_tavern.ps1
#   .\patch_tavern.ps1 -SaveFile "..\save017.dat"
#   .\patch_tavern.ps1 -SaveFile "..\save017.dat" -TargetWP 3
#   .\patch_tavern.ps1 -SaveFile "..\save017.dat" -NewTraits "Lone,Strong"
#   .\patch_tavern.ps1 -SaveFile "..\save017.dat" -NewTraits "Lone,Strong" -OutFile "..\out.dat"

param(
    [Parameter(Mandatory)][string]$SaveFile,
    [int]   $TargetWP  = 5,
    [string]$NewTraits = "",
    [string]$OutFile   = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
$CIPHER      = [System.Convert]::ToUInt32("CAFECAFE", 16)
$ISO         = [System.Text.Encoding]::GetEncoding("iso-8859-1")
$UNIT_MARKER = [byte[]]@(0x91, 0x6A, 0x06)
$TRAIT_TAIL  = [byte[]]@(0x00, 0x00, 0x01, 0x00, 0x00)

$PROFESSION_TRAITS = [System.Collections.Generic.HashSet[string]]::new()
@("Tinkerer","Woodcutter","Trapper","Blacksmith","Miner","Cook","Farmer","Hunter","Herbalist","Scholar") |
    ForEach-Object { [void]$PROFESSION_TRAITS.Add($_) }

# Selectable visible traits in menu order.
# Ui  = in-game display label, Key = internal save-data key, Conf = verified.
$TRAIT_MENU = @(
    @{ Ui = "Solitary";      Key = "Lone";         Conf = $true  },
    @{ Ui = "Cooperative";   Key = "Cooperative";  Conf = $true  },
    @{ Ui = "Audacious";     Key = "Intrepid";     Conf = $true  },
    @{ Ui = "Patient";       Key = "Patient";      Conf = $true  },
    @{ Ui = "Strong";        Key = "Strong";       Conf = $true  },
    @{ Ui = "Nimble";        Key = "Nimble";       Conf = $true  },
    @{ Ui = "Bloodthirsty";  Key = "Bloodthirsty"; Conf = $true  },
    @{ Ui = "Thick-skinned"; Key = "HardSkin";     Conf = $true  },
    @{ Ui = "Brawny";        Key = "Robust";       Conf = $true  },
    @{ Ui = "Confident";     Key = "Confident";    Conf = $true  },
    @{ Ui = "Hard-working";  Key = "Worker";       Conf = $true  },
    @{ Ui = "Heavy sleeper"; Key = "HeavySleep";   Conf = $true  },
    @{ Ui = "Raised by boars"; Key = "BoarRaised"; Conf = $true  },
    @{ Ui = "Voluntary";     Key = "Volunteer";    Conf = $true  },
    @{ Ui = "Quick";         Key = "Fast";         Conf = $true  },
    @{ Ui = "Lazy";          Key = "Pretending";   Conf = $true  },
    @{ Ui = "Loafer";        Key = "Slacker";      Conf = $true  },
    @{ Ui = "Stocky";        Key = "Laborious";    Conf = $true  },
    @{ Ui = "Depressed";     Key = "Depressive";   Conf = $true  },
    @{ Ui = "Clever";        Key = "Smart";        Conf = $true  },
    @{ Ui = "Drunkard";      Key = "Alcoholic";    Conf = $true  }
)

# Pretty-print known `kind` strings.
$KIND_TO_CLASS = @{
    "Swordman"   = "Swordsman"
    "Axeman"     = "Axe Warrior"
    "Spearman"   = "Spearman"
    "Brute"      = "Brute"
    "Maceman"    = "Brute"
    "Ranger"     = "Ranger"
    "Bowman"     = "Bowman"
    "Archer"     = "Archer"
    "Arbalist"   = "Crossbowman"
    "Inquisitor" = "Inquisitor"
    "Pugilist"   = "Pugilist"
    "Thaumaturge"= "Thaumaturge"
}

# ---------------------------------------------------------------------------
# Crypto helpers
# ---------------------------------------------------------------------------
function Invoke-Cipher([byte[]] $buf) {
    $n = [math]::Floor($buf.Length / 4)
    for ($i = 0; $i -lt $n; $i++) {
        $p = [uint32]($i * 4)
        $w = [BitConverter]::ToUInt32($buf, $i * 4)
        $d = [uint32]($w -bxor $p -bxor $CIPHER)
        $b = [BitConverter]::GetBytes($d)
        [Array]::Copy($b, 0, $buf, $i * 4, 4)
    }
}

function Decompress-Zlib([byte[]] $data) {
    $ms = New-Object System.IO.MemoryStream(,$data)
    $ms.ReadByte() | Out-Null
    $ms.ReadByte() | Out-Null
    $ds  = New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Decompress)
    $out = New-Object System.IO.MemoryStream
    $ds.CopyTo($out)
    return [byte[]]($out.ToArray())
}

function Compress-Zlib([byte[]] $data) {
    $out = New-Object System.IO.MemoryStream
    $out.WriteByte(0x78)
    $out.WriteByte(0x9C)
    $ds = New-Object System.IO.Compression.DeflateStream($out, [System.IO.Compression.CompressionMode]::Compress, $true)
    $ds.Write($data, 0, $data.Length)
    $ds.Close()
    $a = [uint32]1; $b2 = [uint32]0
    foreach ($byte in $data) { $a = ($a + $byte) % 65521; $b2 = ($b2 + $a) % 65521 }
    [byte[]]$adler = [BitConverter]::GetBytes([uint32](($b2 -shl 16) -bor $a))
    [Array]::Reverse($adler)
    $out.Write($adler, 0, 4)
    return [byte[]]($out.ToArray())
}

function Compute-Sig([byte[]] $decompressedBody) {
    $sha1 = [System.Security.Cryptography.SHA1]::Create()
    [byte[]]$h = $sha1.ComputeHash($decompressedBody)
    [byte[]]$result = [byte[]]::new(20)
    for ($i = 0; $i -lt 20; $i++) {
        $result[$i] = if ($i + 8 -lt 20) { [byte]($h[$i] -bxor $h[$i + 8]) } else { $h[$i] }
    }
    return $result
}

# ---------------------------------------------------------------------------
# hxbit helpers
# ---------------------------------------------------------------------------
function Read-HxInt([byte[]] $buf, [int] $pos) {
    if ($buf[$pos] -lt 128) { return @{ Val = [int]$buf[$pos]; Len = 1 } }
    return @{ Val = [BitConverter]::ToInt32($buf, $pos + 1); Len = 5 }
}

function Write-HxInt([byte[]] $buf, [int] $pos, [int] $value) {
    $cur = Read-HxInt $buf $pos
    if ($cur.Len -eq 1) {
        if ($value -lt 0 -or $value -gt 127) { throw "Value $value does not fit in 1-byte hxbit slot at offset $pos" }
        $buf[$pos] = [byte]$value
    } else {
        $buf[$pos] = 0x80
        [Array]::Copy([BitConverter]::GetBytes([int32]$value), 0, $buf, $pos + 1, 4)
    }
}

function HxStr-Bytes([string] $s) {
    $utf8 = [System.Text.Encoding]::UTF8.GetBytes($s)
    return [byte[]](@([byte]($utf8.Length + 1)) + $utf8)
}

# ---------------------------------------------------------------------------
# Trait helpers
# ---------------------------------------------------------------------------
function Build-TraitEntry([string] $name) {
    [byte[]]$utf8 = [System.Text.Encoding]::UTF8.GetBytes($name)
    return [byte[]](@([byte]($utf8.Length + 1)) + $utf8 + $TRAIT_TAIL)
}

function Build-FullTraitEntry([string] $name, [uint32] $oid, [byte[]] $classRef) {
    if ($classRef.Length -ne 8) { throw "Build-FullTraitEntry: classRef must be 8 bytes (got $($classRef.Length))" }
    [byte[]]$utf8     = [System.Text.Encoding]::UTF8.GetBytes($name)
    [byte[]]$oidBytes = [BitConverter]::GetBytes($oid)
    $result = [System.Collections.Generic.List[byte]]::new()
    [void]$result.Add([byte]0x80)
    $result.AddRange($oidBytes)
    $result.AddRange($classRef)
    [void]$result.Add([byte]($utf8.Length + 1))
    $result.AddRange($utf8)
    $result.AddRange($TRAIT_TAIL)
    return [byte[]]($result.ToArray())
}

# Visible-trait scan: find every TRAIT_TAIL within 400 bytes of $start, backward-scan
# for a valid [lenP1][name] pair. Returns positions per entry.
function Find-VisibleTraits([byte[]] $body, [string] $bodyStr, [int] $start) {
    $countHx   = Read-HxInt $body $start
    $afterCnt  = $start + $countHx.Len
    $tailStr   = $ISO.GetString($TRAIT_TAIL)
    $tailLen   = $TRAIT_TAIL.Length
    $searchEnd = $start + 400
    $searchPos = $afterCnt
    $entries   = [System.Collections.Generic.List[object]]::new()

    while ($searchPos -lt $searchEnd) {
        $limit = [math]::Min($searchEnd - $searchPos, $bodyStr.Length - $searchPos)
        if ($limit -le 0) { break }
        $tp = $bodyStr.IndexOf($tailStr, $searchPos, $limit, [System.StringComparison]::Ordinal)
        if ($tp -lt 0) { break }

        $tName = $null; $tLenPos = -1
        for ($sLen = 3; $sLen -le 24; $sLen++) {
            $lenPos = $tp - $sLen
            if ($lenPos -ge $afterCnt -and $body[$lenPos] -eq $sLen) {
                $cand = [System.Text.Encoding]::UTF8.GetString($body, $lenPos + 1, $sLen - 1)
                if ($cand -match '^[A-Z][a-zA-Z]+$') { $tName = $cand; $tLenPos = $lenPos; break }
            }
        }
        if ($tName) {
            $entries.Add([PSCustomObject]@{ Name = $tName; LenPos = $tLenPos; TailEnd = $tp + $tailLen }) | Out-Null
        }
        $searchPos = $tp + $tailLen
    }

    return @{ Entries = $entries.ToArray() }
}

# OID + class-ref capture from existing trait entries.
function Find-MaxTraitOID([byte[]] $body, [string] $bodyStr) {
    $tailStr  = $ISO.GetString($TRAIT_TAIL)
    $maxOID   = 0
    $hits     = 0
    $classRef = $null
    $pos      = 40000
    while (($pos = $bodyStr.IndexOf($tailStr, $pos, [System.StringComparison]::Ordinal)) -ge 0) {
        for ($sLen = 3; $sLen -le 24; $sLen++) {
            $lenPos = $pos - $sLen
            if ($lenPos -lt 13) { break }
            if ($body[$lenPos] -ne $sLen) { continue }
            $cand = [System.Text.Encoding]::UTF8.GetString($body, $lenPos + 1, $sLen - 1)
            if ($cand -notmatch '^[A-Z][a-zA-Z]+$') { continue }
            if ($body[$lenPos - 13] -ne 0x80)      { break }
            $oid = [BitConverter]::ToInt32($body, $lenPos - 12)
            if ($oid -gt 0 -and $oid -gt $maxOID) { $maxOID = $oid }
            if ($null -eq $classRef) {
                $classRef = [byte[]]::new(8)
                [Array]::Copy($body, $lenPos - 8, $classRef, 0, 8)
            }
            $hits++
            break
        }
        $pos += $TRAIT_TAIL.Length
    }
    return @{ Max = $maxOID; Count = $hits; ClassRef = $classRef }
}

# Global hxbit-int scan to find a safe OID floor that doesn't collide with any
# already-serialized object (units, items, etc).
function Find-MaxGlobalOID([byte[]] $body) {
    $maxVal = 0
    $i      = 40000
    $end    = $body.Length - 5
    while ($i -lt $end) {
        if ($body[$i] -eq 0x80) {
            $val = [BitConverter]::ToInt32($body, $i + 1)
            if ($val -gt 0 -and $val -lt 2000000000 -and $val -gt $maxVal) { $maxVal = $val }
        }
        $i++
    }
    return $maxVal
}

# baseSalary position via armor color-block. Returns position of baseSalary
# hxbit int. From there: dueSalary follows, then traits[count+1] header.
function Find-SalaryPos([byte[]] $body, [int] $mpos) {
    $searchFrom = $mpos + 300
    $searchTo   = [math]::Min($body.Length - 10, $mpos + 900)
    for ($cp = $searchFrom; $cp -lt $searchTo; $cp++) {
        if ($body[$cp]   -eq 0x80 -and
            $body[$cp+4] -eq 0xFF -and
            $body[$cp+5] -eq 0x80 -and
            $body[$cp+6] -eq 0xFF -and
            $body[$cp+7] -eq 0xFF -and
            $body[$cp+8] -eq 0xFF -and
            $body[$cp+9] -eq 0xFF -and
            -not ($body[$cp+1] -eq 0xFF -and $body[$cp+2] -eq 0xFF -and $body[$cp+3] -eq 0xFF)) {
            return $cp + 10 + 5
        }
    }
    return -1
}

# `kind` hxbit string sits one gender byte after the unit name.
function Find-UnitKind([byte[]] $body, [int] $nameOff) {
    $nameLp1 = $body[$nameOff]
    if ($nameLp1 -lt 2 -or $nameLp1 -gt 32) { return $null }
    $kindLenPos = $nameOff + $nameLp1 + 1
    if ($kindLenPos -ge $body.Length) { return $null }
    $kindLp1 = $body[$kindLenPos]
    if ($kindLp1 -lt 2 -or $kindLp1 -gt 32) { return $null }
    $kindLen = $kindLp1 - 1
    if ($kindLenPos + 1 + $kindLen -gt $body.Length) { return $null }
    $kind = [System.Text.Encoding]::UTF8.GetString($body, $kindLenPos + 1, $kindLen)
    if ($kind -notmatch '^[A-Za-z]+$') { return $null }
    return $kind
}

# ---------------------------------------------------------------------------
# Interactive trait-selection helpers
# ---------------------------------------------------------------------------
function Show-TraitMenu {
    Write-Host "=== AVAILABLE VISIBLE TRAITS ==="
    Write-Host "  ('?' = internal save-data key is a guess, may not match a real game trait)"
    Write-Host ""
    for ($i = 0; $i -lt $TRAIT_MENU.Count; $i++) {
        $t    = $TRAIT_MENU[$i]
        $mark = if ($t.Conf) { ' ' } else { '?' }
        Write-Host ("  [{0,2}] {1} {2,-14}  (internal key: {3})" -f ($i + 1), $mark, $t.Ui, $t.Key)
    }
    Write-Host ""
}

function Select-TraitsForRecruit($recruit, [int]$idx, [int]$total) {
    $cur = if ($recruit.VisibleTraits.Count -gt 0) {
        ($recruit.VisibleTraits | ForEach-Object { $_.Name }) -join ', '
    } else { '(none)' }
    Write-Host ("--- Recruit {0}/{1}: {2,-14} class={3,-22} -- current: [{4}]" -f `
        $idx, $total, $recruit.Name, $recruit.Class, $cur)

    while ($true) {
        $reply = Read-Host "  Pick 2-3 traits (e.g. 1,4,7), or Enter to skip"
        if ([string]::IsNullOrWhiteSpace($reply)) {
            Write-Host "  -> skipped"
            return $null
        }

        $nums    = @($reply -split '[,\s]+' | Where-Object { $_ -ne '' })
        $valid   = $true
        $picks   = @()
        $picksUi = @()
        foreach ($n in $nums) {
            if (-not ($n -match '^\d+$')) { Write-Host "  -> '$n' is not a number"; $valid = $false; break }
            $i = [int]$n - 1
            if ($i -lt 0 -or $i -ge $TRAIT_MENU.Count) {
                Write-Host "  -> '$n' is out of range (1..$($TRAIT_MENU.Count))"; $valid = $false; break
            }
            $picks   += $TRAIT_MENU[$i].Key
            $picksUi += $TRAIT_MENU[$i].Ui
        }
        if (-not $valid) { continue }
        if ($picks.Count -lt 2 -or $picks.Count -gt 3) {
            Write-Host "  -> please pick 2 or 3 traits (you picked $($picks.Count))"
            continue
        }
        $dupes = @($picks | Group-Object | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
        if ($dupes.Count -gt 0) {
            Write-Host "  -> duplicate trait(s): $($dupes -join ', '). Pick distinct entries."
            continue
        }
        Write-Host ("  -> {0}  (internal: {1})" -f ($picksUi -join ', '), ($picks -join ', '))
        return ,$picks
    }
}

# ===========================================================================
# Main
# ===========================================================================
try {

$savePath = if ([System.IO.Path]::IsPathRooted($SaveFile)) { $SaveFile } else { Join-Path $PSScriptRoot $SaveFile }
$destPath = if ($OutFile -ne "") {
    if ([System.IO.Path]::IsPathRooted($OutFile)) { $OutFile } else { Join-Path $PSScriptRoot $OutFile }
} else { $savePath }

Write-Host "============================================================"
Write-Host "patch_tavern.ps1  --  Willpower + traits, one combined pass"
Write-Host "============================================================"
Write-Host "Save     : $savePath"
Write-Host "TargetWP : $TargetWP"
Write-Host "NewTraits: $(if ($NewTraits) { "$NewTraits (applied to all)" } else { '(interactive per recruit)' })"
Write-Host ""

if (-not (Test-Path $savePath)) { throw "File not found: $savePath" }
$raw = [System.IO.File]::ReadAllBytes($savePath)
if ($raw.Length -lt 12) { throw "File too small" }
if ([System.Text.Encoding]::ASCII.GetString($raw[0..2]) -ne "WTA") { throw "Not a Wartales save" }
Write-Host "File     : $($raw.Length) bytes, magic OK"

$offset = 4; $chunks = @()
for ($c = 0; $c -lt 3; $c++) {
    $cLen    = [BitConverter]::ToInt32($raw, $offset); $offset += 4
    $chunks += ,[byte[]]($raw[$offset..($offset + $cLen - 1)]); $offset += $cLen
}
foreach ($chunk in $chunks) { Invoke-Cipher $chunk }

[byte[]]$body = if ($chunks[2][0] -eq 0x78) { Decompress-Zlib $chunks[2] } else { $chunks[2] }
$bodyStr      = $ISO.GetString($body)
Write-Host "Body     : $($body.Length) bytes (decompressed)"
Write-Host ""

# ---------------------------------------------------------------------------
# Scan recruits
# ---------------------------------------------------------------------------
Write-Host "=== SCANNING FOR TAVERN RECRUITS ==="
$WP_BYTES  = HxStr-Bytes "Willpower"
$wpStr     = $ISO.GetString($WP_BYTES)
$markerStr = $ISO.GetString($UNIT_MARKER)
$recruits  = [System.Collections.Generic.List[object]]::new()
$pos       = 40000

while (($pos = $bodyStr.IndexOf($markerStr, $pos, [System.StringComparison]::Ordinal)) -ge 0) {
    $mpos        = $pos
    $persistByte = $body[$mpos + 3]
    $persistLen  = if ($persistByte -lt 128) { 1 } else { 5 }
    $nameOff     = $mpos + 3 + $persistLen
    $pos++

    if ($nameOff + 2 -ge $body.Length) { continue }
    $lp1 = $body[$nameOff]
    if ($lp1 -lt 2 -or $lp1 -gt 32) { continue }
    $nameLen = $lp1 - 1
    $name    = [System.Text.Encoding]::UTF8.GetString($body, $nameOff + 1, $nameLen)
    if ($name -notmatch '^[A-Z][a-z]{2,15}$') { continue }
    if ($persistLen -ne 5) { continue }   # tavern NPC persist IDs are always >= 128

    $ctxStart = [math]::Max(0, $mpos - 200)
    if (-not $bodyStr.Substring($ctxStart, $mpos - $ctxStart).Contains("Recruit")) { continue }

    # Willpower entry within 2000 bytes for the WP pass.
    $searchLimit = [math]::Min($bodyStr.Length, $mpos + 2000)
    $wpPos       = $bodyStr.IndexOf($wpStr, $mpos, $searchLimit - $mpos, [System.StringComparison]::Ordinal)
    if ($wpPos -lt 0) {
        Write-Warning "  $name : Willpower entry not found within 2000 bytes - skipping"
        continue
    }
    $wpValPos = $wpPos + $WP_BYTES.Length + 1
    $wpEntry  = Read-HxInt $body $wpValPos

    # Trait array start via salary detection.
    $baseSalaryPos = Find-SalaryPos $body $mpos
    if ($baseSalaryPos -lt 0) {
        Write-Warning "  $name : armor color block not found - skipping"
        continue
    }
    $baseSalaryHx    = Read-HxInt $body $baseSalaryPos
    $dueSalaryPos    = $baseSalaryPos + $baseSalaryHx.Len
    $dueSalaryHx     = Read-HxInt $body $dueSalaryPos
    $traitArrayStart = $dueSalaryPos + $dueSalaryHx.Len

    $vt   = Find-VisibleTraits $body $bodyStr $traitArrayStart
    $kind = Find-UnitKind $body $nameOff
    $mercClass = if ($kind -and $KIND_TO_CLASS.ContainsKey($kind)) {
        $KIND_TO_CLASS[$kind]
    } elseif ($kind) {
        "$kind (unmapped)"
    } else {
        "(unknown)"
    }

    $recruits.Add([PSCustomObject]@{
        Name            = $name
        MarkerPos       = $mpos
        Kind            = $kind
        Class           = $mercClass
        WpValPos        = $wpValPos
        WpCurVal        = $wpEntry.Val
        WpValLen        = $wpEntry.Len
        TraitArrayStart = $traitArrayStart
        VisibleTraits   = $vt.Entries
    }) | Out-Null
}

Write-Host "Found $($recruits.Count) tavern recruit(s)."
foreach ($r in $recruits) {
    $vis    = @($r.VisibleTraits | ForEach-Object { $_.Name })
    $visStr = if ($vis.Count -gt 0) { $vis -join ', ' } else { '(none)' }
    Write-Host ("  {0,-14}  class={1,-22}  WP={2,-3}  visible=[{3}]" -f $r.Name, $r.Class, $r.WpCurVal, $visStr)
}
Write-Host ""

if ($recruits.Count -eq 0) {
    Write-Warning "No tavern recruits detected. File not modified."
    return
}

# ---------------------------------------------------------------------------
# Per-recruit trait selection (or CLI shortcut)
# ---------------------------------------------------------------------------
[string[]]$cliTraits = @($NewTraits -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
if ($cliTraits.Count -gt 0 -and ($cliTraits.Count -lt 2 -or $cliTraits.Count -gt 3)) {
    throw "Must specify 2-3 traits in -NewTraits (got $($cliTraits.Count): $($cliTraits -join ','))"
}

if ($cliTraits.Count -gt 0) {
    foreach ($r in $recruits) {
        $r | Add-Member -NotePropertyName Selection -NotePropertyValue ([string[]]$cliTraits) -Force
    }
} else {
    Show-TraitMenu
    Write-Host "=== TRAIT SELECTION (per recruit) ==="
    $idx = 0
    foreach ($r in $recruits) {
        $idx++
        $sel = Select-TraitsForRecruit $r $idx $recruits.Count
        $r | Add-Member -NotePropertyName Selection -NotePropertyValue ([string[]]$sel) -Force
    }
    Write-Host ""
}

$targets = @($recruits | Where-Object { $_.Selection -and $_.Selection.Count -gt 0 })

# ---------------------------------------------------------------------------
# Apply Willpower patches FIRST (in-place, no offset shifts)
# ---------------------------------------------------------------------------
Write-Host "=== APPLYING WILLPOWER (target delta = $TargetWP) ==="
$wpChanged = 0
foreach ($r in $recruits) {
    if ($r.WpCurVal -eq $TargetWP) {
        Write-Host ("  {0,-14} WP already $TargetWP - no change" -f $r.Name)
        continue
    }
    Write-HxInt $body $r.WpValPos $TargetWP
    Write-Host ("  {0,-14} WP {1,3} -> {2}" -f $r.Name, $r.WpCurVal, $TargetWP)
    $wpChanged++
}
# Refresh bodyStr after WP edits in case any trait scanning reads it again
$bodyStr = $ISO.GetString($body)
Write-Host ""

# ---------------------------------------------------------------------------
# Build trait splices
# ---------------------------------------------------------------------------
Write-Host "=== BUILDING TRAIT PATCHES ==="
$TRAIT_OBJECT_PREFIX_LEN = 13

$oidScan = Find-MaxTraitOID $body $bodyStr
if ($null -eq $oidScan.ClassRef) {
    if ($targets.Count -eq 0) {
        Write-Host "  No trait selections; skipping trait pass."
    } else {
        throw "Could not capture trait class-ref template (no existing visible traits in save)."
    }
}
$globalMaxOID = Find-MaxGlobalOID $body
$classIdHex   = if ($oidScan.ClassRef) { ($oidScan.ClassRef | ForEach-Object { "{0:X2}" -f $_ }) -join ' ' } else { '(n/a)' }
Write-Host ("  Scanned {0} trait object(s); max trait OID = {1}; global max hxbit int = {2}" -f $oidScan.Count, $oidScan.Max, $globalMaxOID)
Write-Host ("  Class-ref template = [{0}]" -f $classIdHex)
$script:nextOID       = [uint32]($globalMaxOID + 100)
$script:traitClassRef = $oidScan.ClassRef

$splices = [System.Collections.Generic.List[object]]::new()

foreach ($r in $targets) {
    [string[]]$rTraits = $r.Selection
    $vis     = $r.VisibleTraits
    $visCnt  = $vis.Count
    $newCnt  = $rTraits.Count
    $renameN = [math]::Min($visCnt, $newCnt)
    $deleteN = [math]::Max(0, $visCnt - $newCnt)
    $addN    = [math]::Max(0, $newCnt - $visCnt)

    for ($i = 0; $i -lt $renameN; $i++) {
        $e = $vis[$i]
        [byte[]]$newEntryBytes = Build-TraitEntry $rTraits[$i]
        $splices.Add([PSCustomObject]@{
            Recruit = $r.Name; Kind = 'rename'
            Start = $e.LenPos; End = $e.TailEnd
            Bytes = $newEntryBytes
            Info  = "$($e.Name) -> $($rTraits[$i])"
        }) | Out-Null
    }

    for ($i = $renameN; $i -lt $visCnt; $i++) {
        $e = $vis[$i]
        $delStart = $e.LenPos - $TRAIT_OBJECT_PREFIX_LEN
        if ($delStart -lt ($r.TraitArrayStart + 1)) {
            Write-Warning ("  {0}: cannot locate 13-byte prefix for '{1}' (delStart={2}); skipping delete" -f $r.Name, $e.Name, $delStart)
            continue
        }
        $splices.Add([PSCustomObject]@{
            Recruit = $r.Name; Kind = 'delete'
            Start = $delStart; End = $e.TailEnd
            Bytes = [byte[]]@()
            Info  = "delete $($e.Name)"
        }) | Out-Null
    }

    if ($addN -gt 0) {
        $insertPos = if ($visCnt -gt 0) { $vis[$visCnt - 1].TailEnd } else { $r.TraitArrayStart + 1 }
        $bundle     = [System.Collections.Generic.List[byte]]::new()
        $addedNames = @()
        $addedOIDs  = @()
        for ($i = $renameN; $i -lt $newCnt; $i++) {
            $oid = $script:nextOID
            $script:nextOID = [uint32]($script:nextOID + 1)
            [byte[]]$full = Build-FullTraitEntry $rTraits[$i] $oid $script:traitClassRef
            $bundle.AddRange($full)
            $addedNames += $rTraits[$i]
            $addedOIDs  += $oid
        }
        $splices.Add([PSCustomObject]@{
            Recruit = $r.Name; Kind = 'add'
            Start = $insertPos; End = $insertPos
            Bytes = [byte[]]($bundle.ToArray())
            Info  = "add [$($addedNames -join ',')] OIDs [$($addedOIDs -join ',')]"
        }) | Out-Null
    }

    $countDelta = $addN - $deleteN
    if ($countDelta -ne 0) {
        $countHx = Read-HxInt $body $r.TraitArrayStart
        if ($countHx.Len -eq 1) {
            $newCntByte = [byte]($countHx.Val + $countDelta)
            $splices.Add([PSCustomObject]@{
                Recruit = $r.Name; Kind = 'count'
                Start = $r.TraitArrayStart; End = $r.TraitArrayStart + 1
                Bytes = [byte[]]@($newCntByte)
                Info  = "count $($countHx.Val) -> $newCntByte"
            }) | Out-Null
        } else {
            Write-Warning ("  {0}: trait array count is 5-byte hxbit ({1}) - count update not implemented" -f $r.Name, $countHx.Val)
        }
    }

    Write-Host ("  {0,-14}  visible {1} -> new {2}  (rename={3}, delete={4}, add={5})" -f `
        $r.Name, $visCnt, $newCnt, $renameN, $deleteN, $addN)
}
Write-Host ""

# ---------------------------------------------------------------------------
# Apply splices in descending Start order
# ---------------------------------------------------------------------------
if ($splices.Count -gt 0) {
    Write-Host "=== APPLYING TRAIT SPLICES ==="
    $sortedSplices = @($splices | Sort-Object -Property Start -Descending)
    foreach ($s in $sortedSplices) {
        $oldLen = $s.End - $s.Start
        $newLen = $s.Bytes.Length

        $ms = New-Object System.IO.MemoryStream
        $ms.Write($body, 0, $s.Start)
        if ($newLen -gt 0) { $ms.Write($s.Bytes, 0, $newLen) }
        if ($s.End -lt $body.Length) { $ms.Write($body, $s.End, $body.Length - $s.End) }
        $ms.Close()
        [byte[]]$body = $ms.ToArray()

        $delta = $newLen - $oldLen
        $deltaStr = if ($delta -ge 0) { "+$delta" } else { "$delta" }
        Write-Host ("  {0,-14} {1,-6} [{2}..{3}) {4}B -> {5}B (delta {6})  {7}" -f `
            $s.Recruit, $s.Kind, $s.Start, $s.End, $oldLen, $newLen, $deltaStr, $s.Info)
    }
    Write-Host ""
}

if ($wpChanged -eq 0 -and $splices.Count -eq 0) {
    Write-Host "Nothing to write (no WP or trait changes). File not modified."
    return
}

# ---------------------------------------------------------------------------
# Repack: sign (decompressed body) -> compress -> encrypt -> write
# ---------------------------------------------------------------------------
Write-Host "=== REPACKING ==="
[byte[]]$newSig  = Compute-Sig $body
[byte[]]$newBody = Compress-Zlib $body
Write-Host "  Signature : $([System.BitConverter]::ToString($newSig))"
Write-Host "  Compressed: $($newBody.Length) bytes"

Invoke-Cipher $chunks[0]                              # re-encrypt header (symmetric)
[byte[]]$encSig  = $newSig.Clone();  Invoke-Cipher $encSig
[byte[]]$encBody = $newBody.Clone(); Invoke-Cipher $encBody

$outMs = New-Object System.IO.MemoryStream
$outMs.Write([System.Text.Encoding]::ASCII.GetBytes("WTA5"), 0, 4)
foreach ($chunk in @($chunks[0], $encSig, $encBody)) {
    $outMs.Write([BitConverter]::GetBytes([int32]$chunk.Length), 0, 4)
    $outMs.Write($chunk, 0, $chunk.Length)
}
[byte[]]$outBytes = $outMs.ToArray()
[System.IO.File]::WriteAllBytes($destPath, $outBytes)
Write-Host "  Written   : $destPath ($($outBytes.Length) bytes)"
Write-Host ""

# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------
Write-Host "=== VERIFICATION ==="
$vRaw = [System.IO.File]::ReadAllBytes($destPath)
$vOff = 4; $vChunks = @()
for ($c = 0; $c -lt 3; $c++) {
    $vLen = [BitConverter]::ToInt32($vRaw, $vOff); $vOff += 4
    $vChunks += ,[byte[]]($vRaw[$vOff..($vOff + $vLen - 1)]); $vOff += $vLen
}
foreach ($vc in $vChunks) { Invoke-Cipher $vc }
[byte[]]$vBody = if ($vChunks[2][0] -eq 0x78) { Decompress-Zlib $vChunks[2] } else { $vChunks[2] }
$vBodyStr      = $ISO.GetString($vBody)

# WP: re-find each recruit's WP entry in the OUTPUT body (offsets shift after
# trait splices, so the original WpValPos may not match anymore).
$allOk = $true
foreach ($r in $recruits) {
    $nameNeedle = HxStr-Bytes $r.Name
    $nameStr    = $ISO.GetString($nameNeedle)
    $nPos = $vBodyStr.IndexOf($nameStr, 40000, [System.StringComparison]::Ordinal)
    if ($nPos -lt 0) {
        Write-Host ("  {0,-14} WP verify: name not found in output - FAIL" -f $r.Name)
        $allOk = $false; continue
    }
    $wpPos = $vBodyStr.IndexOf($wpStr, $nPos, [math]::Min($vBodyStr.Length - $nPos, 2000), [System.StringComparison]::Ordinal)
    if ($wpPos -lt 0) {
        Write-Host ("  {0,-14} WP verify: Willpower entry not found - FAIL" -f $r.Name)
        $allOk = $false; continue
    }
    $readBack = Read-HxInt $vBody ($wpPos + $WP_BYTES.Length + 1)
    $ok       = $readBack.Val -eq $TargetWP
    $status   = if ($ok) { "OK" } else { "FAIL (got $($readBack.Val))" }
    Write-Host ("  {0,-14} WP = {1}  [{2}]" -f $r.Name, $readBack.Val, $status)
    if (-not $ok) { $allOk = $false }
}
# Traits: confirm each selected internal key is present in the output body
$allTraits = @($targets | ForEach-Object { $_.Selection } | Sort-Object -Unique)
foreach ($traitName in $allTraits) {
    [byte[]]$needle = Build-TraitEntry $traitName
    $needleStr      = $ISO.GetString($needle)
    $found          = $vBodyStr.IndexOf($needleStr, 40000, [System.StringComparison]::Ordinal) -ge 0
    $status         = if ($found) { "OK" } else { "FAIL" }
    if (-not $found) { $allOk = $false }
    Write-Host "  Trait '$traitName' present in output: $status"
}

Write-Host ""
if ($allOk) {
    Write-Host "All patches verified. Done."
} else {
    Write-Host "Verification FAILED - check output above." -ForegroundColor Red
}

} catch {
    Write-Host ""
    Write-Host "ERROR: $_" -ForegroundColor Red
} finally {
    Write-Host ""
    try { Read-Host "Press Enter to close" } catch {}
}
