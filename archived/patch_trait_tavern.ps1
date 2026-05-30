# patch_trait_tavern.ps1
# Replace visible traits for ALL tavern NPC recruits found in the save.
# Recruits detected automatically: any unit whose 200-byte pre-context contains "Recruit".
# Hidden traits (profession / personality) are preserved unchanged.
# 0-3 existing visible traits per recruit are supported. The script can rename,
# delete, and add visible-trait entries (synthesises hxbit object IDs as needed).
#
# Designed for right-click -> Run with PowerShell. With no arguments, prompts
# for SaveFile and presents an interactive trait selection menu.
#
# Usage:
#   .\patch_trait_tavern.ps1
#   .\patch_trait_tavern.ps1 -SaveFile "..\save003.dat"
#   .\patch_trait_tavern.ps1 -SaveFile "..\save003.dat" -NewTraits "Lone,Strong"
#   .\patch_trait_tavern.ps1 -SaveFile "..\save003.dat" -NewTraits "Lone,Strong" -OutFile "..\out.dat"
#
# Overwrites SaveFile by default; -OutFile redirects output.

param(
    [Parameter(Mandatory)][string]$SaveFile,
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

# Selectable visible traits, in the order requested for the menu.
# Ui  : in-game display name (what the user sees in the recruit panel)
# Key : internal save-data key (what is written into the save bytes)
# Conf: $true if confirmed by observation or PATCH_SAVE.md, $false if guessed
#       (guessed entries write the UI name verbatim - safe only if internal == UI).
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
    @{ Ui = "Voluntary";     Key = "Voluntary";    Conf = $false },
    @{ Ui = "Quick";         Key = "Quick";        Conf = $false },
    @{ Ui = "Stupid";        Key = "Stupid";       Conf = $false },
    @{ Ui = "Clever";        Key = "(unknown)";    Conf = $false }   # 'Clever' key tested - game ignores it
)

# ---------------------------------------------------------------------------
# Crypto helpers (symmetric - same function encrypts and decrypts)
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

# ---------------------------------------------------------------------------
# Trait helpers
# ---------------------------------------------------------------------------

# Build one hxbit-encoded trait entry (just the rename payload):
#   [lenP1][name UTF-8][00 00 01 00 00]
function Build-TraitEntry([string] $name) {
    [byte[]]$utf8 = [System.Text.Encoding]::UTF8.GetBytes($name)
    return [byte[]](@([byte]($utf8.Length + 1)) + $utf8 + $TRAIT_TAIL)
}

# Build a complete new visible-trait entry, including the 13-byte hxbit
# object prefix (used when ADDING a brand-new entry):
#   [80 oid_b1..b4][classRef(8 bytes)][lenP1][name UTF-8][00 00 01 00 00]
#
# classRef is the 8-byte sequence [FF 75 06 80 ClassID_b1..b4] copied from an
# existing trait entry in the same save. The trait class definition ID is NOT
# constant across saves (1452 in save003, 14064 in save017, etc.) so the
# template must be extracted per-save before building any new entry.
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

# Scan all visible-trait entries to (1) find the highest trait-instance OID
# currently in use, and (2) capture the 8-byte class-ref template
# [FF 75 06 80 ClassID(4)] used in every trait object prefix.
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

# Global OID-space scan: walks the body and tracks the highest plausible
# hxbit OID anywhere in the stream (not just trait instances).
#
# Why this is needed: hxbit assigns OIDs sequentially across ALL serialized
# objects - units, items, regions, traits, sprites, etc. Using max(trait OID)+1
# can collide with non-trait objects whose OIDs sit above the trait range,
# producing renderer-level corruption (screen flicker / stuck load).
#
# Heuristic: any 5-byte sequence [80][b1..b4] could be a hxbit-encoded int.
# We sample stride-1 (every byte) but only accept values in a sane OID range
# [1, 2_000_000_000] - large enough to cover any save's OID counter, small
# enough to filter raw float/hash bytes whose top bit happens to be 1.
function Find-MaxGlobalOID([byte[]] $body) {
    $maxVal = 0
    $i      = 40000
    $end    = $body.Length - 5
    while ($i -lt $end) {
        if ($body[$i] -eq 0x80) {
            $val = [BitConverter]::ToInt32($body, $i + 1)
            if ($val -gt 0 -and $val -lt 2000000000 -and $val -gt $maxVal) {
                $maxVal = $val
            }
        }
        $i++
    }
    return $maxVal
}

# Find visible trait entries by scanning forward for TRAIT_TAIL (00 00 01 00 00)
# within ~400 bytes of $start. Hidden/profession traits use [01 00 01 00 00] tail
# and are naturally skipped. Each entry's bytes span [LenPos..TailEnd-1] inclusive.
# The 13-byte hxbit object prefix that precedes each entry is left intact.
function Find-VisibleTraits([byte[]] $body, [string] $bodyStr, [int] $start) {
    $countHx   = Read-HxInt $body $start
    $afterCnt  = $start + $countHx.Len
    $tailStr   = $ISO.GetString($TRAIT_TAIL)
    $tailLen   = $TRAIT_TAIL.Length   # 5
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
            $entries.Add([PSCustomObject]@{
                Name    = $tName
                LenPos  = $tLenPos
                TailEnd = $tp + $tailLen   # exclusive end
            }) | Out-Null
        }
        $searchPos = $tp + $tailLen
    }

    return @{
        Entries    = $entries.ToArray()
        CountPos   = $start
        CountHxVal = $countHx.Val
        CountHxLen = $countHx.Len
    }
}

# Pretty-print known internal `kind` strings; unknown ones surface raw.
# The `kind` hxbit string sits 1 gender byte after the unit name and directly
# names the mercenary class (e.g. "Axeman" -> Axe Warrior).
$KIND_TO_CLASS = @{
    "Swordman"   = "Swordsman"
    "Axeman"     = "Axe Warrior"
    "Spearman"   = "Spearman"
    "Maceman"    = "Brute"
    "Ranger"     = "Ranger"
    "Archer"     = "Archer"
    "Inquisitor" = "Inquisitor"
    "Brawler"    = "Brawler"
}

# Read the unit's `kind` hxbit string. Expected layout right after the unit
# marker: [3-byte marker][persistRef hxbit][lenP1 + name][gender byte][lenP1 + kind].
function Find-UnitKind([byte[]] $body, [int] $nameOff) {
    $nameLp1 = $body[$nameOff]
    if ($nameLp1 -lt 2 -or $nameLp1 -gt 32) { return $null }
    $kindLenPos = $nameOff + $nameLp1 + 1   # skip the lenP1+name bytes and the 1-byte gender
    if ($kindLenPos -ge $body.Length) { return $null }
    $kindLp1 = $body[$kindLenPos]
    if ($kindLp1 -lt 2 -or $kindLp1 -gt 32) { return $null }
    $kindLen = $kindLp1 - 1
    if ($kindLenPos + 1 + $kindLen -gt $body.Length) { return $null }
    $kind = [System.Text.Encoding]::UTF8.GetString($body, $kindLenPos + 1, $kindLen)
    if ($kind -notmatch '^[A-Za-z]+$') { return $null }
    return $kind
}

# Find baseSalaryPos via armor color-block pattern (reliable salary method from SAVE_FORMAT.md)
# Pattern: [80][r][g][b][FF][80][FF][FF][FF][FF]  where not (r=FF and g=FF and b=FF)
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
            return $cp + 10 + 5   # skip 10 color bytes + 5 null equipment slots (helmet + 4 trinkets)
        }
    }
    return -1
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

# Prompt for trait selection for one recruit. Returns a [string[]] of internal
# keys, or $null when the user pressed Enter (skip this recruit).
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

try {

# ---------------------------------------------------------------------------
# Resolve paths
# ---------------------------------------------------------------------------
$savePath = if ([System.IO.Path]::IsPathRooted($SaveFile)) { $SaveFile } else { Join-Path $PSScriptRoot $SaveFile }
$destPath = if ($OutFile -ne "") {
    if ([System.IO.Path]::IsPathRooted($OutFile)) { $OutFile } else { Join-Path $PSScriptRoot $OutFile }
} else { $savePath }

# ---------------------------------------------------------------------------
# Load / decrypt / decompress
# ---------------------------------------------------------------------------
Write-Host "=== patch_trait_tavern.ps1 ==="
Write-Host "Save     : $savePath"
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
# Scan for tavern recruits
# ---------------------------------------------------------------------------
Write-Host "=== SCANNING FOR TAVERN RECRUITS ==="
$markerStr = $ISO.GetString($UNIT_MARKER)
$recruits  = [System.Collections.Generic.List[object]]::new()
$pos       = 40000

while (($pos = $bodyStr.IndexOf($markerStr, $pos, [System.StringComparison]::Ordinal)) -ge 0) {
    $mpos    = $pos
    $nameOff = $mpos + 8   # skip 3-byte marker + 5-byte persist ref
    $pos++

    if ($nameOff + 2 -ge $body.Length) { continue }
    $lp1 = $body[$nameOff]
    if ($lp1 -lt 2 -or $lp1 -gt 32) { continue }
    $nameLen = $lp1 - 1
    $name    = [System.Text.Encoding]::UTF8.GetString($body, $nameOff + 1, $nameLen)
    if ($name -notmatch '^[A-Z][a-z]{2,15}$') { continue }

    # Require "Recruit" in 200-byte pre-context
    $ctxStart = [math]::Max(0, $mpos - 200)
    if (-not $bodyStr.Substring($ctxStart, $mpos - $ctxStart).Contains("Recruit")) { continue }

    # Locate baseSalary via armor color block
    $baseSalaryPos = Find-SalaryPos $body $mpos
    if ($baseSalaryPos -lt 0) {
        Write-Warning "  $name : armor color block not found - skipping"
        continue
    }

    # Skip baseSalary + dueSalary to reach trait array start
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
        BaseSalary      = $baseSalaryHx.Val
        DueSalary       = $dueSalaryHx.Val
        TraitArrayStart = $traitArrayStart
        VisibleTraits   = $vt.Entries
    }) | Out-Null
}

Write-Host "Found $($recruits.Count) tavern recruit(s)."
foreach ($r in $recruits) {
    $vis    = @($r.VisibleTraits | ForEach-Object { $_.Name })
    $visStr = if ($vis.Count -gt 0) { $vis -join ', ' } else { '(none)' }
    Write-Host ("  {0,-14}  class={1,-22}  visible=[{2}]" -f $r.Name, $r.Class, $visStr)
}
Write-Host ""

if ($recruits.Count -eq 0) {
    Write-Warning "No tavern recruits detected. File not modified."
    return
}

# ---------------------------------------------------------------------------
# Resolve trait selection PER RECRUIT.
#   - If -NewTraits is given, the same set applies to every recruit.
#   - Otherwise, prompt for each recruit individually (Enter = skip that one).
# ---------------------------------------------------------------------------
[string[]]$cliTraits = @($NewTraits -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
if ($cliTraits.Count -gt 0 -and ($cliTraits.Count -lt 2 -or $cliTraits.Count -gt 3)) {
    throw "Must specify 2-3 traits in -NewTraits (got $($cliTraits.Count): $($cliTraits -join ','))"
}

if ($cliTraits.Count -gt 0) {
    Write-Host "NewTraits: $($cliTraits -join ', ')  (from -NewTraits, applied to all recruits)"
    Write-Host ""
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
if ($targets.Count -eq 0) {
    Write-Warning "All recruits skipped. File not modified."
    return
}

# ---------------------------------------------------------------------------
# Build per-entry splice operations
#   - rename(i): replace [LenPos..TailEnd) with Build-TraitEntry($newTraitNames[i])
#   - delete(i): drop the 13-byte hxbit object prefix + entry; count -= 1
#   - add(i):    insert Build-FullTraitEntry(name, newOID) after the last
#                existing visible entry (or right after the count byte if 0);
#                count += 1
# Each recruit gets a single count splice that combines any +add / -delete.
# ---------------------------------------------------------------------------
Write-Host "=== BUILDING PATCHES ==="

# 13-byte hxbit object prefix in front of each trait entry's [lenP1].
$TRAIT_OBJECT_PREFIX_LEN = 13

$oidScan = Find-MaxTraitOID $body $bodyStr
if ($null -eq $oidScan.ClassRef) {
    throw "Could not capture trait class-ref template (no existing visible traits found anywhere in save)."
}
$globalMaxOID = Find-MaxGlobalOID $body
$classIdHex   = ($oidScan.ClassRef | ForEach-Object { "{0:X2}" -f $_ }) -join ' '
Write-Host ("  Scanned {0} trait object(s); max trait OID = {1}; global max hxbit int = {2}" -f $oidScan.Count, $oidScan.Max, $globalMaxOID)
Write-Host ("  Class-ref template = [{0}]" -f $classIdHex)
# Start new OIDs ABOVE the global max so we don't collide with any other
# serialized object (unit, item, sprite, etc). Add a small safety pad in case
# the scan missed a 5-byte int hidden inside another field.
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

    # Renames: in-place [LenPos..TailEnd)
    for ($i = 0; $i -lt $renameN; $i++) {
        $e = $vis[$i]
        [byte[]]$newEntryBytes = Build-TraitEntry $rTraits[$i]
        $splices.Add([PSCustomObject]@{
            Recruit = $r.Name
            Kind    = 'rename'
            Start   = $e.LenPos
            End     = $e.TailEnd
            Bytes   = $newEntryBytes
            Info    = "$($e.Name) -> $($rTraits[$i])"
        }) | Out-Null
    }

    # Deletions: drop 13-byte prefix + entry bytes
    for ($i = $renameN; $i -lt $visCnt; $i++) {
        $e = $vis[$i]
        $delStart = $e.LenPos - $TRAIT_OBJECT_PREFIX_LEN
        if ($delStart -lt ($r.TraitArrayStart + 1)) {
            Write-Warning ("  {0}: cannot locate 13-byte prefix for trait '{1}' (delStart={2}); skipping delete" -f $r.Name, $e.Name, $delStart)
            continue
        }
        $splices.Add([PSCustomObject]@{
            Recruit = $r.Name
            Kind    = 'delete'
            Start   = $delStart
            End     = $e.TailEnd
            Bytes   = [byte[]]@()
            Info    = "delete $($e.Name)"
        }) | Out-Null
    }

    # Additions: insert complete new entries (with 13-byte prefix) at the
    # natural append point. We bundle all added entries into ONE splice so
    # they end up contiguous in the body.
    if ($addN -gt 0) {
        # Insert location:
        #   - empty trait list  -> right after the count hxbit
        #   - non-empty list    -> right after the last existing entry's tail
        $insertPos = if ($visCnt -gt 0) { $vis[$visCnt - 1].TailEnd } else { $r.TraitArrayStart + 1 }

        $bundle = [System.Collections.Generic.List[byte]]::new()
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
            Recruit = $r.Name
            Kind    = 'add'
            Start   = $insertPos
            End     = $insertPos   # pure insertion (zero-width)
            Bytes   = [byte[]]($bundle.ToArray())
            Info    = "add [$($addedNames -join ',')] OIDs [$($addedOIDs -join ',')]"
        }) | Out-Null
    }

    # Single count-byte update per recruit (combines add + delete delta).
    $countDelta = $addN - $deleteN
    if ($countDelta -ne 0) {
        $countHx = Read-HxInt $body $r.TraitArrayStart
        if ($countHx.Len -eq 1) {
            $newCntByte = [byte]($countHx.Val + $countDelta)
            $splices.Add([PSCustomObject]@{
                Recruit = $r.Name
                Kind    = 'count'
                Start   = $r.TraitArrayStart
                End     = $r.TraitArrayStart + 1
                Bytes   = [byte[]]@($newCntByte)
                Info    = "count $($countHx.Val) -> $newCntByte"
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
# Apply all splices in descending Start order (later offsets first) so earlier
# offsets remain valid as we walk back through the body.
# ---------------------------------------------------------------------------
Write-Host "=== PATCHING ==="

$sortedSplices = @($splices | Sort-Object -Property Start -Descending)
foreach ($s in $sortedSplices) {
    $oldLen = $s.End - $s.Start
    $newLen = $s.Bytes.Length

    $ms = New-Object System.IO.MemoryStream
    $ms.Write($body, 0, $s.Start)
    if ($newLen -gt 0) { $ms.Write($s.Bytes, 0, $newLen) }
    if ($s.End -lt $body.Length) {
        $ms.Write($body, $s.End, $body.Length - $s.End)
    }
    $ms.Close()
    [byte[]]$body = $ms.ToArray()

    $delta = $newLen - $oldLen
    $deltaStr = if ($delta -ge 0) { "+$delta" } else { "$delta" }
    Write-Host ("  {0,-14} {1,-6} [{2}..{3}) {4}B -> {5}B (delta {6})  {7}" -f `
        $s.Recruit, $s.Kind, $s.Start, $s.End, $oldLen, $newLen, $deltaStr, $s.Info)
}
Write-Host ""

# ---------------------------------------------------------------------------
# Repack: sign (decompressed body) -> compress -> encrypt -> write
# ---------------------------------------------------------------------------
Write-Host "=== REPACKING ==="

[byte[]]$newSig  = Compute-Sig $body
[byte[]]$newBody = Compress-Zlib $body
Write-Host "  Signature : $([System.BitConverter]::ToString($newSig))"
Write-Host "  Compressed: $($newBody.Length) bytes"

Invoke-Cipher $chunks[0]                             # re-encrypt header (symmetric second pass)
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
# Verification: re-decode the output and confirm new traits are present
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

$allTraits = @($targets | ForEach-Object { $_.Selection } | Sort-Object -Unique)
$allOk = $true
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
