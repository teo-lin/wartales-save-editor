# Wartales save decoder / patcher
# Format: WTA5 + 3 chunks (header | SHA-1 sig | body)
# Cipher:  word[i] XOR (i*4) XOR 0xCAFECAFE  (symmetric)
# Body:    zlib-compressed after decryption
#
# Usage:
#   .\decode_save.ps1 -SaveFile "save\save027.dat"
#   .\decode_save.ps1 -SaveFile "save\save027.dat" -Patch -OutFile "save\save027_mod.dat"

param(
    [Parameter(Mandatory)][string]$SaveFile,
    [switch]$Patch,
    [string]$OutFile = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Trait internal-key -> UI display name mapping
# Add entries here as new mappings are confirmed in-game.
# ---------------------------------------------------------------------------
$TRAIT_MAP = [ordered]@{
    "Intrepid"      = "Audacious"
    "Cooperative"   = "Cooperative"
    "Vegetarian"    = "Vegetarian"
    "Bloodthirsty"  = "Bloodthirsty"
    "Strong"        = "Strong"
    "Alcoholic"     = "Drunkard"
    "Lone"          = "Solitary"
    "HardSkin"      = "Think-Skinned"
}

$PROFESSION_TRAITS = New-Object System.Collections.Generic.HashSet[string]
@("Tinkerer","Woodcutter","Trapper","Blacksmith","Miner","Cook","Farmer","Hunter","Herbalist","Scholar") |
    ForEach-Object { $null = $PROFESSION_TRAITS.Add($_) }

$PERSONALITY_PREFIX = "Pers"
$CIPHER = [System.Convert]::ToUInt32("CAFECAFE", 16)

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
    return $out.ToArray()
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
    $adler = [BitConverter]::GetBytes([uint32](($b2 -shl 16) -bor $a))
    [Array]::Reverse($adler)
    $out.Write($adler, 0, 4)
    return $out.ToArray()
}

function Compute-Sig([byte[]] $decompressedBody) {
    $sha1 = [System.Security.Cryptography.SHA1]::Create()
    $h    = $sha1.ComputeHash($decompressedBody)
    $result = [byte[]]::new(20)
    for ($i = 0; $i -lt 20; $i++) {
        $result[$i] = if ($i + 8 -lt 20) { [byte]($h[$i] -bxor $h[$i+8]) } else { $h[$i] }
    }
    return $result
}

# ---------------------------------------------------------------------------
# hxbit helpers
# ---------------------------------------------------------------------------
function Read-HxInt([byte[]] $buf, [int] $pos) {
    if ($buf[$pos] -lt 128) { return @{ Val=[int]$buf[$pos]; Len=1 } }
    return @{ Val=[BitConverter]::ToInt32($buf,$pos+1); Len=5 }
}

function Write-HxInt([byte[]] $buf, [int] $pos, [int] $value) {
    $cur = Read-HxInt $buf $pos
    if ($cur.Len -eq 1) {
        if ($value -lt 0 -or $value -gt 127) {
            throw "Value $value needs 5 bytes but slot at $pos is 1 byte"
        }
        $buf[$pos] = [byte]$value
    } else {
        $buf[$pos] = 0x80
        [Array]::Copy([BitConverter]::GetBytes([int32]$value), 0, $buf, $pos+1, 4)
    }
}

$ISO = [System.Text.Encoding]::GetEncoding("iso-8859-1")

# Fast byte search using ISO-8859-1 string (1:1 byte<->char mapping)
# $bodyStr is set after body is decompressed (see below)
function Find-Bytes([byte[]] $hay, [byte[]] $needle, [int] $from = 0) {
    $ns = $ISO.GetString($needle)
    $hs = $ISO.GetString($hay)
    return $hs.IndexOf($ns, $from, [System.StringComparison]::Ordinal)
}

# Fast scan of $bodyStr (pre-converted global) — avoids re-encoding on every call
function Find-InBody([byte[]] $needle, [int] $from = 0) {
    return $script:bodyStr.IndexOf($ISO.GetString($needle), $from, [System.StringComparison]::Ordinal)
}

function HxStr-Bytes([string] $s) {
    $utf8 = [System.Text.Encoding]::UTF8.GetBytes($s)
    return [byte[]](@([byte]($utf8.Length + 1)) + $utf8)
}

function Read-HxStr([byte[]] $buf, [int] $pos) {
    $lenP1 = $buf[$pos]
    if ($lenP1 -eq 0) { return @{ Str=$null; End=$pos+1 } }
    if ($lenP1 -eq 1) { return @{ Str="";    End=$pos+1 } }
    $len = $lenP1 - 1
    return @{ Str=[System.Text.Encoding]::UTF8.GetString($buf,$pos+1,$len); End=$pos+1+$len }
}

# ---------------------------------------------------------------------------
# Load, decrypt, decompress
# ---------------------------------------------------------------------------
$path = if ([System.IO.Path]::IsPathRooted($SaveFile)) { $SaveFile } else { Join-Path (Get-Location) $SaveFile }
$raw  = [System.IO.File]::ReadAllBytes($path)
if ([System.Text.Encoding]::ASCII.GetString($raw[0..2]) -ne "WTA") {
    throw "Not a Wartales save (expected WTA magic)"
}
Write-Host "File : $path  ($($raw.Length) bytes)"

$offset = 4; $chunks = @()
for ($c = 0; $c -lt 3; $c++) {
    $len = [BitConverter]::ToInt32($raw, $offset); $offset += 4
    $chunks += ,[byte[]]($raw[$offset..($offset+$len-1)])
    $offset += $len
}
$chunks | ForEach-Object { Invoke-Cipher $_ }

$hdrText = [System.Text.Encoding]::UTF8.GetString($chunks[0]) -replace '[^\x20-\x7E\t]','.'
Write-Host "Hdr  : $($hdrText.Substring(0,[math]::Min(200,$hdrText.Length)))"

$body    = if ($chunks[2][0] -eq 0x78) { Decompress-Zlib $chunks[2] } else { $chunks[2] }
$bodyStr = $ISO.GetString($body)   # fast 1:1 search string, shared by all Find-InBody calls
Write-Host "Body : $($body.Length) bytes"
Write-Host ""

# ---------------------------------------------------------------------------
# Unit scanning
# Marker [91 6A 06] precedes the persist-ref + name + gender + kind in st.Unit.
# Pattern: 91 6A 06 [80 XX 39 00 00] [nameLen+1][name] [gender] [classLen+1][class]
# ---------------------------------------------------------------------------
$UNIT_MARKER      = [byte[]]@(0x91, 0x6A, 0x06)
$WILLPOWER_NEEDLE = HxStr-Bytes "Willpower"
$TRAIT_TAIL       = [byte[]]@(0x00, 0x00, 0x01, 0x00, 0x00)

function Get-Unit([int] $mpos) {
    $namePos = $mpos + 8    # skip 91 6A 06 + 5-byte persist ref
    if ($namePos + 2 -ge $body.Length) { return $null }

    $nameR = Read-HxStr $body $namePos
    if (-not $nameR.Str -or $nameR.Str -notmatch '^[A-Z][a-z]{2,15}$') { return $null }

    $genderByte = $body[$nameR.End]
    $gender     = if ($genderByte -eq 0) { "M" } else { "F" }
    $kindR      = Read-HxStr $body ($nameR.End + 1)

    # Willpower delta
    $wpPos = Find-InBody $WILLPOWER_NEEDLE $mpos
    if ($wpPos -lt 0 -or ($wpPos - $mpos) -gt 2000) { return $null }
    $valPos = $wpPos + $WILLPOWER_NEEDLE.Length + 1
    $wp     = Read-HxInt $body $valPos

    # Traits: jump from one TRAIT_TAIL occurrence to the next; for each, look back
    # at the preceding length+1 byte to find the trait name string.
    # Cap at next unit marker to avoid bleeding into the next unit's data.
    $nextMarker = $script:bodyStr.IndexOf($script:markerStr, $mpos + 1, [System.StringComparison]::Ordinal)
    $tailStr  = $ISO.GetString($TRAIT_TAIL)
    $traits   = @()
    $scanFrom = $wpPos + 200
    $scanTo   = [math]::Min($bodyStr.Length - 10, $mpos + 2500)
    if ($nextMarker -gt 0 -and $nextMarker -lt $scanTo) { $scanTo = $nextMarker }
    $tp       = $scanFrom
    while ($tp -lt $scanTo) {
        $tp = $bodyStr.IndexOf($tailStr, $tp, $scanTo - $tp)
        if ($tp -lt 0) { break }
        # The length+1 byte is at $tp - (sLen-1) - 1 = $tp - sLen
        # We don't know sLen, but it fits: byte at ($tp - sLen) = sLen, so sLen = body[$tp - sLen]
        # Try all plausible lengths (3-24)
        $found = $false
        for ($sLen = 3; $sLen -le 24; $sLen++) {
            $lenPos = $tp - $sLen
            if ($lenPos -ge 0 -and $body[$lenPos] -eq $sLen) {
                $cand = [System.Text.Encoding]::UTF8.GetString($body, $lenPos+1, $sLen-1)
                if ($cand -match '^[A-Z][a-zA-Z]+$') {
                    if ($cand.StartsWith($PERSONALITY_PREFIX)) { $tp = $scanTo; break }
                    if (-not $PROFESSION_TRAITS.Contains($cand)) {
                        $display = if ($TRAIT_MAP.Contains($cand)) { $TRAIT_MAP[$cand] } else { $cand }
                        if ($traits -notcontains $display) { $traits += $display }
                    }
                    $found = $true; break
                }
            }
        }
        $tp += $tailStr.Length
    }

    # Salary: find armor color block — pattern is [80 r g b FF][80 FF FF FF FF]
    # where rgb != FF FF FF (distinguishes from the -1 value pattern 80 FF FF FF FF in skills).
    # Then skip 5 nulls (helmet + 4 trinkets) to reach baseSalary.
    $salaryPos = -1
    $searchFrom = $mpos + 300
    $searchTo   = $mpos + 900
    for ($cp = $searchFrom; $cp -lt $searchTo - 9; $cp++) {
        if ($body[$cp]   -eq 0x80 -and $body[$cp+4] -eq 0xFF -and
            $body[$cp+5] -eq 0x80 -and $body[$cp+6] -eq 0xFF -and
            $body[$cp+7] -eq 0xFF -and $body[$cp+8] -eq 0xFF -and $body[$cp+9] -eq 0xFF -and
            -not ($body[$cp+1] -eq 0xFF -and $body[$cp+2] -eq 0xFF -and $body[$cp+3] -eq 0xFF)) {
            $salaryPos = $cp + 10 + 5   # +10 past both color fields, +5 past null slots
            break
        }
    }
    $salary = if ($salaryPos -gt 0) { (Read-HxInt $body $salaryPos).Val } else { "?" }

    return [PSCustomObject]@{
        Name       = $nameR.Str
        Gender     = $gender
        Kind       = $kindR.Str
        MarkerPos  = $mpos
        WpDeltaPos = $valPos
        WpDeltaLen = $wp.Len
        WpDelta    = $wp.Val
        Traits     = $traits
        SalaryPos  = $salaryPos
        Salary     = $salary
    }
}

# ---------------------------------------------------------------------------
# Scan all units (skip type-registry header, ~first 40 000 bytes)
# ---------------------------------------------------------------------------
Write-Host "=== SCANNING FOR UNITS ==="
$units      = @()
$markerStr  = $ISO.GetString($UNIT_MARKER)
$pos        = 40000
while (($pos = $bodyStr.IndexOf($markerStr, $pos, [System.StringComparison]::Ordinal)) -ge 0) {
    $u = Get-Unit $pos
    if ($u) { $units += $u }
    $pos++
}
Write-Host "Total units found: $($units.Count)"
Write-Host ""

# Recruits: units whose 200-byte pre-context contains "Recruit"
Write-Host "=== TAVERN RECRUITS ==="
$recruits = $units | Where-Object {
    $start  = [math]::Max(0, $_.MarkerPos - 200)
    $window = $bodyStr.Substring($start, $_.MarkerPos - $start)
    $window.Contains("Recruit")
}

if (-not $recruits) {
    Write-Host "(none found - no Recruit entity IDs in pre-context)"
} else {
    foreach ($r in $recruits) {
        $traitStr = if ($r.Traits.Count -gt 0) { $r.Traits -join ', ' } else { '(none mapped)' }
        Write-Host "$($r.Name)  [$($r.Kind)]  $($r.Gender)"
        Write-Host "  Willpower delta : $($r.WpDelta)  (offset $($r.WpDeltaPos), $($r.WpDeltaLen) byte(s))"
        Write-Host "  Traits          : $traitStr"
        Write-Host "  Salary raw      : $($r.Salary)  (offset $($r.SalaryPos))"
        Write-Host ""
    }
}

# ---------------------------------------------------------------------------
# Patch mode - edit $PATCHES then re-run with -Patch
# ---------------------------------------------------------------------------
if (-not $Patch) { exit 0 }

Write-Host "=== PATCHING ==="

$PATCHES = @(
    # @{ Unit="Meineus"; Field="WpDelta"; Value=6 }
)

foreach ($patch in $PATCHES) {
    $r = $recruits | Where-Object { $_.Name -eq $patch.Unit } | Select-Object -First 1
    if (-not $r) { Write-Warning "Unit '$($patch.Unit)' not found - skipping"; continue }
    switch ($patch.Field) {
        "WpDelta" {
            Write-HxInt $body $r.WpDeltaPos $patch.Value
            Write-Host "  $($r.Name) WpDelta: $($r.WpDelta) -> $($patch.Value)"
        }
    }
}

$newSig  = Compute-Sig $body
$newBody = Compress-Zlib $body
$encH    = [byte[]]($chunks[0]); Invoke-Cipher $encH
$encS    = [byte[]]($newSig);    Invoke-Cipher $encS
$encB    = [byte[]]($newBody);   Invoke-Cipher $encB

$ms = New-Object System.IO.MemoryStream
$ms.Write([System.Text.Encoding]::ASCII.GetBytes("WTA5"), 0, 4)
foreach ($chunk in @($encH, $encS, $encB)) {
    $ms.Write([BitConverter]::GetBytes([int32]$chunk.Length), 0, 4)
    $ms.Write($chunk, 0, $chunk.Length)
}

$dest = if ($OutFile) { $OutFile } else { $path -replace '(\.dat)$','_patched$1' }
[System.IO.File]::WriteAllBytes($dest, $ms.ToArray())
Write-Host "Written: $dest  ($($ms.ToArray().Length) bytes)"
