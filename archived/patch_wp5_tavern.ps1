# patch_wp5_tavern.ps1
# Sets the Willpower delta to +5 for ALL tavern NPC recruits found in the save.
# Recruits are detected automatically: any unit whose 200-byte pre-context contains
# the string "Recruit". No names needed, no count constraint (0-N recruits is fine).
# Base willpower is 10, so +5 brings each recruit to WP 15.
#
# Usage:
#   .\patch_wp5_tavern.ps1 -SaveFile "..\save001_wp5_tavern.dat"
#   .\patch_wp5_tavern.ps1 -SaveFile "..\save029.dat" -OutFile "..\save029_mod.dat"
#   .\patch_wp5_tavern.ps1 -SaveFile "..\save029.dat" -TargetWP 3
#
# Output: overwrites $SaveFile by default (-OutFile overrides).

param(
    [Parameter(Mandatory)][string]$SaveFile,
    [string]$OutFile  = "",
    [int]   $TargetWP = 5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Trait internal-key to UI display-name mapping (reference - not used for WP patches)
#
# | Internal key   | UI display name  | Notes                   |
# |----------------|------------------|-------------------------|
# | Intrepid       | Audacious        | confirmed               |
# | Cooperative    | Cooperative      |                         |
# | Vegetarian     | Vegetarian       |                         |
# | Bloodthirsty   | Bloodthirsty     | confirmed               |
# | Strong         | Strong           | confirmed               |
# | Alcoholic      | Drunkard         | confirmed               |
# | Lone           | Solitary         | confirmed               |
# | HardSkin       | Think-Skinned    |                         |
# | Scrawny        | Scrawny          |                         |
# | HardWorking    | Hard-working     |                         |
# | Tinkerer       | (profession)     | not shown in recruit UI |
# | Woodcutter     | (profession)     | not shown in recruit UI |
# | Trapper        | (profession)     | not shown in recruit UI |
# | Blacksmith     | (profession)     | not shown in recruit UI |
# | Miner          | (profession)     | not shown in recruit UI |
# | Pers*          | (personality)    | not shown in recruit UI |
# ---------------------------------------------------------------------------

$CIPHER       = [System.Convert]::ToUInt32("CAFECAFE", 16)
$ISO          = [System.Text.Encoding]::GetEncoding("iso-8859-1")
$UNIT_MARKER  = [byte[]]@(0x91, 0x6A, 0x06)   # precedes all st.Unit instances

# ---------------------------------------------------------------------------
# Crypto helpers (symmetric cipher: same function encrypts and decrypts)
# ---------------------------------------------------------------------------
function Invoke-Cipher([byte[]] $buf) {
    # word[i] = word[i] XOR (i*4) XOR 0xCAFECAFE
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
    # Skip the 2-byte zlib header (CMF + FLG), then inflate
    $ms = New-Object System.IO.MemoryStream(,$data)
    $ms.ReadByte() | Out-Null
    $ms.ReadByte() | Out-Null
    $ds  = New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Decompress)
    $out = New-Object System.IO.MemoryStream
    $ds.CopyTo($out)
    return [byte[]]($out.ToArray())
}

function Compress-Zlib([byte[]] $data) {
    # Write 0x78 0x9C header, deflate, then Adler-32 big-endian trailer
    $out = New-Object System.IO.MemoryStream
    $out.WriteByte(0x78)
    $out.WriteByte(0x9C)
    # leaveOpen=$true so closing DeflateStream does not close $out
    $ds = New-Object System.IO.Compression.DeflateStream($out, [System.IO.Compression.CompressionMode]::Compress, $true)
    $ds.Write($data, 0, $data.Length)
    $ds.Close()
    # Adler-32
    $a = [uint32]1
    $b2 = [uint32]0
    foreach ($byte in $data) {
        $a  = ($a  + $byte) % 65521
        $b2 = ($b2 + $a)    % 65521
    }
    [byte[]]$adler = [BitConverter]::GetBytes([uint32](($b2 -shl 16) -bor $a))
    [Array]::Reverse($adler)   # big-endian
    $out.Write($adler, 0, 4)
    # Explicit [byte[]] cast: PowerShell 5.1 may return Object[] from MemoryStream.ToArray(),
    # which breaks Invoke-Cipher's in-place modification through the typed parameter.
    return [byte[]]($out.ToArray())
}

function Compute-Sig([byte[]] $decompressedBody) {
    # SHA-1 of the decompressed body, then XOR-mix:
    #   for i in {0,4,8,12}: result[i..i+3] ^= result[i+8..i+11]
    $sha1   = [System.Security.Cryptography.SHA1]::Create()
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
    # 0-127  -> 1 byte, value as-is
    # other  -> marker 0x80 + 4-byte LE int32
    if ($buf[$pos] -lt 128) { return @{ Val = [int]$buf[$pos]; Len = 1 } }
    return @{ Val = [BitConverter]::ToInt32($buf, $pos + 1); Len = 5 }
}

function Write-HxInt([byte[]] $buf, [int] $pos, [int] $value) {
    $cur = Read-HxInt $buf $pos
    if ($cur.Len -eq 1) {
        if ($value -lt 0 -or $value -gt 127) {
            throw "Value $value does not fit in 1-byte hxbit slot at offset $pos"
        }
        $buf[$pos] = [byte]$value
    } else {
        $buf[$pos] = 0x80
        [Array]::Copy([BitConverter]::GetBytes([int32]$value), 0, $buf, $pos + 1, 4)
    }
}

# Encode a string as hxbit: [len+1][UTF-8 bytes]
function HxStr-Bytes([string] $s) {
    $utf8 = [System.Text.Encoding]::UTF8.GetBytes($s)
    return [byte[]](@([byte]($utf8.Length + 1)) + $utf8)
}

# ---------------------------------------------------------------------------
# Resolve paths using $PSScriptRoot (not Get-Location)
# ---------------------------------------------------------------------------
try {
$savePath = if ([System.IO.Path]::IsPathRooted($SaveFile)) { $SaveFile } else { Join-Path $PSScriptRoot $SaveFile }
$destPath = if ($OutFile -ne "") {
    if ([System.IO.Path]::IsPathRooted($OutFile)) { $OutFile } else { Join-Path $PSScriptRoot $OutFile }
} else { $savePath }

# ---------------------------------------------------------------------------
# Load, decrypt, decompress
# ---------------------------------------------------------------------------
Write-Host "=== patch_wp5_tavern.ps1 (tavern auto-detect) ==="
Write-Host "Save    : $savePath"
Write-Host "TargetWP: $TargetWP"
Write-Host ""

if (-not (Test-Path $savePath)) { throw "Save file not found: $savePath" }

$raw = [System.IO.File]::ReadAllBytes($savePath)
if ($raw.Length -lt 4) { throw "File too small to be a valid save" }
if ([System.Text.Encoding]::ASCII.GetString($raw[0..2]) -ne "WTA") {
    throw "Not a Wartales save (expected WTA magic, got: $([System.Text.Encoding]::ASCII.GetString($raw[0..2])))"
}
Write-Host "File    : $($raw.Length) bytes, magic OK"

$offset = 4
$chunks = @()
for ($c = 0; $c -lt 3; $c++) {
    $len = [BitConverter]::ToInt32($raw, $offset)
    $offset += 4
    $chunks += ,[byte[]]($raw[$offset..($offset + $len - 1)])
    $offset += $len
}

# Decrypt all three chunks in place (cipher is symmetric)
foreach ($chunk in $chunks) { Invoke-Cipher $chunk }

[byte[]]$body = if ($chunks[2][0] -eq 0x78) { Decompress-Zlib $chunks[2] } else { $chunks[2] }
$bodyStr      = $ISO.GetString($body)   # 1:1 byte<->char for fast IndexOf searches
Write-Host "Body    : $($body.Length) bytes (decompressed)"
Write-Host ""

# ---------------------------------------------------------------------------
# Build Willpower needle: [0x0A]['W','i','l','l','p','o','w','e','r']
# Then skip 1 type byte to reach the hxbit-encoded delta value
# ---------------------------------------------------------------------------
$WP_BYTES   = HxStr-Bytes "Willpower"   # [0x0A] + UTF-8("Willpower") = 10 bytes
$wpStr      = $ISO.GetString($WP_BYTES)
$markerStr  = $ISO.GetString($UNIT_MARKER)

# ---------------------------------------------------------------------------
# Scan for tavern recruits: units whose 300-byte pre-context contains "Recruit".
#
# Persist ref after the 3-byte marker is hxbit-encoded: 1 byte if value < 128,
# 5 bytes (0x80 + LE int32) otherwise.  Skipping a fixed 5 bytes breaks for
# units whose persist ID fits in one byte (e.g. low-numbered party members
# stored near quest-state blobs that happen to contain "Recruit" substrings).
# Restricting to 5-byte persist refs avoids those false positives because
# tavern NPC persist IDs are large (always >= 128 in observed saves).
# ---------------------------------------------------------------------------
Write-Host "=== SCANNING FOR TAVERN RECRUITS ==="
$found = [System.Collections.Generic.List[object]]::new()
$pos   = 40000

while (($pos = $bodyStr.IndexOf($markerStr, $pos, [System.StringComparison]::Ordinal)) -ge 0) {
    $mpos = $pos
    $pos++

    # Parse variable-length persist ref (hxbit int: 1 byte if < 128, else 5 bytes)
    $persistByte = $body[$mpos + 3]
    $persistLen  = if ($persistByte -lt 128) { 1 } else { 5 }
    $nameOff     = $mpos + 3 + $persistLen

    if ($nameOff + 2 -ge $body.Length) { continue }
    $lp1 = $body[$nameOff]
    if ($lp1 -lt 2 -or $lp1 -gt 32) { continue }
    $name = [System.Text.Encoding]::UTF8.GetString($body, $nameOff + 1, $lp1 - 1)
    if ($name -notmatch '^[A-Z][a-z]{2,15}$') { continue }

    # Skip units with 1-byte persist refs — those are low-numbered IDs (party
    # members, early-game units) that can sit near quest-state "Recruit" strings
    if ($persistLen -ne 5) { continue }

    # Check "Recruit" in 300-byte pre-context
    $ctxStart = [math]::Max(0, $mpos - 300)
    if (-not $bodyStr.Substring($ctxStart, $mpos - $ctxStart).Contains("Recruit")) { continue }

    # Find Willpower delta within 2000 bytes
    $searchLimit = [math]::Min($bodyStr.Length, $mpos + 2000)
    $wpPos = $bodyStr.IndexOf($wpStr, $mpos, $searchLimit - $mpos, [System.StringComparison]::Ordinal)
    if ($wpPos -lt 0) {
        Write-Warning "  $name (recruit) : Willpower entry not found within 2000 bytes - skipping"
        continue
    }

    $valPos  = $wpPos + $WP_BYTES.Length + 1
    $wpEntry = Read-HxInt $body $valPos
    $found.Add([PSCustomObject]@{
        Name   = $name
        ValPos = $valPos
        CurVal = $wpEntry.Val
        ValLen = $wpEntry.Len
    }) | Out-Null
}

Write-Host "Found $($found.Count) tavern recruit(s)."
foreach ($r in $found) {
    Write-Host ("  {0,-14} curWP={1,4}  slot={2} byte(s)" -f $r.Name, $r.CurVal, $r.ValLen)
}
Write-Host ""

if ($found.Count -eq 0) {
    Write-Warning "No tavern recruits detected in this save. File not modified."
    return
}

# ---------------------------------------------------------------------------
# Apply patches
# ---------------------------------------------------------------------------
Write-Host "=== PATCHING (target WP delta = $TargetWP) ==="

$patchCount = 0
foreach ($r in $found) {
    if ($r.CurVal -eq $TargetWP) {
        Write-Host ("  {0,-14} already $TargetWP - no change" -f $r.Name)
        continue
    }
    Write-HxInt $body $r.ValPos $TargetWP
    Write-Host ("  {0,-14} WP delta  {1,4}  ->  {2}" -f $r.Name, $r.CurVal, $TargetWP)
    $patchCount++
}
Write-Host ""

if ($patchCount -eq 0) {
    Write-Host "All found recruits already had WP delta = $TargetWP. File not modified."
    return
}

# ---------------------------------------------------------------------------
# Repack: sign (decompressed body) -> compress -> encrypt -> write
# ---------------------------------------------------------------------------
Write-Host "=== REPACKING ==="

# 1. Compute signature over the patched, still-decompressed body
# Use [byte[]] typed variables throughout — PowerShell 5.1 returns Object[] from some .NET
# methods, which breaks Invoke-Cipher's in-place modification via the [byte[]] parameter cast.
[byte[]]$newSig  = Compute-Sig $body
Write-Host "  Signature  : $([System.BitConverter]::ToString($newSig))"

# 2. Recompress body
[byte[]]$newBody = Compress-Zlib $body
Write-Host "  Compressed : $($newBody.Length) bytes"

# 3. Re-encrypt all three chunks
#    chunks[0] was decrypted in place; calling Invoke-Cipher again re-encrypts it (symmetric).
#    newSig and newBody are fresh arrays that need one encryption pass.
Invoke-Cipher $chunks[0]                      # re-encrypt header in place (symmetric)
[byte[]]$encSig  = $newSig.Clone();  Invoke-Cipher $encSig
[byte[]]$encBody = $newBody.Clone(); Invoke-Cipher $encBody

# 4. Write output: "WTA5" + [len32][chunk] x3
$outStream = New-Object System.IO.MemoryStream
$outStream.Write([System.Text.Encoding]::ASCII.GetBytes("WTA5"), 0, 4)
foreach ($chunk in @($chunks[0], $encSig, $encBody)) {
    $outStream.Write([BitConverter]::GetBytes([int32]$chunk.Length), 0, 4)
    $outStream.Write($chunk, 0, $chunk.Length)
}
[byte[]]$outBytes = $outStream.ToArray()

[System.IO.File]::WriteAllBytes($destPath, $outBytes)
Write-Host "  Written    : $destPath  ($($outBytes.Length) bytes)"
Write-Host ""

# ---------------------------------------------------------------------------
# Verification pass: re-read the output file and confirm WP values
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

$allOk = $true
foreach ($r in $found) {
    $readBack = Read-HxInt $vBody $r.ValPos
    $ok       = $readBack.Val -eq $TargetWP
    $status   = if ($ok) { "OK" } else { "FAIL (got $($readBack.Val))" }
    Write-Host ("  {0,-14} WP delta = {1}  [{2}]" -f $r.Name, $readBack.Val, $status)
    if (-not $ok) { $allOk = $false }
}

Write-Host ""
if ($allOk) {
    Write-Host "All patches verified. Done."
} else {
    Write-Error "One or more patches did not verify correctly!"
}
} catch {
    Write-Host ""
    Write-Host "ERROR: $_" -ForegroundColor Red
} finally {
    Write-Host ""
    try { Read-Host "Press Enter to close" } catch {}
}
