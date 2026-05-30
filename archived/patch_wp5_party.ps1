# patch_wp5_party.ps1
# Sets the Willpower delta to +5 for every human party member listed in names.yml (PARTY section).
# Base willpower is 10, so +5 brings each member to WP 15.
# Animals (ponies, wolves, etc.) are excluded by design — they don't appear in names.yml PARTY.
#
# Usage:
#   .\patch_wp5_party.ps1 -SaveFile "..\save002_wp5_party.dat"
#   .\patch_wp5_party.ps1 -SaveFile "..\save029.dat" -OutFile "..\save029_mod.dat"
#
# Output: overwrites $SaveFile by default (-OutFile overrides).

param(
    [Parameter(Mandatory)][string]$SaveFile,
    [string]$OutFile   = "",
    [string]$NamesFile = "$PSScriptRoot\names.yml",
    [int]   $TargetWP  = 5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Trait internal-key -> UI display name (reference)
#
# | Internal       | UI display        | Notes                   |
# |----------------|-------------------|-------------------------|
# | Intrepid       | Audacious         | confirmed               |
# | Cooperative    | Cooperative       |                         |
# | Vegetarian     | Vegetarian        |                         |
# | Bloodthirsty   | Bloodthirsty      | confirmed               |
# | Strong         | Strong            | confirmed               |
# | Alcoholic      | Drunkard          | confirmed               |
# | Lone           | Solitary          | confirmed               |
# | HardSkin       | Thick-Skinned     |                         |
# | Sickly         | Sickly            | observed                |
# | Worker         | Hard-working      | observed (Peringwin)    |
# | Tinkerer       | (profession)      | not shown in recruit UI |
# | Woodcutter     | (profession)      | not shown in recruit UI |
# | Trapper        | (profession)      | not shown in recruit UI |
# | Pers*          | (personality)     | not shown in recruit UI |
# ---------------------------------------------------------------------------

$CIPHER = [System.Convert]::ToUInt32("CAFECAFE", 16)
$ISO    = [System.Text.Encoding]::GetEncoding("iso-8859-1")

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
    [byte[]]$h      = $sha1.ComputeHash($decompressedBody)
    [byte[]]$result = [byte[]]::new(20)
    for ($i = 0; $i -lt 20; $i++) {
        $result[$i] = if ($i + 8 -lt 20) { [byte]($h[$i] -bxor $h[$i + 8]) } else { $h[$i] }
    }
    return $result
}

function Read-HxInt([byte[]] $buf, [int] $pos) {
    if ($buf[$pos] -lt 128) { return @{ Val = [int]$buf[$pos]; Len = 1 } }
    return @{ Val = [BitConverter]::ToInt32($buf, $pos + 1); Len = 5 }
}

function Write-HxInt([byte[]] $buf, [int] $pos, [int] $value) {
    $cur = Read-HxInt $buf $pos
    if ($cur.Len -eq 1) {
        if ($value -lt 0 -or $value -gt 127) { throw "Value $value does not fit in 1-byte hxbit slot at $pos" }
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
# Parse PARTY names from names.yml
# ---------------------------------------------------------------------------
function Get-PartyNames([string] $yamlPath) {
    $lines   = [System.IO.File]::ReadAllLines($yamlPath)
    $inParty = $false
    $names   = [System.Collections.Generic.List[string]]::new()
    foreach ($line in $lines) {
        $trimmed = $line.Trim()
        if ($trimmed -match '^[A-Z_]+:$') {
            $inParty = ($trimmed -eq 'PARTY:')
            continue
        }
        if ($inParty -and $trimmed -match '^\-\s+(\w+)') {
            $names.Add($Matches[1]) | Out-Null
        }
    }
    return $names.ToArray()
}

# ---------------------------------------------------------------------------
# Resolve paths
# ---------------------------------------------------------------------------
$savePath  = if ([System.IO.Path]::IsPathRooted($SaveFile))  { $SaveFile }  else { Join-Path $PSScriptRoot $SaveFile }
$namesPath = if ([System.IO.Path]::IsPathRooted($NamesFile)) { $NamesFile } else { Join-Path $PSScriptRoot $NamesFile }
$destPath  = if ($OutFile -ne "") {
    if ([System.IO.Path]::IsPathRooted($OutFile)) { $OutFile } else { Join-Path $PSScriptRoot $OutFile }
} else { $savePath }

# ---------------------------------------------------------------------------
# Load, decrypt, decompress
# ---------------------------------------------------------------------------
Write-Host "=== patch_wp5_party.ps1 ==="
Write-Host "Save    : $savePath"
Write-Host "Names   : $namesPath"
Write-Host "TargetWP: $TargetWP"
Write-Host ""

if (-not (Test-Path $savePath))  { throw "Save file not found: $savePath" }
if (-not (Test-Path $namesPath)) { throw "Names file not found: $namesPath" }

$raw = [System.IO.File]::ReadAllBytes($savePath)
if ([System.Text.Encoding]::ASCII.GetString($raw[0..2]) -ne "WTA") { throw "Not a Wartales save" }
Write-Host "File    : $($raw.Length) bytes, magic OK"

$offset = 4; $chunks = @()
for ($c = 0; $c -lt 3; $c++) {
    $len = [BitConverter]::ToInt32($raw, $offset); $offset += 4
    $chunks += ,[byte[]]($raw[$offset..($offset + $len - 1)]); $offset += $len
}
foreach ($chunk in $chunks) { Invoke-Cipher $chunk }

[byte[]]$body = if ($chunks[2][0] -eq 0x78) { Decompress-Zlib $chunks[2] } else { $chunks[2] }
$bodyStr      = $ISO.GetString($body)
Write-Host "Body    : $($body.Length) bytes (decompressed)"
Write-Host ""

$WP_BYTES = HxStr-Bytes "Willpower"
$wpStr    = $ISO.GetString($WP_BYTES)

# ---------------------------------------------------------------------------
# Parse PARTY names and locate each one
# Party companions use marker 91 6A 02 (name immediately after marker).
# We find them by searching for the hxbit name string starting at offset 40000
# (past the type registry) and verifying the gender byte (0=M, 1=F) follows.
# ---------------------------------------------------------------------------
$partyNames = Get-PartyNames $namesPath
Write-Host "PARTY names from $namesPath : $($partyNames -join ', ')"
Write-Host ""

$found   = [System.Collections.Generic.List[object]]::new()
$missing = [System.Collections.Generic.List[string]]::new()

foreach ($name in $partyNames) {
    $nameBytes = HxStr-Bytes $name
    $nameStr   = $ISO.GetString($nameBytes)

    # Start search past the type registry to avoid false matches
    $namePos = $bodyStr.IndexOf($nameStr, 40000, [System.StringComparison]::Ordinal)

    if ($namePos -lt 0) {
        Write-Warning "  $name : not found in save - skipping"
        $missing.Add($name) | Out-Null
        continue
    }

    # Verify gender byte (0=M, 1=F) immediately follows the name string
    $genderPos = $namePos + $nameBytes.Length
    if ($genderPos -ge $body.Length -or $body[$genderPos] -gt 1) {
        Write-Warning "  $name : found at $namePos but gender byte 0x$($body[$genderPos].ToString('X2')) is unexpected - skipping"
        $missing.Add($name) | Out-Null
        continue
    }

    $searchLimit = [math]::Min($bodyStr.Length, $namePos + 2000)
    $wpPos = $bodyStr.IndexOf($wpStr, $namePos, $searchLimit - $namePos, [System.StringComparison]::Ordinal)

    if ($wpPos -lt 0) {
        Write-Warning "  $name : Willpower entry not found within 2000 bytes - skipping"
        $missing.Add($name) | Out-Null
        continue
    }

    $valPos  = $wpPos + $WP_BYTES.Length + 1
    $wpEntry = Read-HxInt $body $valPos

    $found.Add([PSCustomObject]@{
        Name    = $name
        NamePos = $namePos
        ValPos  = $valPos
        CurVal  = $wpEntry.Val
        ValLen  = $wpEntry.Len
    }) | Out-Null
}

Write-Host "=== FOUND $($found.Count) / $($partyNames.Length) PARTY member(s) ==="
foreach ($r in $found) {
    Write-Host ("  {0,-14} namePos={1,7}  wpValPos={2,7}  curWP={3,4}  slot={4} byte(s)" -f `
        $r.Name, $r.NamePos, $r.ValPos, $r.CurVal, $r.ValLen)
}
if ($missing.Count -gt 0) { Write-Host "  (not in save: $($missing -join ', '))" }
Write-Host ""

if ($found.Count -eq 0) {
    Write-Warning "No PARTY members from names.yml were found in the save. File not modified."
    exit 0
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
    Write-Host "All found members already had WP delta = $TargetWP. File not modified."
    exit 0
}

# ---------------------------------------------------------------------------
# Repack
# ---------------------------------------------------------------------------
Write-Host "=== REPACKING ==="
[byte[]]$newSig  = Compute-Sig $body
[byte[]]$newBody = Compress-Zlib $body
Write-Host "  Compressed : $($newBody.Length) bytes"

Invoke-Cipher $chunks[0]
[byte[]]$encSig  = $newSig.Clone();  Invoke-Cipher $encSig
[byte[]]$encBody = $newBody.Clone(); Invoke-Cipher $encBody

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

$allOk = $true
foreach ($r in $found) {
    $readBack = Read-HxInt $vBody $r.ValPos
    $ok       = $readBack.Val -eq $TargetWP
    $status   = if ($ok) { "OK" } else { "FAIL (got $($readBack.Val))" }
    Write-Host ("  {0,-14} WP delta = {1}  [{2}]" -f $r.Name, $readBack.Val, $status)
    if (-not $ok) { $allOk = $false }
}

Write-Host ""
if ($allOk) { Write-Host "All patches verified. Done." } else { Write-Error "One or more patches did not verify!" }
