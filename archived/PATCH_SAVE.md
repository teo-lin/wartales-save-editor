# Wartales Save File Format

## Engine
Haxe + HashLink VM + Heaps.io engine. Bytecode in `hlboot.dat` (magic `HLB\x04`).
Serialization: **hxbit** (Haxe bit-packed serializer).

## .dat File Structure

```
[4 bytes]  Magic: "WTA5" (WTA + version byte)
[4 bytes]  Chunk 1 length (LE int32)
[N bytes]  Chunk 1 — header   (game metadata: gameId, difficulty, playTime, compressed flag, etc.)
[4 bytes]  Chunk 2 length
[20 bytes] Chunk 2 — SHA-1 signature (see below)
[4 bytes]  Chunk 3 length
[N bytes]  Chunk 3 — body     (the actual game state, compressed)
```

All three chunks are XOR-encrypted before storage.

## Cipher

Symmetric (encrypt = decrypt):

```
for each 32-bit word at index i:
    word[i] = word[i] XOR (i * 4) XOR 0xCAFECAFE
```

`i * 4` is the byte offset within the chunk buffer.
**PowerShell gotcha**: cast the cipher constant with `[System.Convert]::ToUInt32("CAFECAFE", 16)` —
the literal `0xCAFECAFE` overflows `[uint32]` in PS 5.1.

## Body Compression

After decryption, if the first byte of the body is `0x78`, it is zlib-compressed.
Skip the 2-byte zlib header (CMF + FLG), then DeflateStream-decompress.

To recompress: write `0x78 0x9C`, DeflateStream-compress, append 4-byte big-endian Adler-32.

## SHA-1 Signature

Computed over the **decompressed** body (before recompression), then XOR-mixed:

```
h = SHA1(decompressed_body)          # 20 bytes
for i in 0..11:
    h[i] ^= h[i + 8]
# bytes 12–19 are unchanged
```

Equivalent 4-byte-word form (used in Python scripts):
```python
for k in (0, 4, 8, 12):
    word[k] ^= word[k+8]  # word[k+8] = 0 when k+12 > 20
```

Sign the decompressed body **before** recompressing, then re-encrypt the 20-byte result.

## hxbit Integer Encoding

| Value range | Encoding |
|-------------|----------|
| 0 – 127     | 1 byte, value as-is |
| other       | `0x80` marker + 4-byte LE int32 (signed) |

In-place patching: never change the encoding width (1-byte ↔ 5-byte).
Doing so shifts every subsequent byte and corrupts the save.

## hxbit String Encoding

`[length+1][UTF-8 bytes]` where `length+1 = 0` means null, `1` means empty string.

## hxbit Array Encoding

`[count+1][element_0][element_1]...` — the stored header value is `count + 1`.

| count | stored byte |
|-------|-------------|
| 0     | `01`        |
| 2     | `03`        |
| N     | N+1         |

Value `00` is treated as 0 elements (same as `01`) — effectively null/empty.

## Decrypted Body Layout

The body begins with a **type registry** (~first 40 000 bytes) listing all serialized
class names and their field schemas. Actual game object data follows.
Always start scanning at offset 40 000 to avoid false matches in the type registry.

### SkinData fields (stored with embedded key names — dynamic map format)

Fields: `skinPalette`, `skinColor`, `hairColor`, `beard`, `hair`, `face`,
`backpackSkin`, `tattoo`, `warpaint`, `tattooColor`, `warpaintColor`,
`clothSkin`, `faceSkin`, `bodySkin`, `weaponPOI`

### st.Unit field order (subset, in serialization order)

```
persist → name → woman → kind → flags → assignedTool → overrideUnitClass
→ upgrades[]      ← Willpower delta lives here
→ learntSkills[]  ← starting skill names (e.g. AxeStart, CrossbowStart)
→ status → skillLevels
→ skinData        ← dynamic map, see above
→ originRegion → skinTextureIndex → level → aptitudePoints
→ aptitudePointsPreselect → usedAptitudePoints → usedUpgrades → xp
→ pastAttributesUps → rank
→ weapon → secondaryWeapon → left → armor → helmet
→ trinket0 → trinket1 → trinket2 → trinket3
→ baseSalary → dueSalary
→ traits[]        ← UnitTrait objects (name string + flags)
→ job → jobsLevel → crewJob → playerJoinedTime → ...
```

## Unit Entity Markers

All observed unit types use the `91 6A 06` marker. The `91 6A 02` marker (referenced
in some external tools as a party companion marker) was not found in tested saves.

```
[91 6A 06] [persist-ref: hxbit int] [name: hxbit string] [gender: 0=M 1=F] [kind: hxbit string] ...
```

The `kind` field directly names the mercenary class as a hxbit string (NOT an
enum — observed values include `Swordman`, `Axeman`, `Spearman`, `Ranger`, etc.).
Sits 1 byte after the name's `[lenP1][bytes]`, separated only by the gender byte.
This is the most reliable way to identify a recruit's class — scanning
`learntSkills[]` for `*Start` is unreliable because some classes (e.g. `Axeman`)
use two-handed-weapon starts (`Axe2HStart`) and class-naming there isn't 1:1.

### Mercenary `kind` → displayed class

| Internal `kind` | Displayed class | Observed in       |
|-----------------|-----------------|-------------------|
| `Swordman`      | Swordsman       | save005 Mith      |
| `Axeman`        | Axe Warrior     | save005 Humry/Santar |
| `Spearman`      | Spearman        | -                 |
| `Brute`         | Brute           | save006 Romras/Gerert |
| `Maceman`       | Brute (variant?) | guessed - confirm |
| `Ranger`        | Ranger          | -                 |
| `Bowman`        | Bowman          | save005 Martyse, save006 Pelran |
| `Archer`        | Archer          | guessed - confirm |
| `Arbalist`      | Crossbowman     | save005 Burhan    |
| `Pugilist`      | Pugilist        | save005 Meininon, save006 Karrele/Waldeus |
| `Inquisitor`    | Inquisitor      | save005 Ehissou (was `CenserStart` skill) |

The **persist ref** is an hxbit-encoded integer (1 byte if value < 128, 5 bytes otherwise).
Do not assume it is always 5 bytes. Tavern NPC persist IDs are large (≥ 128, 5-byte form);
low-numbered units such as early party members use the 1-byte form.

**Identifying tavern recruits** — two conditions must both be true:
1. Persist ref is 5 bytes (first byte after marker is `0x80`)
2. The string `"Recruit"` appears in the 300 bytes before the `91 6A 06` marker

**Important**: tavern recruit names and stats are **randomly generated the first time you
enter a city**. They do not exist in the save file until the player has visited the tavern
city and saved the game from that session. A save made before entering the city will show
0 recruits.

**Identifying party members**: search by name from `names.yml` (PARTY section).
No reliable auto-detect via marker/context — world NPCs use the same marker.

**Simplest unit search**: skip markers entirely — search for the hxbit-encoded name
(`[len+1][UTF-8]`) and verify the immediately following byte is `0` or `1` (gender).
Start search at offset 40 000.

## Willpower Delta

Stored as a signed hxbit integer inside the `upgrades[]` array, in the entry
whose name field is `"Willpower"`.

- Byte pattern to find: `[0A][57 69 6C 6C 70 6F 77 65 72]`  
  (`0A` = len+1 for 9-char "Willpower", followed by 9 UTF-8 bytes)
- Skip 1 type byte past the end of the string → hxbit int (1 or 5 bytes)
- Value is the **delta from class default** (base WP = 10; delta +5 → WP 15)
- Search window: within 2 000 bytes after the unit marker position

## Traits

### Binary format of a single trait entry

Each `UnitTrait` is serialized as an hxbit *object*, not just a value. Every entry
in the array starts with a 13-byte hxbit object prefix that the older docs missed:

```
[80][OID_b1..b4]      ← 5-byte hxbit object ID (unique within the save)
[FF][75][06]          ← 3-byte schema/version marker (constant)
[80][ClassID_b1..b4]  ← 5-byte hxbit class-ref (the UnitTrait class def ID)
[lenP1][name UTF-8 bytes]
[00][00][01][00][00]  ← 5-byte UnitTrait flags tail (visible traits)
```

- `lenP1 = len(name) + 1`
- Visible traits end in `00 00 01 00 00`; profession / `Pers*` traits end in
  `01 00 01 00 00`. Scanning for `00 00 01 00 00` naturally finds only visible traits.

**Class-ref is save-specific.** The 4 ClassID bytes after `0x80` are NOT constant
across saves — they depend on the order classes were registered in the type
registry for that particular save:

| Save              | Class-ref bytes        | ClassID value |
|-------------------|------------------------|---------------|
| save003           | `FF 75 06 80 AC 05 00 00` | 1452       |
| save017 / TEST    | `FF 75 06 80 F0 36 00 00` | 14064      |

The `FF 75 06` prefix appears constant across observed saves; the 4 bytes after
`0x80` are the only part that varies. **When ADDING a new trait entry, copy the
8-byte class-ref template `[FF 75 06 80 ClassID(4)]` verbatim from an existing
trait entry in the same save** — hardcoding the ClassID corrupts the save with
loading-stuck / screen-flicker symptoms.

### Trait array layout

```
[count+1 hxbit]  ← hxbit array header
[entry_0]        ← full 18+N bytes incl. 13-byte object prefix
[entry_1]
...
```

`count+1` covers visible + profession + personality entries — the array is a
single sequence; visible/hidden distinction lives in the per-entry tail bytes.

### Finding the trait array start (salary method — reliable)

After the unit name, scan forward for the armor color-block pattern:

```
[80][r][g][b][FF][80][FF][FF][FF][FF]  where r,g,b ≠ FF,FF,FF
```

From that match position `$cp`:
```
salaryPos      = $cp + 10 + 5    # skip 10 color bytes + 5 null slots (helmet + 4 trinkets)
baseSalaryEnd  = salaryPos + (1 or 5 bytes)
dueSalaryEnd   = baseSalaryEnd + (1 or 5 bytes)
traitArrayStart = dueSalaryEnd   # count+1 byte is here
```

### Replacing the trait array (splice)

Build new bytes: `[count+1][entry_0][entry_1]...`  
Splice `body[traitArrayStart..traitArrayEnd]` with new bytes.  
**Process units in descending body-position order** when patching multiple units
in one pass, so earlier splices don't shift positions of units not yet processed.

### Per-entry edits (rename / delete / add)

Replacing the whole array works but isn't required. Each entry can be edited
in place if you know its byte span:

- **Rename**: replace `[lenP1][name][tail]` (the payload after the 13-byte prefix)
  with the new payload. Leave the 13-byte prefix alone. Splice length difference
  shifts only bytes after this entry.
- **Delete**: drop the full `[13-byte prefix][lenP1][name][tail]` span, then
  decrement the array `count+1` byte.
- **Add**: insert a complete new entry (prefix + payload). The 13-byte prefix
  needs a unique OID and the save's class-ref template:
  1. **Scan EVERY 5-byte hxbit int** in the body (every `[80][b1..b4]` pattern
     after offset 40000, interpreting `b1..b4` as a signed int32 LE in
     `[1, 2_000_000_000]`) and take the global max. Allocate new OIDs as
     `globalMax + 100`, `+ 101`, ... — the `+100` pad guards against the scan
     missing an int hidden inside another field.
     *Trait OIDs sit in a low range (~14000) but non-trait objects (units,
     items, sprites, region data) can have much higher OIDs. Using only
     `max(trait OID) + 1` produced loadable-but-corrupt saves that hung on
     the loading screen with screen flicker — those new OIDs collided with
     other serialized objects.*
  2. Capture the 8-byte class-ref `[FF 75 06 80 ClassID(4)]` from any existing
     trait entry (the 8 bytes at `lenPos - 8` for a verified entry).
  3. Build new entry as `[80][OID(4)][classRef(8)][lenP1][name][00 00 01 00 00]`.
  4. Insert after the last existing visible entry's tail (or right after the
     `count+1` byte if there are no existing visible traits).
  5. Increment the `count+1` byte by the number of added entries.

When mixing operations, **collect all splice ops first, then apply in descending
`start` order** so earlier splices don't shift offsets of pending splices.

### Combined Willpower + traits in one repack

When patching both WP delta and trait array in a single pass:

1. **Apply WP edits first.** `Write-HxInt` is width-preserving, so WP changes
   don't shift any offsets.
2. **Then apply trait splices** (which change body length).
3. **Verify by re-finding** rather than reusing stored offsets — trait splices
   shift the WP position in the output body, so the original `wpValPos`
   no longer points to the same byte. Re-scan the output body for each
   recruit's name, find Willpower within 2000 bytes, read the value.

### Trait Internal → UI Name Mapping

| Internal key   | UI display name   | Notes                                              |
|----------------|-------------------|----------------------------------------------------|
| `Lone`         | Solitary          | confirmed                                          |
| `Cooperative`  | Cooperative       | confirmed                                          |
| `Intrepid`     | Audacious         | confirmed                                          |
| `Patient`      | Patient           | confirmed (2026-05-22)                             |
| `Strong`       | Strong            | confirmed                                          |
| `Nimble`       | Nimble            | confirmed (2026-05-22)                             |
| `Bloodthirsty` | Bloodthirsty      | confirmed                                          |
| `HardSkin`     | Thick-skinned     | confirmed                                          |
| `Robust`       | Brawny            | confirmed                                          |
| `Confident`    | Confident         | confirmed (2026-05-22)                             |
| `Worker`       | Hard-working      | confirmed                                          |
| `HeavySleep`   | Heavy sleeper     | confirmed (2026-05-23, save006 Karrele)            |
| `BoarRaised`   | Raised by boars   | confirmed (2026-05-22, save005 Meininon)           |
| `Fast`         | Quick             | confirmed (2026-05-23, save006 Waldeus)            |
| `Smart`        | Clever            | confirmed (2026-05-23, save006 Pelran)             |
| `Alcoholic`    | Drunkard          | confirmed                                          |
| `Vegetarian`   | Vegetarian        | observed in save006 (multiple recruits)            |
| `Sickly`       | Sickly            | observed                                           |
| `Scrawny`      | Scrawny           | observed                                           |
| `Pickpocket`   | (Pickpocket?)     | observed in save003; UI label unconfirmed          |
| `Carnivorous`  | ???               | observed in save006 trait stream; not yet attached |
| `GreatVitality`| ???               | observed in save006 trait stream; not yet attached |
| `Voluntary`    | Voluntary         | unverified — internal key is a guess               |
| `Stupid`       | Stupid            | unverified — internal key is a guess               |
| `HardWorking`  | (alt of Worker?)  | alternate internal name observed but unverified    |
| `Tinkerer`     | *(profession)*    | not shown in recruit UI                            |
| `Woodcutter`   | *(profession)*    | not shown in recruit UI                            |
| `Trapper`      | *(profession)*    | not shown in recruit UI                            |
| `Blacksmith`   | *(profession)*    | not shown in recruit UI                            |
| `Miner`        | *(profession)*    | not shown in recruit UI                            |
| `Cook`         | *(profession)*    | not shown in recruit UI                            |
| `Farmer`       | *(profession)*    | not shown in recruit UI                            |
| `Hunter`       | *(profession)*    | not shown in recruit UI                            |
| `Herbalist`    | *(profession)*    | not shown in recruit UI                            |
| `Scholar`      | *(profession)*    | not shown in recruit UI                            |
| `Pers*`        | *(personality)*   | not shown in recruit UI; `01 00 01 00 00` tail     |

**Known wrong guess**: `Clever` is NOT an internal key — the game silently
ignores entries with that name. The real key for the UI label "Clever" is `Smart`.

**Verifying unconfirmed keys**: load a save with the suspected trait into the
game and read it back with `decode_save.ps1` (or `patch_tavern.ps1` in its
read-only display phase) — the byte sequence shows the actual internal key
written by the game. Update this table when verified.

## Modification Workflow

1. Read raw file
2. Decrypt all 3 chunks (same XOR function — symmetric)
3. Decompress body (zlib, skip 2-byte header)
4. Make changes to `body` byte array
5. Re-compress body (zlib: `78 9C` header + deflate + Adler-32 big-endian trailer)
6. Recompute SHA-1 signature over the **decompressed** body + XOR mixing
7. Re-encrypt all 3 chunks (header gets a second cipher pass to re-encrypt;
   new sig and new compressed body each get one cipher pass)
8. Write: `"WTA5"` + `[len][chunk]` × 3

## Scripts (all in this folder)

All scripts use `$PSScriptRoot` for path resolution and **overwrite the input file**
by default (`-OutFile` overrides). Relative `-SaveFile` paths resolve relative to
the script directory.

All scripts support **right-click → Run with PowerShell**: they prompt for `-SaveFile`
if not supplied, show full output, and wait for Enter before closing.

| Script                    | Status  | Purpose                                                        |
|---------------------------|---------|----------------------------------------------------------------|
| `patch_tavern.ps1`        | ✓ done  | **Combined**: WP delta + visible traits for all tavern recruits in one repack. Self-contained. Interactive per-recruit trait selection. |
| `patch_wp5_tavern.ps1`    | ✓ done  | WP delta only, for all tavern recruits (auto-detect)          |
| `patch_wp5_party.ps1`     | ✓ done  | WP delta only, for party members listed in `names.yml`        |
| `patch_trait_tavern.ps1`  | ✓ done  | Traits only, for tavern recruits (rename/add/delete, per-recruit prompt) |
| `patch_traits_party.ps1`  | pending | Traits only, for party members (PARTY section)                |
| `decode_save.ps1`         | ✓ done  | Read-only scanner: lists all units, WP deltas, traits, salary |
| `save_editor.py`          | —       | Python: edit resources (gold/influence/etc.) and companion stats |
| `patch_trait.py`          | —       | Python: replace one trait name with another (single unit)     |

### patch_tavern.ps1

**Recommended entry point** for tavern recruit edits. Self-contained — does
NOT import any other script. Combines WP and trait patching in a single
load/repack cycle, so the signature/compression/encrypt pipeline runs once.

Per-recruit interactive trait selection (or `-NewTraits` shortcut to apply the
same set to every recruit). Auto-detects mercenary class via the `kind` field
right after the unit name. WP delta defaults to +5.

```powershell
.\patch_tavern.ps1                                                              # prompts for SaveFile, interactive
.\patch_tavern.ps1 -SaveFile "..\save017.dat"                                    # interactive traits, WP=+5
.\patch_tavern.ps1 -SaveFile "..\save017.dat" -TargetWP 3                        # interactive traits, WP=+3
.\patch_tavern.ps1 -SaveFile "..\save017.dat" -NewTraits "Lone,Strong"           # same trait pair for all
.\patch_tavern.ps1 -SaveFile "..\save017.dat" -NewTraits "Lone,Strong" -TargetWP 9
.\patch_tavern.ps1 -SaveFile "..\save017.dat" -NewTraits "Lone,Strong" -OutFile "..\out.dat"
```

Press Enter alone at a recruit's prompt to skip patching that recruit. Other
recruits in the same save still get patched in the same repack.

### patch_wp5_tavern.ps1

Auto-detects ALL tavern recruits — no names needed, works for 0–N recruits.
Recruits must be present in the save (enter the city first, then save the game).

```powershell
.\patch_wp5_tavern.ps1 -SaveFile "..\save017.dat"
.\patch_wp5_tavern.ps1 -SaveFile "..\save017.dat" -TargetWP 3
.\patch_wp5_tavern.ps1 -SaveFile "..\save017.dat" -OutFile "..\save017_mod.dat"
```

### patch_wp5_party.ps1

Reads PARTY names from `names.yml`. Party members must be listed by exact name.
Run `decode_save.ps1` first to confirm spellings.

```powershell
.\patch_wp5_party.ps1 -SaveFile "..\save029.dat"
.\patch_wp5_party.ps1 -SaveFile "..\save029.dat" -TargetWP 3
```

### patch_trait_tavern.ps1

Replaces the visible traits of all tavern recruits in one pass. Supports any
0–3 starting visible-trait count: extra entries are deleted, missing slots are
added with synthesised hxbit object prefixes (unique OID + per-save class-ref
captured from an existing entry).

Profession / personality (`Pers*`) traits are detected by their `01 00 01 00 00`
tail (vs. visible `00 00 01 00 00`) and left untouched.

**Interactive mode** (no `-NewTraits`): the script lists the 14 selectable
visible traits in a numbered menu and prompts for a 2–3 entry comma-separated
selection (e.g. `1,4,7`). Traits whose internal save-data key is verified are
unmarked; guesses are flagged with `?` — guessed keys may produce traits the
game silently ignores until the key is confirmed.

**Non-interactive mode**: pass internal trait keys (not UI labels) via `-NewTraits`.

```powershell
.\patch_trait_tavern.ps1                                                            # interactive
.\patch_trait_tavern.ps1 -SaveFile "..\save017.dat"                                  # interactive trait pick
.\patch_trait_tavern.ps1 -SaveFile "..\TEST.dat" -NewTraits "Lone,Strong"            # batch
.\patch_trait_tavern.ps1 -SaveFile "..\TEST.dat" -NewTraits "Lone,Strong" -OutFile "..\out.dat"
```

Right-click → Run with PowerShell is supported: SaveFile is `Mandatory` so PS
prompts for it, then the script presents the trait menu and pauses on
"Press Enter to close" so the console window stays open for review.

### patch_traits_party.ps1 (pending)

```powershell
.\patch_traits_party.ps1  -SaveFile "..\save004_traits_party.dat"  -NewTraits "Lone,Strong"
```

### decode_save.ps1

```powershell
.\decode_save.ps1 -SaveFile "..\save029.dat"
```

## names.yml

Used only by party scripts. Tavern scripts auto-detect — no names needed.

```yaml
PARTY:
  - Rolun
  - Stewil
  - Joarine
  - Ulinon
```

Names are case-sensitive and must match exactly what appears in the save.
Run `decode_save.ps1` to confirm spellings before editing.

## References

- [wartales_patch_save.py gist](https://gist.github.com/bitumin/bb7d37eccb557e572dd2fda1c0cd3410)
- [hlbc — HashLink bytecode tools](https://github.com/Gui-Yom/hlbc)
