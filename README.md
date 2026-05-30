# Wartales Save Editor

Patches tavern recruits in a Wartales save file — max out Willpower and replaces visible traits with ones you select in a single load/repack cycle.

## Usage

1. Copy save_editor.ps1 in your Wartales/save folder
2. Backup your save (ex: save017.dat), then:
   --> Right click on save_editor.ps1
   --> Run with Powershell--> Drag and drop the savefile you wanna edit onto the powershell window
   --> Enter

Notes: I'm rather busy, i will not reply to questions, use this as is.

## Advanced Usage

```powershell
# Interactive — prompts for trait selection per recruit
.\save_editor.ps1 -SaveFile "..\save017.dat"

# Set Willpower to a specific value (default: 5)
.\save_editor.ps1 -SaveFile "..\save017.dat" -TargetWP 3

# Apply the same traits to all recruits (no interactive prompt)
.\save_editor.ps1 -SaveFile "..\save017.dat" -NewTraits "Lone,Strong"

# Write to a separate output file instead of overwriting
.\save_editor.ps1 -SaveFile "..\save017.dat" -NewTraits "Lone,Strong" -OutFile "..\out.dat"
```

| Parameter      | Default               | Description                                                                |
| -------------- | --------------------- | -------------------------------------------------------------------------- |
| `-SaveFile`  | *(required)*        | Path to the `.dat` save file                                             |
| `-TargetWP`  | `5`                 | Willpower value to set on every detected recruit                           |
| `-NewTraits` | *(interactive)*     | Comma-separated internal trait keys to apply to all recruits (2–3 traits) |
| `-OutFile`   | same as `-SaveFile` | Output path; omit to overwrite in place                                    |
