#!/usr/bin/env python3
"""Replace one trait string with another in a Wartales NPC/recruit unit.

Handles byte-length differences by shifting all subsequent body bytes.
Uses the same pack/unpack/cipher/signature logic as save_editor.py.

Usage:
  python patch_trait.py <save.dat> --unit NAME --old TRAIT --new TRAIT
  python patch_trait.py save028_patched.dat --unit Marteth --old Alcoholic --new Lone
  python patch_trait.py save028_patched.dat --unit Marteth --old Alcoholic --new Lone -o save028_mod.dat
"""
import argparse, hashlib, re, struct, sys, zlib
from pathlib import Path

CIPHER_MAGIC = 0xCAFECAFE

def cypher(buf: bytearray) -> None:
    n = len(buf) // 4
    for i in range(n):
        p = i * 4
        w = struct.unpack_from('<I', buf, p)[0]
        struct.pack_into('<I', buf, p, (w ^ p ^ CIPHER_MAGIC) & 0xFFFFFFFF)

def make_signature(data: bytes) -> bytes:
    """SHA-1 of decompressed body with XOR mixing: h[k] ^= h[k+8] for k in {0,4,8,12}."""
    h = bytearray(hashlib.sha1(data).digest())
    for k in (0, 4, 8, 12):
        a = struct.unpack_from('<I', h, k)[0]
        b = struct.unpack_from('<I', h, k + 8)[0] if k + 12 <= len(h) else 0
        struct.pack_into('<I', h, k, (a ^ b) & 0xFFFFFFFF)
    return bytes(h)

def unpack(raw: bytes):
    if raw[:3] != b'WTA':
        sys.exit(f"not a Wartales save (magic={raw[:4]!r})")
    magic = raw[:4]
    pos, chunks = 4, []
    while pos + 4 <= len(raw):
        n = struct.unpack_from('<i', raw, pos)[0]; pos += 4
        if n < 0 or pos + n > len(raw):
            sys.exit(f"corrupt chunk length {n} @ {pos-4}")
        chunks.append(bytearray(raw[pos:pos+n])); pos += n
    if len(chunks) < 3:
        sys.exit(f"expected 3 chunks, got {len(chunks)}")
    encrypted = chunks[0][:1] != b'o'
    if encrypted:
        for c in chunks: cypher(c)
    body_raw = bytes(chunks[2])
    compressed = body_raw[:1] == b'\x78'
    body = zlib.decompress(body_raw) if compressed else body_raw
    return magic, bytes(chunks[0]), body, encrypted, compressed

def pack(magic, header, body, encrypt, compress):
    sig = make_signature(body)
    body_out = zlib.compress(body) if compress else body
    chunks = [bytearray(header), bytearray(sig), bytearray(body_out)]
    if encrypt:
        for c in chunks: cypher(c)
    out = bytearray(magic)
    for c in chunks:
        out += struct.pack('<i', len(c))
        out += c
    return bytes(out)

def hxstr_bytes(s: str) -> bytes:
    """Encode string as hxbit: (len+1) prefix + UTF-8 bytes."""
    enc = s.encode('utf-8')
    n = len(enc)
    prefix = bytes([n + 1]) if n + 1 < 0x80 else b'\x80' + struct.pack('<i', n + 1)
    return prefix + enc

def find_unit_name(body: bytes, name: str) -> int:
    """Find the byte offset of the hxbit name string for a unit (searches data section)."""
    needle = hxstr_bytes(name)
    idx = 40000
    while True:
        pos = body.find(needle, idx)
        if pos < 0:
            return -1
        # Verify it's a plausible unit name: preceded by known unit marker bytes
        # The bytes just before are part of the entity reference chain — just
        # confirm the string is followed by a 1-byte gender then a class string.
        after = pos + len(needle)
        if after < len(body) and body[after] in (0, 1):  # gender byte
            return pos
        idx = pos + 1

# Trait entries end with this 5-byte tail in the observed saves.
TRAIT_TAIL = b'\x00\x00\x01\x00\x00'

def replace_trait(body: bytearray, unit_name: str, old_trait: str, new_trait: str) -> int:
    """Find old_trait in unit_name's traits section and replace with new_trait.

    Returns the byte delta (negative = body shrank).
    """
    name_pos = find_unit_name(bytes(body), unit_name)
    if name_pos < 0:
        sys.exit(f"unit '{unit_name}' not found in save")
    print(f"Found '{unit_name}' at body offset {name_pos}")

    # Build the byte patterns
    old_needle = hxstr_bytes(old_trait) + TRAIT_TAIL
    new_blob   = hxstr_bytes(new_trait) + TRAIT_TAIL

    # Search for old_needle within 2500 bytes of the unit name
    window = bytes(body[name_pos : name_pos + 2500])
    local_pos = window.find(old_needle)
    if local_pos < 0:
        sys.exit(f"trait '{old_trait}' not found near '{unit_name}' (searched 2500 bytes)")

    abs_pos = name_pos + local_pos
    print(f"  Replacing '{old_trait}' at absolute offset {abs_pos}")
    print(f"  Old bytes ({len(old_needle)}): {old_needle.hex()}")
    print(f"  New bytes ({len(new_blob)}):   {new_blob.hex()}")

    body[abs_pos : abs_pos + len(old_needle)] = new_blob
    delta = len(new_blob) - len(old_needle)
    print(f"  Byte delta: {delta:+d}")
    return delta

def main():
    p = argparse.ArgumentParser(description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('input')
    p.add_argument('--unit',  required=True, help='unit name (e.g. Marteth)')
    p.add_argument('--old',   required=True, help='internal trait name to remove')
    p.add_argument('--new',   required=True, help='internal trait name to add')
    p.add_argument('--output', '-o', help='output file (default: input_patched.dat)')
    args = p.parse_args()

    src = Path(args.input)
    if not src.exists(): sys.exit(f"file not found: {src}")

    raw = src.read_bytes()
    magic, header, body, encrypted, compressed = unpack(raw)
    body_ba = bytearray(body)

    print(f"=== {src.name}: {len(body):,} bytes (decompressed) ===")
    replace_trait(body_ba, args.unit, args.old, args.new)

    out = Path(args.output) if args.output else src.with_name(src.stem + '_patched' + src.suffix)
    result = pack(magic, header, bytes(body_ba), encrypted, compressed)
    out.write_bytes(result)
    print(f"\nWrote {out}  ({len(result):,} bytes)")

    # Verify round-trip
    _, _, rt_body, _, _ = unpack(result)
    needle = hxstr_bytes(args.new) + TRAIT_TAIL
    found = rt_body.find(needle, 40000) >= 0
    print(f"Verify '{args.new}' present in output: {'OK' if found else 'FAILED'}")
    old_still = rt_body.find(hxstr_bytes(args.old) + TRAIT_TAIL, 40000) >= 0
    print(f"Verify '{args.old}' removed from output: {'OK' if not old_still else 'WARNING - old trait still present'}")

if __name__ == '__main__':
    main()
