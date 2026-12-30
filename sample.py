"""Build a deterministic pair of 1.44 MB FAT12 volumes. Never open a device."""
import hashlib
import json
from pathlib import Path
import struct
import sys


def content(name, size):
    rows = [f"{name} | record {n:04d} | controlled sample\r\n"
            for n in range(size // 20 + 1)]
    return ''.join(rows).encode('ascii')[:size]


# The order in each list is the logical cluster order BEFORE deletion.
FILES = [
    ("NOTE.TXT", 137, [2]),
    ("LEDGER.CSV", 1197, [3, 4, 5]),
    ("SPLIT.TXT", 800, [6, 8]),
    ("ERASE.TXT", 730, [9, 10]),
    ("REUSE.TXT", 350, [11]),
    ("BRIDGE.TXT", 840, [12, 14]),
    ("ACTIVE.TXT", 180, [13]),
]


def build(folder: Path):
    folder.mkdir(parents=True, exist_ok=False)
    disk = bytearray(2880 * 512)
    disk[:11] = b'\xeb\x3c\x90LABFAT12'
    struct.pack_into('<HBHBHHBHHHII', disk, 11,
                     512, 1, 1, 2, 224, 2880, 0xf0, 9, 18, 2, 0, 0)
    struct.pack_into('<BBBI11s8s', disk, 36,
                     0, 0, 0x29, 0x25123101, b'NO NAME    ', b'FAT12   ')
    disk[510:512] = b'\x55\xaa'
    table = [0xff0, 0xfff] + [0] * 2846
    truth = {}

    def flush(filename):
        # Encode two consecutive 12-bit values in three bytes.
        fat = bytearray(9 * 512)
        for i in range(0, len(table), 2):
            pos = 3 * (i // 2)
            fat[pos:pos+3] = (table[i] | table[i+1] << 12).to_bytes(3, 'little')
        disk[512:19*512] = fat * 2
        (folder / filename).write_bytes(disk)

    def put(slot, name, size, chain):
        payload = content(name, size)
        assert len(chain) == (size + 511) // 512
        stem, ext = name.split('.')
        pos = 19 * 512 + slot * 32
        disk[pos:pos+11] = f'{stem:<8}{ext:<3}'.encode('ascii')
        disk[pos+11] = 0x20
        # Synthetic FAT local time: 2026-01-02 09:30:00
        struct.pack_into('<HHHI', disk, pos+22, (9 << 11) + (30 << 5),
                         (46 << 9) + 34, chain[0], size)
        for i, cluster in enumerate(chain):
            assert table[cluster] == 0
            table[cluster] = chain[i+1] if i+1 < len(chain) else 0xfff
            start = (33 + cluster - 2) * 512
            disk[start:start+512] = payload[512*i:512*i+512].ljust(512, b'\0')
        return hashlib.sha256(payload).hexdigest()

    for slot, row in enumerate(FILES):
        digest = put(slot, *row)
        if row[0] != 'ACTIVE.TXT':
            truth[str(slot)] = dict(name=row[0], size=row[1], chain=row[2], sha256=digest)
    flush('before.img')
    for key, row in truth.items():
        disk[19 * 512 + 32 * int(key)] = 0xe5
        for n in row['chain']:
            table[n] = 0
    # Change only the second cluster of ERASE, keeping it marked free.
    disk[41*512:42*512] = bytes(512)
    put(len(FILES), 'NEW.TXT', 400, [11])
    flush('after.img')
    (folder / 'truth.json').write_text(json.dumps(truth, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    build(Path(sys.argv[1] if len(sys.argv) > 1 else 'sample'))
