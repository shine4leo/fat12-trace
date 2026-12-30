"""Deterministic stress test. Vary geometry of fragments independently of their data."""
import argparse
import csv
from collections import Counter
import json
from pathlib import Path
from random import Random
import struct
from tempfile import TemporaryDirectory

from experiment import compare, run
from sample import build
from tracefat import scan, sha

SCENARIOS = ('adjacent', 'gap', 'backward', 'zigzag', 'ambiguous', 'erased',
             'substitute', 'short', 'distant', 'binary')


def fixture(template, scenario, seed):
    """One deleted entry per disk. No recovery code is used to assign clusters."""
    rng = Random(seed)
    start = rng.randrange(160, 2200)
    distance = rng.randrange(3, 26)
    chain = [start, start + distance]
    if scenario in ('adjacent', 'short', 'binary'):
        chain[1] = start + 1
    if scenario == 'backward':
        chain[1] = start - distance
    if scenario == 'zigzag':
        chain.append(start - 4)
    if scenario == 'distant':
        chain[1] = start + 40
    size = 512 * (len(chain) - 1) + (9 if scenario == 'short' else rng.randrange(200, 481))
    eol = '\r\n' if seed % 2 else '\n'
    initial = rng.randrange(100, 90000)
    pad = 'X' * (seed * 2)
    # Independent format, variable measurement, no file names or sample.py text.
    payload = ''.join(f'sensor-{pad},{initial+i:06d},{chr(65+(i*7+seed)%26)},ok{eol}'
                      for i in range(120)).encode('ascii')[:size]
    if scenario == 'binary':
        payload = rng.randbytes(size)

    disk = bytearray(template)
    pos = 19 * 512
    disk[pos:pos+11] = b'TRIAL   DAT'
    disk[pos+11] = 0x20
    struct.pack_into('<HHHI', disk, pos+22, 0x4bc0, 0x5c22, start, size)

    def put(n, content):
        address = (31 + n) * 512
        disk[address:address + 512] = content.ljust(512, b'\x00')

    def link(n, value):
        for base in (512, 5120):
            off = base + 3 * n // 2
            old = int.from_bytes(disk[off:off+2], 'little')
            shift = 4 if n % 2 else 0
            struct.pack_into('<H', disk, off, (old & ~(0xfff << shift)) | (value << shift))

    for i, n in enumerate(chain):
        put(n, payload[512*i:512*(i+1)])
        link(n, chain[i+1] if i+1 < len(chain) else 0xfff)
    before = bytes(disk)
    disk[pos] = 0xe5
    for n in chain:
        link(n, 0)
    if scenario in ('erased', 'substitute'):
        put(chain[1], b'')
    if scenario in ('ambiguous', 'substitute'):
        # A different reading in a legitimate variable column preserves the counter.
        other = bytearray(payload[512:])
        line = payload.index(b'\n') + 1
        col = len(f'sensor-{pad},000000,')
        for i in range(len(other)):
            if (512 + i) % line == col:
                other[i] = 90 if other[i] != 90 else 65
        assert other != payload[512:]
        put(start - 2, other)
    return before, bytes(disk), payload, chain


def evaluate_stress(out, tsk=False):
    out.mkdir(parents=True, exist_ok=False)
    with TemporaryDirectory() as temp:
        folder = Path(temp) / 'base'
        build(folder)
        blank = bytearray(1474560)
        blank[:512] = (folder / 'before.img').read_bytes()[:512]
        for pos in (512, 5120):
            blank[pos:pos+3] = b'\xf0\xff\xff'
    rows = []
    modes = ['skip', 'records'] + (['tsk'] if tsk else [])
    for scenario in SCENARIOS:
        for seed in range(10):
            pre, post, reference, chain = fixture(blank, scenario, seed)
            row = dict(case=scenario, seed=seed, original_chain=str(chain),
                       size=len(reference), original_sha256=sha(reference), image_sha256=sha(post))
            with TemporaryDirectory() as temp:
                folder = Path(temp)
                image = folder / 'after.img'
                image.write_bytes(post)
                for mode in modes:
                    if mode == 'tsk':
                        before = folder / 'before.img'
                        before.write_bytes(pre)
                        if run('icat', before, 3) != reference:
                            raise ValueError('incorrect pre-deletion fixture')
                        candidate = run('icat', '-r', image, 3)
                    else:
                        output = folder / mode
                        report = scan(image, output, skip=mode == 'skip', record_mode=mode == 'records')
                        entry, = report['entries']
                        row[mode + '_reason'] = entry['status']
                        row[mode + '_chain'] = str(entry['clusters'])
                        candidate = (output / entry['output']).read_bytes() if 'output' in entry else None
                    row[mode], row[mode + '_diff'] = compare(reference, candidate)
                    row[mode + '_sha256'] = sha(candidate) if candidate is not None else None
                if image.read_bytes() != post:
                    raise ValueError('image changed during test')
            rows.append(row)
    with (out / 'stress.csv').open('w', newline='', encoding='utf-8') as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
    stats = {case: {mode: dict(Counter(row[mode] for row in rows
                                       if case == 'all' or row['case'] == case))
                    for mode in modes} for case in (*SCENARIOS, 'all')}
    (out / 'stress.json').write_text(json.dumps(stats, indent=2) + '\n', encoding='utf-8')
    return stats


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--tsk', action='store_true')
    args = parser.parse_args()
    print(json.dumps(evaluate_stress(args.output, args.tsk), indent=2))
