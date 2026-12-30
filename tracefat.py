"""Inspect deleted short-name entries in the root of a raw FAT12 volume."""
import argparse
from dataclasses import dataclass, asdict
import hashlib
from html import escape
import json
from pathlib import Path
import struct

import records

MAX_BYTES = 64 * 1024 * 1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_image(path):
    if not path.is_file():
        raise ValueError("expected a regular image file")
    with path.open('rb') as source:
        data = source.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("image exceeds the 64 MiB lab limit")
    return data


@dataclass(frozen=True)
class Layout:
    sector_size: int
    cluster_size: int
    fat_start: int
    fat_length: int
    root_start: int
    root_entries: int
    data_start: int
    last_cluster: int


def layout(data):
    if len(data) < 512 or data[510:512] != b'\x55\xaa':
        raise ValueError("missing boot signature")
    bps, spc, reserved, copies, entries, small, media, spf = struct.unpack_from(
        '<HBHBHHBH', data, 11)
    sectors = small or struct.unpack_from('<I', data, 32)[0]
    if (bps not in (512, 1024, 2048, 4096) or spc not in (1, 2, 4, 8, 16, 32, 64, 128)
            or not reserved or not entries or copies not in (1, 2) or not spf):
        raise ValueError("unsupported BPB geometry")
    root = reserved + copies * spf
    first = root + (entries * 32 + bps - 1) // bps
    count = (sectors - first) // spc
    if entries > 4096:
        raise ValueError('root exceeds the 4096 entry lab limit')
    if sectors * bps != len(data) or not 1 <= count < 4085:
        raise ValueError("expected an exact, unpartitioned FAT12 volume")
    a, length = reserved * bps, spf * bps
    if length * 2 < (count + 2) * 3 or data[a:a+3] != bytes([media, 255, 255]):
        raise ValueError("invalid FAT capacity or reserved entries")
    if copies == 2 and data[a:a+length] != data[a+length:a+2*length]:
        raise ValueError("FAT copies disagree")
    return Layout(bps, bps * spc, a, length, root * bps, entries,
                  first * bps, count + 1)


def fat_value(data, g, cluster):
    i = g.fat_start + cluster * 3 // 2
    word = int.from_bytes(data[i:i+2], 'little')
    return (word >> (4 if cluster % 2 else 0)) & 0xfff


def entries(data, g):
    for slot in range(g.root_entries):
        pos = g.root_start + 32 * slot
        record = data[pos:pos+32]
        if record[0] == 0:
            break
        # Skip live files, long names, volume labels and directories.
        if record[0] != 0xe5 or record[11] & 0x18:
            continue
        stem = record[1:8].decode('ascii', 'replace').rstrip()
        ext = record[8:11].decode('ascii', 'replace').rstrip()
        cluster, size = struct.unpack_from('<HI', record, 26)
        yield dict(slot=slot, offset=pos, name='?' + stem + ('.' + ext if ext else ''),
                   entry_hex=record.hex(), start=cluster, size=size)


def plan(data, g, start, size, skip):
    need = (size + g.cluster_size - 1) // g.cluster_size
    if size == 0:
        return 'empty', [], []
    if start < 2 or start > g.last_cluster or need > g.last_cluster - start + 1:
        return 'out_of_range', [], []
    chosen, conflicts = [], []
    for n in range(start, g.last_cluster + 1):
        value = fat_value(data, g, n)
        if value:
            conflicts.append(dict(cluster=n, value=value))
            if n == start or not skip or 0xff0 <= value <= 0xff7 or value == 1:
                return 'blocked', [], conflicts
            continue
        chosen.append(n)
        if len(chosen) == need:
            return ('gap' if conflicts else 'contiguous'), chosen, conflicts
    return 'insufficient', [], conflicts


def render(report):
    rows = []
    for e in report['entries']:
        digest = e.get('sha256', '')
        label = escape(repr(e['name'])[1:-1])
        output = (f'<a href="{e["output"]}">{label}</a>' if digest else label)
        blocked = ', '.join(str(x['cluster']) for x in e['conflicts'])
        details = ''
        audit = e.get('audit', {})
        if 'width' in audit:
            steps = ''.join(
                f"<li>Offset {step['offset']}, {step['tested']} free clusters tested, "
                f"matches {step['matches']}</li>" for step in audit['steps'])
            details = (f"<details><summary>Search</summary>{audit['width']} bytes per row, "
                       f"first counter {audit['initial']}<ul>{steps}</ul></details>")
        rows.append(f"<tr><td>{e['slot']}</td><td>{output}</td><td>{e['offset']}</td>"
                    f"<td>{e['size']}</td><td>{e['status']}{details}</td><td>{blocked or '-'}</td>"
                    f"<td>{', '.join(map(str, e['clusters'])) or '-'}</td>"
                    f"<td><code>{digest or '-'}</code></td></tr>")
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<title>FAT12 Trace | Deleted entries</title>
<style>body{{font:16px system-ui;color:#17314a;margin:4%}}h1,a{{color:#006c65}}
table{{border-collapse:collapse;width:100%}}summary{{cursor:pointer;color:#006c65}}th,td{{padding:12px;text-align:left;
border-bottom:1px solid #c8d6da}}th{{background:#edf5f5}}code{{overflow-wrap:anywhere}}
td:last-child{{max-width:17em}}small{{color:#49647b}}</style>
<h1>FAT12 Trace</h1><p>{len(rows)} deleted entries &middot; {report['mode']} mode
 &middot; {report['layout']['cluster_size']} bytes per cluster</p>
<p>Image SHA-256 <code>{report['image_sha256']}</code></p>
<p>Input digest unchanged after export. All files are unverified candidates.
A leading ? denotes a lost byte. Offsets are in bytes from volume start.</p>
<table><thead><tr><th>Slot</th><th>Short name</th><th>Entry offset</th>
<th>Bytes</th><th>Status</th><th>Excluded</th><th>Read clusters</th>
<th>Candidate SHA-256</th></tr></thead><tbody>{''.join(rows)}</tbody></table>
<p><a href="manifest.json">Full manifest with source byte ranges</a></p></html>"""


def scan(image, out, skip=False, *, record_mode=False):
    if skip and record_mode:
        raise ValueError("choose one recovery mode")
    data = read_image(image)
    g = layout(data)
    report = dict(image_sha256=sha(data), layout=asdict(g),
                  mode='records' if record_mode else ('skip' if skip else 'strict'), entries=[])
    out.mkdir(parents=True, exist_ok=False)
    budget = 2 * len(data)
    steps = 65536  # cap cumulative manifest size for repeated or overlapping records
    remaining = [128 * 1024 * 1024]  # maximum candidate bytes tested per image

    def block(n):
        offset = g.data_start + (n - 2) * g.cluster_size
        return data[offset:offset+g.cluster_size]

    for e in entries(data, g):
        if steps <= 0:
            status, clusters, conflicts = 'output_limit', [], []
        elif record_mode:
            status, clusters, conflicts, audit = records.recover(
                e['start'], e['size'], g.cluster_size, g.last_cluster, block,
                lambda n: fat_value(data, g, n), remaining)
            e['audit'] = audit
            steps -= len(audit['steps']) + len(conflicts) + 1
        else:
            status, clusters, conflicts = plan(data, g, e['start'], e['size'], skip)
            steps -= len(clusters) + len(conflicts)
        if clusters and e['size'] > budget:
            status, clusters = 'output_limit', []
        e.update(status=status, clusters=clusters, conflicts=conflicts, ranges=[])
        if clusters:
            budget -= e['size']
            payload = bytearray()
            for n in clusters:
                begin = g.data_start + (n - 2) * g.cluster_size
                length = min(e['size'] - len(payload), g.cluster_size)
                e['ranges'].append(dict(offset=begin, length=length))
                payload.extend(data[begin:begin+length])
            filename = f"slot-{e['slot']:04d}.bin"
            with (out / filename).open('xb') as target:
                target.write(payload)
            e.update(output=filename, sha256=sha(payload))
        report['entries'].append(e)
    report['image_sha256_after'] = sha(read_image(image))
    if report['image_sha256_after'] != report['image_sha256']:
        raise ValueError("image changed during scan; discard output")
    (out / 'manifest.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    (out / 'index.html').write_text(render(report), encoding='utf-8')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('output', type=Path, help='new directory')
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--records', action='store_true',
                       help='search both directions for uniquely matching numbered records')
    modes.add_argument('--skip-allocated', action='store_true',
                        help='try later free clusters across gaps, never a busy start')
    args = parser.parse_args()
    try:
        result = scan(args.image, args.output, args.skip_allocated, record_mode=args.records)
    except (ValueError, OSError) as error:
        parser.exit(1, f"Scan failed: {error}\n")
    for row in result['entries']:
        print(row['slot'], repr(row['name']), row['size'], row['status'], row['clusters'])
    print("Image SHA-256:", result['image_sha256'])
