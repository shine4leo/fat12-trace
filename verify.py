"""Recheck candidate provenance against a separately supplied FAT12 image."""
import argparse
import json
from dataclasses import asdict
from pathlib import Path

from tracefat import entries, fat_value, layout, read_image, sha


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def verify(image, directory):
    """Read only fixed filenames, never a path supplied by a manifest entry."""
    source = read_image(image)
    geometry = layout(source)
    manifest = directory / 'manifest.json'
    require(not manifest.is_symlink(), 'linked manifest')
    report = json.loads(read_image(manifest))
    require(report['image_sha256'] == report['image_sha256_after'] == sha(source), 'image digest')
    require(report['layout'] == asdict(geometry), 'volume geometry')
    records = list(entries(source, geometry))
    require(len(records) == len(report['entries']), 'directory entry count')
    files = set()
    for original, item in zip(records, report['entries']):
        slot = original['slot']
        reason = f'slot {slot}'
        require(all(item[k] == v for k, v in original.items()), reason + ' directory fields')
        clusters = item['clusters']
        if not clusters:
            require(not item['ranges'] and 'output' not in item and 'sha256' not in item,
                    reason + ' unexpected export')
            continue
        name = f'slot-{slot:04d}.bin'
        path = directory / name
        require(item['output'] == name and not path.is_symlink(), reason + ' file name')
        files.add(name)
        unit = geometry.cluster_size
        count = (original['size'] + unit - 1) // unit
        require(count == len(clusters) == len(item['ranges']) == len(set(clusters)),
                reason + ' cluster count or duplicate')
        require(clusters[0] == original['start'], reason + ' wrong start')
        data = read_image(path)
        require(len(data) == original['size'] and sha(data) == item['sha256'], reason + ' export digest')
        for i, (n, record) in enumerate(zip(clusters, item['ranges'])):
            require(type(n) is int and 2 <= n <= geometry.last_cluster and
                    fat_value(source, geometry, n) == 0, reason + ' invalid or allocated cluster')
            offset = geometry.data_start + (n - 2) * unit
            chunk = data[i*unit:(i+1)*unit]
            require(record == dict(offset=offset, length=len(chunk)), reason + ' range')
            require(source[offset:offset+len(chunk)] == chunk, reason + ' source bytes')
    require({p.name for p in directory.glob('slot-*.bin')} == files, 'unlisted export')
    return len(files)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    try:
        count = verify(args.image, args.directory)
    except (OSError, ValueError, KeyError, TypeError, IndexError, RecursionError) as error:
        parser.exit(1, f"Verification failed: {error}\n")
    print(f"{count} exports match the recorded image ranges. Historical ownership remains unverified.")
