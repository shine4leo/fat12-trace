"""Run the controlled experiment. Only this evaluator reads the answer key."""
import argparse
import csv
import json
from pathlib import Path
import re
import subprocess

from sample import build
from tracefat import scan, sha


def run(tool, *args):
    return subprocess.run([tool, *map(str, args)], check=True, stdout=subprocess.PIPE).stdout


def compare(reference, candidate):
    if candidate is None:
        return 'blocked', None
    if sha(reference) == sha(candidate) and candidate == reference:
        return 'exact', None
    offset = next((i for i, pair in enumerate(zip(reference, candidate))
                   if pair[0] != pair[1]), min(len(reference), len(candidate)))
    return 'different', offset


def evaluate(root, tsk=False):
    build(root)
    before, after = root / 'before.img', root / 'after.img'
    digests = {p.name: sha(p.read_bytes()) for p in (before, after)}
    reports = {mode: scan(after, root / mode, mode == 'skip') for mode in ('strict', 'skip')}
    reports['records'] = scan(after, root / 'records', record_mode=True)
    methods = {key: {e['slot']: (root / key / e['output']).read_bytes()
                     for e in rep['entries'] if 'output' in e} for key, rep in reports.items()}
    if tsk:
        version = run('fls', '-V').decode().strip()
        deleted = run('fls', '-d', after).decode()
        original = run('fls', before).decode()
        ids = dict((name, num) for num, name in re.findall(r'^r/r \* (\d+):\s+(.+)$', deleted, re.M))
        (root / 'tsk.txt').write_text(version + '\n' + original + '\n' + deleted, encoding='utf-8')
        (root / 'tsk').mkdir()
        methods['tsk'] = {}
    answers = json.loads((root / 'truth.json').read_text(encoding='utf-8'))
    for report in reports.values():
        if [str(e['slot']) for e in report['entries']] != list(answers):
            raise ValueError("unexpected directory enumeration")
    rows = []
    for key, item in answers.items():
        slot = int(key)
        # Assemble reference bytes directly from the pre-deletion cluster map.
        raw = before.read_bytes()
        reference = b''.join(raw[(31+n)*512:(32+n)*512] for n in item['chain'])[:item['size']]
        if sha(reference) != item['sha256']:
            raise ValueError("pre-deletion reference differs from generator")
        if tsk:
            num = ids['_' + item['name'][1:]]
            if run('icat', before, num) != reference:
                raise ValueError("icat disagrees with pre-deletion reference")
            result = run('icat', '-r', after, num)
            (root / 'tsk' / f'slot-{slot:04d}.bin').write_bytes(result)
            methods['tsk'][slot] = result
        row = dict(slot=slot, original=item['name'], size=item['size'],
                   reference_sha256=item['sha256'])
        for mode, exported in methods.items():
            payload = exported.get(slot)
            status, first = compare(reference, payload)
            row.update({mode: status, mode + '_first_diff': first,
                        mode + '_bytes': None if payload is None else len(payload),
                        mode + '_sha256': sha(payload) if payload is not None else None})
        rows.append(row)
    if any(sha(p.read_bytes()) != digests[p.name] for p in (before, after)):
        raise ValueError("input changed")
    with (root / 'results.csv').open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
    summary = {'images': digests, 'methods': {}}
    for mode in methods:
        counts = {s: sum(r[mode] == s for r in rows) for s in ('exact', 'different', 'blocked')}
        summary['methods'][mode] = counts
    if tsk:
        summary['baseline'] = version
    (root / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    return summary


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path, help="new directory for samples and results")
    parser.add_argument('--tsk', action='store_true', help="also run fls and icat on PATH")
    args = parser.parse_args()
    print(json.dumps(evaluate(args.output, args.tsk), indent=2))
