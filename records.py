"""Bounded reassembly of fixed-width ASCII records with a decimal sequence."""
from dataclasses import dataclass
import re

RADIUS = 32
MAX_PARTS = 64
MAX_CLUSTER = 4096
MAX_ROW = 128


@dataclass(frozen=True)
class Model:
    width: int
    start: int
    end: int
    initial: int
    rows: int
    # Literal byte, or None for a varying printable column.
    columns: tuple

    def matches(self, block, offset):
        """Check even partial records at either edge, without generating output bytes."""
        counter_width = self.end - self.start
        digits = b''
        for i, byte in enumerate(block):
            row, col = divmod(offset + i, self.width)
            if self.start <= col < self.end:
                if col == self.start or i == 0:
                    digits = str(self.initial + row).zfill(counter_width).encode('ascii')
                    if len(digits) != counter_width:
                        return False
                if byte != digits[col - self.start]:
                    return False
            elif self.columns[col] is None:
                if not 32 <= byte <= 126:
                    return False
            elif byte != self.columns[col]:
                return False
        return True

    def enough(self, offset, size):
        """Require at least two complete counters in every additional fragment."""
        first = (offset - self.start + self.width - 1) // self.width
        return (first + 1) * self.width + self.end <= offset + size


def infer(block):
    width = block.find(b'\n') + 1
    if not 5 <= width <= MAX_ROW or len(block) < 4 * width:
        return None
    count = len(block) // width
    rows = [block[i * width:(i + 1) * width] for i in range(count)]
    ending = b'\r\n' if rows[0].endswith(b'\r\n') else b'\n'
    for row in rows:
        if not row.endswith(ending) or any(not 32 <= b <= 126 for b in row[:-len(ending)]):
            return None
    fields = []
    for run in re.finditer(rb'[0-9]+', rows[0]):
        a, b = run.span()
        if b - a > 12:
            continue
        initial = int(run.group())
        if all(row[a:b].isdigit() and int(row[a:b]) == initial + i
               for i, row in enumerate(rows)):
            fields.append((a, b, initial))
    if len(fields) != 1:
        return None
    columns = tuple(col[0] if len(set(col)) == 1 else None for col in zip(*rows))
    model = Model(width, *fields[0], count, columns)
    return model if model.matches(block, 0) else None


def recover(start, size, unit, last, block, fat, remaining):
    """Return status, selected cluster IDs, exclusions and an audit trail."""
    audit = {'radius': RADIUS, 'steps': []}
    conflicts = []

    def stop(status, chain=None):
        return status, chain or [], conflicts, audit

    if not size:
        return stop('empty')
    count = (size + unit - 1) // unit
    if not 2 <= start <= last or count > last - 1:
        return stop('out_of_range')
    if fat(start):
        conflicts.append(dict(cluster=start, value=fat(start)))
        return stop('blocked')
    if count == 1:
        return stop('single_unverified', [start])
    if unit > MAX_CLUSTER or count > MAX_PARTS:
        return stop('unsupported_size')
    model = infer(block(start))
    if not model:
        return stop('unsupported_format')
    audit.update(width=model.width, initial=model.initial, training_rows=model.rows,
                 sequence_columns=[model.start, model.end])
    chain = [start]
    excluded = set()
    for part in range(1, count):
        offset = part * unit
        length = min(unit, size - offset)
        if not model.enough(offset, length):
            return stop('short_tail')
        low, high = max(2, chain[-1]-RADIUS), min(last, chain[-1]+RADIUS)
        step = dict(offset=offset, length=length, window=[low, high], tested=0, matches=[])
        audit['steps'].append(step)
        for n in range(low, high + 1):
            if n in chain:
                continue
            if fat(n):
                if n not in excluded:
                    conflicts.append(dict(cluster=n, value=fat(n)))
                    excluded.add(n)
                continue
            if remaining[0] < length:
                return stop('search_limit')
            remaining[0] -= length
            step['tested'] += 1
            if model.matches(block(n)[:length], offset):
                step['matches'].append(n)
        if not step['matches']:
            return stop('no_match')
        if len(step['matches']) > 1:
            return stop('ambiguous')
        chain.append(step['matches'][0])
    return stop('record_match', chain)
