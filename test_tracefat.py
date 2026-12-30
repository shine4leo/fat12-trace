import csv
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import experiment
from sample import build
import tracefat as tf


class Recovery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        build(self.base / 'case')
        self.image = self.base / 'case' / 'after.img'
        self.data = self.image.read_bytes()
        self.g = tf.layout(self.data)
        self.out = self.base / 'out'

    def test_geometry(self):
        self.assertEqual((self.g.root_start, self.g.data_start, self.g.last_cluster),
                         (9728, 16896, 2848))

    def test_odd_and_even(self):
        before = self.image.with_name('before.img').read_bytes()
        self.assertEqual([tf.fat_value(before, self.g, i) for i in (3, 4, 5, 6)],
                         [4, 5, 0xfff, 8])

    def test_deleted_only(self):
        entries = list(tf.entries(self.data, self.g))
        self.assertEqual(len(entries), 6)
        self.assertEqual(entries[2]['name'], '?PLIT.TXT')
        self.assertEqual(entries[2]['offset'], 0x2640)

    def test_attributes_and_end_marker(self):
        d = bytearray(self.data)
        for slot, attr in enumerate([0x0f, 0x10, 0x08]):
            d[9728 + 32*slot + 11] = attr
        d[9728 + 32*4] = 0
        self.assertEqual([e['slot'] for e in tf.entries(d, self.g)], [3])

    def test_conflicts(self):
        for skip in (True, False):
            self.assertEqual(tf.plan(self.data, self.g, 11, 350, skip)[0], 'blocked')
        self.assertEqual(tf.plan(self.data, self.g, 12, 840, False)[0], 'blocked')
        self.assertEqual(tf.plan(self.data, self.g, 12, 840, True)[:2], ('gap', [12, 14]))

    def test_range(self):
        for start, size in [(0, 1), (2848, 513), (2849, 1), (2, 0xffffffff)]:
            self.assertEqual(tf.plan(self.data, self.g, start, size, False)[0], 'out_of_range')
        self.assertEqual(tf.plan(self.data, self.g, 0, 0, True)[0], 'empty')

    def test_corrupt_volume(self):
        for pos in [510, 13, 16, 5120, 512]:
            d = bytearray(self.data)
            d[pos] = 0
            with self.assertRaises(ValueError):
                tf.layout(d)
        with self.assertRaises(ValueError):
            tf.layout(self.data[:-1])

    def test_offsets_and_hashes(self):
        rep = tf.scan(self.image, self.out, True)
        self.assertEqual(rep['image_sha256_after'], tf.sha(self.data))
        self.assertEqual(rep['entries'][1]['ranges'][-1], dict(offset=18432, length=173))
        for row in rep['entries']:
            if 'output' in row:
                b = b''.join(self.data[r['offset']:r['offset'] + r['length']] for r in row['ranges'])
                self.assertEqual(len(b), row['size'])
                self.assertEqual(b, (self.out / row['output']).read_bytes())
                self.assertEqual(tf.sha(b), row['sha256'])

    def test_no_overwrite(self):
        self.out.mkdir()
        with self.assertRaises(FileExistsError):
            tf.scan(self.image, self.out)

    def test_changed_source(self):
        with patch('tracefat.read_image', side_effect=[self.data, self.data[:-1]]):
            with self.assertRaisesRegex(ValueError, 'changed'):
                tf.scan(self.image, self.out)
        self.assertFalse((self.out / 'manifest.json').exists())

    def test_untrusted_filename(self):
        d = bytearray(self.data)
        d[9729:9736] = b'<b>../x'
        self.image.write_bytes(d)
        rep = tf.scan(self.image, self.out)
        self.assertEqual(rep['entries'][0]['output'], 'slot-0000.bin')
        self.assertNotIn('<b>', (self.out / 'index.html').read_text(encoding='utf-8'))

    def test_sample_results(self):
        result = experiment.evaluate(self.out)
        self.assertEqual(result['methods']['strict'], dict(exact=2, different=2, blocked=2))
        self.assertEqual(result['methods']['skip'], dict(exact=3, different=2, blocked=1))
        with (self.out / 'results.csv').open(encoding='utf-8') as f:
            rows = list(csv.DictReader(f))
        self.assertEqual([r['skip_first_diff'] for r in rows[2:4]], ['512', '512'])

    @unittest.skipUnless(shutil.which('fls') and shutil.which('icat'), 'requires The Sleuth Kit')
    def test_tsk_baseline(self):
        result = experiment.evaluate(self.out, True)
        self.assertEqual(result['methods']['tsk'], dict(exact=3, different=3, blocked=0))


if __name__ == '__main__':
    unittest.main()
