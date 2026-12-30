import json
from pathlib import Path
import tempfile
import unittest

from benchmark import evaluate_stress
from records import infer, recover
from sample import build
from tracefat import scan, sha
from verify import verify


class Records(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        build(self.root / 'source')
        self.image = self.root / 'source/after.img'
        self.out = self.root / 'review'

    def test_blind_reassembly(self):
        isolated = self.root / 'isolated.img'
        isolated.write_bytes(self.image.read_bytes())
        result = scan(isolated, self.out, record_mode=True)
        self.assertEqual([e['status'] for e in result['entries']],
                         ['single_unverified', 'record_match', 'record_match',
                          'no_match', 'blocked', 'record_match'])
        item = result['entries'][2]
        self.assertEqual(item['clusters'], [6, 8])
        self.assertEqual(item['audit']['steps'][0]['tested'], 34)
        self.assertEqual(item['ranges'][1], dict(offset=19968, length=288))
        self.assertEqual(verify(isolated, self.out), 4)

    def test_duplicate_tail(self):
        d = bytearray(self.image.read_bytes())
        d[19456:19968] = d[19968:20480]
        self.image.write_bytes(d)
        item = scan(self.image, self.out, record_mode=True)['entries'][2]
        self.assertEqual(item['status'], 'ambiguous')
        self.assertEqual(item['audit']['steps'][0]['matches'], [7, 8])
        self.assertFalse((self.out / 'slot-0002.bin').exists())

    def test_allocated_copy_excluded(self):
        d = bytearray(self.image.read_bytes())
        d[21504:22016] = d[19968:20480]
        self.image.write_bytes(d)
        item = scan(self.image, self.out, record_mode=True)['entries'][2]
        self.assertEqual(item['clusters'], [6, 8])
        self.assertIn(11, [v['cluster'] for v in item['conflicts']])

    def test_counter_inference(self):
        seq = b''.join(f'X,{i:04d},ABC\n'.encode() for i in range(92, 200))
        model = infer(seq[:512])
        self.assertEqual(model.initial, 92)
        self.assertTrue(model.matches(seq[512:800], 512))
        self.assertFalse(model.matches(seq[512:800], 513))
        self.assertIsNone(infer(b''.join(f'{i:02d},{i:02d}\n'.encode() for i in range(10))))
        self.assertIsNone(infer(bytes(512)))

    def test_search_caps(self):
        d = self.image.read_bytes()
        def block(n):
            return d[(31+n)*512:(32+n)*512]
        for size, expected in [(800, 'search_limit'), (512*65, 'unsupported_size'),
                               (521, 'short_tail'), (512*3000, 'out_of_range')]:
            self.assertEqual(recover(6, size, 512, 2848, block, lambda n: 0, [0])[0], expected)

    def test_forged_export_and_digest(self):
        report = scan(self.image, self.out, record_mode=True)
        item = report['entries'][2]
        false = b'!' * item['size']
        (self.out / item['output']).write_bytes(false)
        item['sha256'] = sha(false)
        (self.out / 'manifest.json').write_text(json.dumps(report), encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'source bytes'):
            verify(self.image, self.out)

    def test_tampered_range(self):
        report = scan(self.image, self.out, record_mode=True)
        report['entries'][2]['ranges'][1]['offset'] -= 512
        (self.out / 'manifest.json').write_text(json.dumps(report), encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'range'):
            verify(self.image, self.out)

    def test_verified_bytes_can_be_historically_wrong(self):
        report = scan(self.image, self.out, skip=True)
        self.assertEqual(verify(self.image, self.out), 5)
        reference = json.loads((self.root / 'source/truth.json').read_text(encoding='utf-8'))
        self.assertNotEqual(report['entries'][2]['sha256'], reference['2']['sha256'])

    def test_extended_series(self):
        stats = evaluate_stress(self.out)
        self.assertEqual(stats['all']['records'], {'exact': 40, 'blocked': 50, 'different': 10})
        self.assertEqual(stats['substitute']['records'], {'different': 10})
        self.assertEqual(stats['ambiguous']['records'], {'blocked': 10})
        self.assertEqual(stats['backward']['records'], {'exact': 10})


if __name__ == '__main__':
    unittest.main()
