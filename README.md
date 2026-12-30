# FAT12 Trace

A small read-only FAT12 deleted-file inspector and a controlled comparison with
[The Sleuth Kit 4.15.0](https://github.com/sleuthkit/sleuthkit/releases/tag/sleuthkit-4.15.0).
It records the exact byte ranges behind each candidate. A 350-byte export from
the test volume illustrates why length alone is misleading: the old directory
entry describes REUSE.TXT, but the bytes now belong to NEW.TXT.

## Run locally

Python 3.11 or newer, standard library only. Use new directory names on each run.

```sh
python3 -m unittest -v
python3 experiment.py demo
python3 tracefat.py demo/after.img review --skip-allocated
```

Open **review/index.html** locally. The JSON manifest records the raw entry,
source offsets, conflicts, selected clusters, candidate digest and both input
digests. Output files use slot numbers, never names from the image. A question
mark stands for the lost first byte of the short name. The scanner does not
load the answer key. Do not execute recovered files.

For a separate volume copy, run `python3 tracefat.py volume.img new-directory`.
Default strict mode requires adjacent free clusters. The optional
`--skip-allocated` mode tries later free clusters across a busy gap.
Both modes refuse a busy start cluster. Neither mode can verify a historical
chain from free space alone. If a run fails, discard that output directory.

## Reproduce the baseline

Install the external tools `fls` and `icat` on PATH. To reproduce the tested
macOS arm64 build with a C/C++ toolchain, use a separate working directory:

```sh
curl -fL -o tsk.tar.gz https://github.com/sleuthkit/sleuthkit/releases/download/sleuthkit-4.15.0/sleuthkit-4.15.0.tar.gz
echo '3a8c1e7d18a9b81f3e5e8aa78313974aceaafc6e051d636bc92cd7168286eca9  tsk.tar.gz' | shasum -a 256 -c -
# Continue only after a successful checksum.
tar xzf tsk.tar.gz
(cd sleuthkit-4.15.0 && ./configure --disable-java --disable-shared --disable-cppunit --without-afflib --without-libewf --without-libvmdk --without-libvhdi --without-libvslvm && make -j4)
export PATH="$PWD/sleuthkit-4.15.0/tools/fstools:$PATH"
fls -V
```

From this repository in the same shell:

```sh
python3 experiment.py trial --tsk
python3 -m unittest -v
diff results/results.csv trial/results.csv
fls -d trial/after.img
icat trial/before.img 5 > trial/original.bin
icat -r trial/after.img 5 > trial/candidate.bin
cmp trial/original.bin trial/candidate.bin
```

An empty diff is expected. The final cmp deliberately shows a difference at
byte 513 (one-based), equivalent to offset 512 in results.csv (zero-based).
Without TSK only the external comparison test is skipped.

## Observations on six controlled cases

| Original | Original clusters | Strict | Skip allocated | icat -r |
| --- | --- | --- | --- | --- |
| NOTE.TXT | 2 | exact | exact | exact |
| LEDGER.CSV | 3, 4, 5 | exact | exact | exact |
| SPLIT.TXT | 6, 8 | different | different | different |
| ERASE.TXT | 9, 10 | different | different | different |
| REUSE.TXT | 11 | blocked | blocked | different |
| BRIDGE.TXT | 12, 14 | blocked | exact | exact |

The gap at cluster 7 is free, so there is no allocation cue to skip it.
Cluster 10 was zeroed. Cluster 11 belongs to NEW.TXT and cluster 13 to
ACTIVE.TXT. Skipping 13 happens to recover BRIDGE.TXT. These are designed
cases, not estimates of real-world performance. The baseline exported all six
expected lengths. Three outputs matched the original bytes.

- [Results](results/results.csv) include SHA-256, length and first differing offset.
- [Baseline listing](results/tsk.txt), [ground truth](results/truth.json),
  [strict manifest](results/strict.json) and [skip manifest](results/skip.json)
  capture the run. Rebuild binary outputs locally with the commands above.
- [sample.py](sample.py) writes the before and after volumes directly from a
  fixed layout, simulating deletion and reuse. No disk devices are involved.
- [tracefat.py](tracefat.py) parses the BPB, packed 12-bit entries and short
  directory records. It rechecks the image digest after candidate export.
- [experiment.py](experiment.py) compares outputs with pre-deletion bytes and
  checks the original files independently with icat when TSK is enabled.

## Scope and sources

Unpartitioned raw FAT12 volume copies up to 64 MiB, up to 4096 root entries,
root-level ASCII 8.3 regular files only. No recursion, long-name reconstruction,
device acquisition or general fragmentation solver. Export has byte and manifest
limits. Comparing two input hashes does not establish a chain of custody.
Use synthetic or authorized offline copies only.

The Python implementation is separate from TSK. No TSK source or binaries are
included. The external tools retain their [upstream licenses](https://github.com/sleuthkit/sleuthkit/tree/sleuthkit-4.15.0/licenses).
See also [FAT layout and directory operations](https://elm-chan.org/docs/fat_e.html),
[Brian Carrier on FAT recovery](https://sleuthkit.org/informer/sleuthkit-informer-14.html)
and the [icat manual](https://www.sleuthkit.org/sleuthkit/man/icat.html).
