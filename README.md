# FAT12 Trace

A small read-only FAT12 deleted-file inspector and a controlled comparison with
[The Sleuth Kit 4.15.0](https://github.com/sleuthkit/sleuthkit/releases/tag/sleuthkit-4.15.0).
It records the exact byte ranges behind each candidate. A 350-byte export from
the test volume illustrates why length alone is misleading: the old directory
entry describes REUSE.TXT, but the bytes now belong to NEW.TXT.

## What changed since [33040c6](https://github.com/shine4leo/fat12-trace/tree/33040c6)

The first implementation would take cluster 7 after 6 because it was free.
The lost file actually continued in cluster 8. [records.py](records.py)
infers a counter from the surviving first cluster, checks potential fragments
in both directions and preserves a [decision log](results/records.json).
[verify.py](verify.py) checks exported bytes against the source image without
running the recovery algorithm again. Both programs work without TSK.

## Run locally

Python 3.11 or newer, standard library only. Use new directory names on each run.

```sh
python3 -m unittest -v
python3 experiment.py demo
python3 tracefat.py demo/after.img review --records
python3 verify.py demo/after.img review
```

Open **review/index.html** locally. The JSON manifest records the raw entry,
source offsets, conflicts, selected clusters, candidate digest and both input
digests. Output files use slot numbers, never names from the image. A question
mark stands for the lost first byte of the short name. The scanner does not
load the answer key. Do not execute recovered files.

For a separate volume copy, run `python3 tracefat.py volume.img new-directory`.
Default strict mode requires adjacent free clusters. The optional
`--skip-allocated` mode tries later free clusters across a busy gap.
All modes refuse a busy start cluster. Free space alone cannot establish the
historical chain. If a run fails, discard that output directory.

## How record mode decides

1. For a multi-cluster file, learn the LF or CRLF row width from the first
   cluster. Require at least four complete printable ASCII rows of 5–128 bytes,
   one fixed-width decimal field increasing by one (up to 12 digits) and
   consistent delimiters. The model uses constant columns as literals and
   allows printable bytes in columns that varied during training.
2. At each fragment boundary, search within 32 clusters on either side of
   the previous choice. Exclude occupied and already selected clusters.
   Check all bytes at their logical row offsets, including partial rows.
   Require at least two complete sequence numbers per additional fragment.
3. Continue only on a unique local match. On a tie, missing match, short
   tail or unsupported format, withhold the entire multi-cluster export.
   The search is greedy, without backtracking. It handles at most 64 clusters
   per file and 4096 bytes per cluster, with a 128 MiB candidate budget per scan.
   Single-cluster candidates use the allocation check alone and are marked
   `single_unverified`.
4. Copy only bytes present in the image. The counter model never writes
   missing text. Expand **Search** in the HTML page to see matching clusters.
   The verifier checks the supplied image, root fields, allocation state,
   offsets, digests and actual bytes. It shares the FAT parser. It cannot
   authenticate a manifest, prove historical ownership or recover erased data.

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
python3 verify.py trial/after.img trial/records
python3 benchmark.py trial/bench --tsk
diff results/stress.csv trial/bench/stress.csv
fls -d trial/after.img
icat trial/before.img 5 > trial/original.bin
icat -r trial/after.img 5 > trial/candidate.bin
cmp trial/original.bin trial/candidate.bin
```

Both diffs should be empty. The final cmp deliberately shows a difference at
byte 513 (one-based), equivalent to offset 512 in results.csv (zero-based).
Without TSK only the external comparison test is skipped.

## Observations on six controlled cases

| Original | Original clusters | Strict | Skip allocated | Records | icat -r |
| --- | --- | --- | --- | --- | --- |
| NOTE.TXT | 2 | exact | exact | exact | exact |
| LEDGER.CSV | 3, 4, 5 | exact | exact | exact | exact |
| SPLIT.TXT | 6, 8 | different | different | exact | different |
| ERASE.TXT | 9, 10 | different | different | blocked | different |
| REUSE.TXT | 11 | blocked | blocked | blocked | different |
| BRIDGE.TXT | 12, 14 | blocked | exact | exact | exact |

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

## Stress test on a second format

[benchmark.py](benchmark.py) builds 100 one-file images with ten paired
seeds for each of ten conditions. The new log format has a six-digit counter,
changing measurements and different row widths. A binary control uses random
bytes. See [per-file comparisons](results/stress.csv) and
[per-condition counts](results/stress.json). TSK checks every original
before running recovery against the corresponding post-deletion image.

| Method | Exact | Different | No export |
| --- | ---: | ---: | ---: |
| Skip allocated | 30 | 70 | 0 |
| Records | 40 | 10 | 50 |
| TSK 4.15.0 | 30 | 70 | 0 |

Record mode gained 30 exact recoveries across forward gaps, backward gaps
and three-cluster turns. It lost 20 on short tails and binary files.
It withheld exports when two plausible tails survived. When only a
lookalike with different readings survived, it selected the wrong tail
in all ten trials. A unique local match is a hypothesis. Treat all outputs
as candidates. This balanced synthetic design cannot estimate prevalence
or expected performance on real disks.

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
