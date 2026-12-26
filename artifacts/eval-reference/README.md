# Frozen evaluation reference answers

These JSON files are the private grading reference answers for the committed P4 evaluation batches.
They were stored outside the repository while the batches ran, read only by the offline scorer at
scoring time. Each set was copied verbatim into this repository **only after** the corresponding
batch manifests were written and frozen:

| Directory | Batch manifests (`gitSha`) | Protocol |
|---|---|---|
| `ground-truth-v1/` | `p4-golden-full`, `p4-golden-p7-off` (`2c0795dc5fcbfc6371f05c0d773bf548b7180de4`) | v1 pre-taxonomy protocol, 3 repeats/case |
| `ground-truth/` | `p4-golden-v2-full`, `p4-golden-v2-p7-off` (`5f0ac2229f99628d020287ec0452ce0fa2428967`) | v2 public 16-code `causeCode` taxonomy, 5 repeats/case |

Run-time evaluation still reads answers only from the external private directory passed via
`--ground-truth-dir`; the scorer rejects directories inside the repository. The answer files never
entered prompts, child environments, runtime configs, traces, or results. The sha256 digests of the
external originals were verified unchanged before and after the batches, and the files here are
byte-identical to those originals:

| File | sha256 |
|---|---|
| `ground-truth/case-01.json` | `647ed4521dbf1765e252c00c946212a6b01836eb513159586c30eac658008178` |
| `ground-truth/case-02.json` | `ddb1ff75564ca5d4b1314891d4e0339374f96d7322a80b3200666ef1dd32dff2` |
| `ground-truth/case-big.json` | `8b724977114a2d877c4c685afbcc1b012ec46a15074cd714302c204f753a8209` |
| `ground-truth-v1/case-01.json` | `3f529783fa8a9b71124efb371fb3d9c5aaed30c342059362558a2ec39485a5cf` |
| `ground-truth-v1/case-02.json` | `783963fd238320d3bcf831e390b54f725a14368970e98e93d44b790a459ca81c` |
| `ground-truth-v1/case-big.json` | `4703f586a1a3aa92db02ae64af8fd58933cac9aaa42cb879d547a030de5e1eb0` |

For v2, the 16 allowed `causeCode` strings were published in the task-layer system prompt before
the batch (`tools/incident-agent/src/context/cause-taxonomy.ts`); each file's
`acceptableCauseCodes` subset was fixed before the batch and recorded under
`grading.taxonomyProtocol` / `preRegisteredV2BeforeBatch`.

## Offline recomputation after cloning

```bash
python tools/eval/recompute_published.py p4-golden-v2-full \
  --reference-dir artifacts/eval-reference/ground-truth
python tools/eval/recompute_published.py p4-golden-v2-p7-off \
  --reference-dir artifacts/eval-reference/ground-truth
python tools/eval/summarize_results.py artifacts/results/p4-golden-v2-full/results.jsonl

# v1 (report snapshots under artifacts/reports/p4-golden-* were extracted offline from the local
# run archives without rerunning the model, and verified against the committed v1 results.jsonl)
python tools/eval/recompute_published.py p4-golden-full \
  --reference-dir artifacts/eval-reference/ground-truth-v1
python tools/eval/recompute_published.py p4-golden-p7-off \
  --reference-dir artifacts/eval-reference/ground-truth-v1
```

`recompute_published.py` verifies every trace sha256, contamination flag, and usage total against
`results.jsonl`, then recomputes `top1Hit`/`top3Hit`/`evidenceVerifiedRate` from the public
`artifacts/reports/<experimentId>/<runId>.json` report plus the original fixtures and the frozen
reference JSON. Any mismatch exits non-zero. It also prints the non-contract

`top1ModuleMatch` diagnostic.
