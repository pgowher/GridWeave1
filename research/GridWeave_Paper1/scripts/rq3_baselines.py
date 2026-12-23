#!/usr/bin/env python3
"""Selection baselines for RQ3, computed from a complete mutant-by-unit matrix.

Each of the study's 16 GraphSpec/RelationalSpec mutants assesses all 638 saved
units once (10,208 evaluations) under the study's four-field scoring. Selection
strategies are then compared on random 40-call subsets of that matrix. This is
a post hoc analysis, separate from the study's recorded 9,600 observations.

Usage: python3 rq3_baselines.py ARTIFACT_ROOT --output results.json
ARTIFACT_ROOT contains GridWeave/ and research/GridWeave_Paper1/.
"""
import argparse, collections, hashlib, json, random, sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('artifact', type=Path)
parser.add_argument('--output', type=Path, required=True)
parser.add_argument('--draws', type=int, default=10000)
parser.add_argument('--workers', type=int, default=6)
args = parser.parse_args()
ROOT = args.artifact.resolve()
LAB = ROOT / 'research/GridWeave_Paper1'
REF = ROOT / 'GridWeave/datasets/reference'
EXT = LAB / 'extension/corpus_v0_2'
FIX = LAB / 'runs/paper1-study-v1/independent_fixtures'
SEED = 'rq3-baselines-1'
sys.path.insert(0, str(LAB))
from paper1.adjudication import FIELDS, expected_labels
from paper1.utility import FAULTS, compile_assessor
from paper1.wire import load_public, read


def assess_all(mutant):
    """Return the units on which one mutant differs in any scored field."""
    fn, _ = compile_assessor(*mutant)
    exposed = {}
    for dataset in (REF, EXT, FIX):
        labels = expected_labels(dataset)
        for uid, *inputs in load_public(dataset / 'public'):
            actual = fn(*inputs)
            exposed[uid] = any(actual[f] != labels[uid]['truth'][f] for f in FIELDS)
    return '/'.join(mutant), exposed


def main():
    mutants = [(a, f) for a in ('graph', 'sql') for f in FAULTS]
    with ProcessPoolExecutor(args.workers) as pool:
        matrix = dict(pool.map(assess_all, mutants))
    found = {u: frozenset(m for m in matrix if matrix[m][u]) for u in matrix['graph/roots_only']}
    pairs = [(ds, p) for ds in (REF, EXT) for p in read(ds / 'sealed/pairs.json')]
    ops = sorted({p['operation'] for _, p in pairs})
    exposure = {}
    for m in matrix:
        count = collections.Counter()
        for _, p in pairs:
            count['CONTROL'] += matrix[m][p['unit_ids'][0]]
            count[p['operation']] += matrix[m][p['unit_ids'][1]]
        exposure[m] = {k: v for k, v in count.items() if v}

    distinct = {}
    for ds, p in pairs:
        case = ds / 'public/cases' / p['unit_ids'][0]
        key = hashlib.sha256((case / 'observer-projection.json').read_bytes()
                             + (case / 'receipt-stream.json').read_bytes()).hexdigest()
        distinct.setdefault(key, p['unit_ids'][0])
    controls = list(distinct.values())
    ids = [p['unit_ids'] for _, p in pairs]
    by_op = {o: [p['unit_ids'] for _, p in pairs if p['operation'] == o] for o in ops}
    challenges = [c for _, c in ids]
    catalogue = read(FIX / 'sealed/fixture-catalogue.json')['cases']
    ordinary = [c['unit_id'] for c in catalogue if c['track'] == 'ordinary_positive']
    boundary = [c['unit_id'] for c in catalogue if c['track'] != 'ordinary_positive']
    pick = random.Random(SEED).sample
    strategies = {
        'pairs_by_operation': lambda: [u for o in ops for p in pick(by_op[o], 2) for u in p],
        'challenges_by_operation': lambda: [p[1] for o in ops for p in pick(by_op[o], 4)],
        'pairs_operation_blind': lambda: [u for p in pick(ids, 20) for u in p],
        'challenges_operation_blind': lambda: pick(challenges, 40),
        'any_units_operation_blind': lambda: pick([u for p in ids for u in p], 40),
        'unpaired_challenges_and_controls': lambda: [p[1] for o in ops for p in pick(by_op[o], 2)] + pick(controls, 20),
        'distinct_controls': lambda: pick(controls, 40),
        'ordinary_positives': lambda: pick(ordinary, 40),
    }
    detect = lambda units: frozenset().union(*(found[u] for u in units))
    results = {}
    for name, draw in strategies.items():
        sizes, replica = [], 0
        for _ in range(args.draws):
            hit = detect(draw())
            sizes.append(len(hit))
            replica += 'graph/replica_collapse' in hit
        results[name] = dict(mean=sum(sizes) / args.draws, minimum=min(sizes), maximum=max(sizes),
                             all_16=sum(n == 16 for n in sizes) / args.draws, replica_collapse=replica / args.draws)
        print(f"{name:34s} mean {results[name]['mean']:.2f}  range {min(sizes)}-{max(sizes)}  all16 {results[name]['all_16']:.3f}")
    report = dict(seed=SEED, draws=args.draws, calls_per_subset=40, mutants=len(matrix),
                  mutant_evaluations=sum(map(len, matrix.values())), distinct_controls=len(controls),
                  strategies=results, exposure_by_operation=exposure,
                  boundary_fixtures=dict(units=len(boundary), detected=sorted(detect(boundary))))
    print('evaluations', report['mutant_evaluations'], '| boundary fixtures', len(boundary), 'units detect', len(detect(boundary)))
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
