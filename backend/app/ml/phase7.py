"""Local-only independent impact, duplicate and calibration evaluation."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from . import dataset, labeling, metrics, splitting

IMPACT = ('Availability', 'Confidentiality', 'Integrity')
FROZEN = 'a88932cd3adaf52358ec39eb287fa725e1d20719fa4a92289a141fadff09c733'
CATALOG = ((3, 0, 4), (3, 31, 2), (0, 0, 16))
MIN_CLASS = 10


def digest(value):
    return sha256(dataset.canonical(value).encode()).hexdigest()


def catalog(asset):
    if dataset.checksum(asset) != FROZEN:
        raise dataset.SourceError('frozen_model_checksum_mismatch')
    actual, predicted = [], []
    for row, counts in enumerate(CATALOG):
        for col, count in enumerate(counts):
            actual.extend([IMPACT[row]] * count)
            predicted.extend([IMPACT[col]] * count)
    return {'method': 'arithmetic verification of published matrix', 'model_sha256': FROZEN,
            'correct': sum(CATALOG[i][i] for i in range(3)),
            **metrics.measure_labels(IMPACT, actual, predicted)}


def key(row):
    return row['unit_id'], row['task']


def strict_reviews(packet, review_files, adjudication):
    if len(review_files) != 2:
        raise dataset.SourceError('exactly_two_review_files_required')
    expected = {key(row) for row in packet}
    if not expected or len(expected) != len(packet):
        raise dataset.SourceError('empty_or_duplicate_template')
    identities = []
    for source in review_files:
        rows = dataset.read_csv(source, labeling.REVIEW_FIELDS)
        if len(rows) != len(expected) or {key(row) for row in rows} != expected:
            raise dataset.SourceError('missing_duplicate_or_unexpected_case')
        completed = [row for row in rows if any(row[field] for field in labeling.REVIEW_FIELDS[7:])]
        reviewers = {row['reviewer_id'] for row in completed}
        if len(reviewers) > 1:
            raise dataset.SourceError('one_reviewer_per_packet')
        identities.extend(reviewers)
    if len(identities) != len(set(identities)):
        raise dataset.SourceError('reviewer_aliases_must_differ')
    index, decisions = labeling.import_reviews(packet, review_files)
    resolved = labeling.adjudications(adjudication, index, decisions)
    return list(labeling.reconcile(index, decisions, resolved)), labeling.agreement(decisions, minimum=1)


def prepare(args):
    records = dataset.load_records(args.prepared)
    pairs = labeling.pairs_from_csv(args.pairs, records)
    assignment, quality = splitting.split(records, pairs, args.seed, rehearsal=args.rehearsal)
    packet = list(labeling.make_packet(records, pairs, args.task, rehearsal=args.rehearsal))
    if not packet:
        raise dataset.SourceError('no_packet_cases')
    # Categories can reveal a tool's label. Evidence references are opaque pointers to curator dossiers.
    for row in packet:
        row['observation_category'] = ''
    args.output.mkdir(parents=True, exist_ok=False)
    for filename in ('template.csv', 'reviewer-a.csv', 'reviewer-b.csv'):
        dataset.write_csv(args.output / filename, labeling.REVIEW_FIELDS, packet)
    dataset.write_csv(args.output / 'adjudication.csv', labeling.DECISION_FIELDS, [])
    packet_members = {row[field] for row in packet for field in ('left', 'right') if row[field]}
    admitted = [row for row in records if row.source_type == ('synthetic' if args.rehearsal else 'approved')]
    components = splitting.components(admitted, pairs)
    freeze = {'selection': 'all eligible prepared records or explicit eligible pairs',
              'population': 'synthetic rehearsal' if args.rehearsal else 'approved independent review',
              'prepared_sha256': dataset.checksum(args.prepared / 'manifest.json'),
              'seed': args.seed, 'group_fields': splitting.GROUP_FIELDS, 'pair_grouping': 'connected components',
              'assignment': {row['unit_id']: assignment.get(row['left']) for row in packet},
              'groups': {row['unit_id']: components[row['left']] for row in packet},
              'quality': quality, 'class_counts_at_freeze': {}, 'exclusions': {'other_records': len(records) - len(packet_members)},
              'task': args.task, 'template_sha256': dataset.checksum(args.output / 'template.csv')}
    dataset.write_json(args.output / 'manifest.json', {'version': 1, 'digest': digest(freeze), **freeze})


def reviewed(args):
    manifest = json.loads((args.bundle / 'manifest.json').read_bytes())
    saved_digest = manifest.pop('digest')
    version = manifest.pop('version')
    source = args.bundle / 'template.csv'
    if version != 1 or digest(manifest) != saved_digest or dataset.checksum(source) != manifest['template_sha256']:
        raise dataset.SourceError('review_manifest_or_template_mismatch')
    packet = dataset.read_csv(source, labeling.REVIEW_FIELDS)
    rows, agreement = strict_reviews(packet, args.reviews, args.adjudication)
    scores = {item['unit_id']: item for item in rows if item['eligible_ground_truth']}
    labels = tuple(label for label in labeling.LABELS[manifest['task']] if label not in labeling.EXCLUDE)
    partition, groups = manifest['assignment'], manifest['groups']
    summary = {'manifest_digest': saved_digest, 'population': manifest['population'], 'units': len(rows),
               'review_status': dict(Counter(row['review_status'] for row in rows)),
               'excluded_labels': dict(Counter(row['ground_truth_label'] for row in rows
                                               if row['ground_truth_label'] in labeling.EXCLUDE)),
               'agreement': agreement, 'class_support': {},
               'evaluation': {'status': 'NOT MEASURED'}, 'calibration': {'status': 'INSUFFICIENT DATA'}}
    independent = manifest['population'] == 'approved independent review'
    if independent:
        summary['class_support'] = dict(Counter(item['ground_truth_label'] for item in scores.values()))
    if args.predictions and independent:
        forecast = json.loads(args.predictions.read_bytes(), object_pairs_hook=dataset.json_object)
        if set(forecast) != set(partition) or any(value not in labels and value is not None for value in forecast.values()):
            raise dataset.SourceError('predictions_must_cover_population_with_labels_or_null')
        held = [unit for unit, split in partition.items() if split == 'test']
        scored = [unit for unit in held if unit in scores and forecast[unit] is not None]
        actual = [scores[unit]['ground_truth_label'] for unit in scored]
        summary['evaluation'] = {'status': 'INSUFFICIENT DATA', 'population': len(forecast),
                                 'suggested': sum(value is not None for value in forecast.values()),
                                 'abstentions': sum(value is None for value in forecast.values()),
                                 'held_out_cases': len(held), 'evaluated': len(scored),
                                 'coverage': sum(value is not None for value in forecast.values()) / len(forecast)}
        if scored and set(actual) == set(labels):
            positive = 'Duplicate' if manifest['task'] == 'duplicate' else None
            grouped = [groups[unit] for unit in scored]
            baseline = {'duplicate': 'Different finding', 'priority': 'Medium'}.get(manifest['task'], labels[0])
            summary['evaluation'].update(status='MEASURED',
                model=metrics.measure_labels(labels, actual, [forecast[unit] for unit in scored], positive=positive,
                                             groups=grouped, bootstrap=1000, seed=manifest['seed']),
                baseline=metrics.measure_labels(labels, actual, [baseline] * len(scored), positive=positive),
                baseline_rule=f'Always predict {baseline}; frozen before holdout labels')
    if args.margins and independent and manifest['task'] == 'impact':
        summary['calibration'] = calibration(scores, partition, groups, json.loads(
            args.margins.read_bytes(), object_pairs_hook=dataset.json_object))
    summary['eligible_independent_labels'] = len(scores) if independent else 0
    return summary


def calibration(reviews, partition, groups, margins):
    from math import isfinite
    from sklearn.linear_model import LogisticRegression

    if set(margins) - set(partition) or any(
        not isinstance(row, list) or len(row) != 3 or
        any(type(number) not in (float, int) or not isfinite(number) for number in row)
        for row in margins.values()
    ):
        raise dataset.SourceError('invalid_calibration_scores')
    ids = {split: [unit for unit in reviews if partition[unit] == split and unit in margins]
           for split in ('validation', 'test')}
    if {groups[u] for u in ids['validation']} & {groups[u] for u in ids['test']}:
        raise dataset.SourceError('calibration_group_leakage')
    labels = {split: [reviews[unit]['ground_truth_label'] for unit in units] for split, units in ids.items()}
    support = {split: dict(Counter(values)) for split, values in labels.items()}
    result = {'status': 'INSUFFICIENT DATA', 'minimum_per_class_per_partition': MIN_CLASS, 'class_support': support}
    if any(counts.get(label, 0) < MIN_CLASS for counts in support.values() for label in IMPACT):
        return result
    estimator = LogisticRegression().fit([margins[unit] for unit in ids['validation']], labels['validation'])
    probabilities = estimator.predict_proba([margins[unit] for unit in ids['test']])
    bins = [[] for _ in range(10)]
    loss = 0
    for row, truth in zip(probabilities, labels['test']):
        best = max(range(len(row)), key=lambda i: row[i])
        bins[min(9, int(row[best] * 10))].append((float(row[best]), estimator.classes_[best] == truth))
        loss += sum((value - (label == truth)) ** 2 for label, value in zip(estimator.classes_, row))
    return {**result, 'status': 'MEASURED', 'multiclass_brier': float(loss / len(probabilities)),
            'reliability': [{'lower': i / 10, 'upper': (i + 1) / 10, 'count': len(values),
                             'mean_probability': sum(v[0] for v in values) / len(values) if values else None,
                             'empirical_accuracy': sum(v[1] for v in values) / len(values) if values else None}
                            for i, values in enumerate(bins)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    frozen = commands.add_parser('catalog')
    frozen.add_argument('--asset', type=Path, default=Path(__file__).with_name('assets') / 'cwe-impact-v1.json')
    packet = commands.add_parser('prepare')
    packet.add_argument('prepared', type=Path)
    packet.add_argument('output', type=Path)
    packet.add_argument('--task', choices=labeling.LABELS, default='impact')
    packet.add_argument('--pairs', type=Path)
    packet.add_argument('--seed', type=int, default=42)
    packet.add_argument('--rehearsal', action='store_true')
    review = commands.add_parser('dry-run')
    review.add_argument('bundle', type=Path)
    review.add_argument('reviews', nargs=2, type=Path)
    review.add_argument('--adjudication', type=Path)
    review.add_argument('--predictions', type=Path)
    review.add_argument('--margins', type=Path)
    args = parser.parse_args()
    if args.action == 'prepare':
        prepare(args)
    else:
        print(json.dumps(catalog(args.asset) if args.action == 'catalog' else reviewed(args), indent=2))


if __name__ == '__main__':
    main()
