"""Run frozen Python packages in a private mount namespace, preserving file identities.

Shared workspace files are never replaced. Only the child sees read-only source
mounts; experiment results remain writable. This is not a source-check bypass.
"""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile

WORKSPACE = Path('/mnt/kt2')


def build(source_manifest, destination):
    from harness_learning_v1.artifacts import read_checked, reference, verify_reference, write_once
    destination = Path(destination).resolve()
    declaration = destination/'snapshot.json'
    if declaration.exists():
        saved = read_checked(reference(declaration))
        if saved['source_manifest_ref'] != reference(source_manifest):
            raise ValueError('This snapshot belongs to another frozen source version')
        for row in saved['files']:
            verify_reference(row['snapshot_ref'])
        return destination
    destination.mkdir(parents=True, exist_ok=False)
    manifest_ref = reference(source_manifest)
    manifest = read_checked(manifest_ref)
    roots = {'harness_learning_v1': WORKSPACE/'local-knowledge/harness_learning_v1',
             'verify': WORKSPACE/'verify'}
    rows = []
    for row in manifest['files']:
        original = Path(row['original_ref']['path'])
        for name, root in roots.items():
            if not original.is_relative_to(root):
                continue
            source = verify_reference(row['snapshot_ref'])
            if row['snapshot_ref']['sha256'] != row['original_ref']['sha256']:
                raise ValueError('Frozen code differs from its declared original hash')
            target = destination/name/original.relative_to(root)
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('xb') as stream:
                stream.write(source.read_bytes())
            rows.append({'original_ref': row['original_ref'], 'snapshot_ref': reference(target),
                         'role': 'original_frozen_source'})
            break
    # The evaluator/Harness remain exactly the earlier version. Only experimental
    # orchestration/reporting gets the explicit resumption and receipt-audit fixes.
    for source in sorted((WORKSPACE/'verify/experiments').glob('*.py')):
        target = destination/'verify/experiments'/source.name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.read_bytes())
        rows = [row for row in rows if Path(row['snapshot_ref']['path']) != target]
        rows.append({'original_ref': reference(source), 'snapshot_ref': reference(target),
                     'role': 'declared_experiment_orchestration_update'})
    (destination/'verify/experiments/results').mkdir(parents=True, exist_ok=True)
    write_once(declaration, {'schema': 'private-source-mount-snapshot-1', 'source_manifest_ref': manifest_ref,
        'files': rows, 'unchanged_model_and_harness_bytes': True,
        'workspace_sources_replaced': False, 'results_writable': True})
    return destination


def isolated(source_manifest, destination, arguments):
    destination = build(source_manifest, destination)
    if arguments and arguments[0] == '--':
        arguments = arguments[1:]
    if not arguments or arguments[0] not in ('prepare', 'run', 'report', 'ack-recheck'):
        raise ValueError('An isolated command must be prepare, run, report or ack-recheck')
    argv = ['unshare', '--mount', '--propagation', 'private', sys.executable, str(Path(__file__)),
            '_exec', str(destination), *arguments]
    return subprocess.call(argv)


def execute(destination, arguments):
    destination = Path(destination)
    live_results = WORKSPACE/'verify/experiments/results'
    temporary = Path(tempfile.mkdtemp(prefix='kt2-frozen-mount-'))
    preserved = temporary/'results';preserved.mkdir()
    try:
        subprocess.run(['mount', '--bind', str(live_results), str(preserved)], check=True)
        for source, target in ((destination/'harness_learning_v1', WORKSPACE/'local-knowledge/harness_learning_v1'),
                               (destination/'verify', WORKSPACE/'verify')):
            subprocess.run(['mount', '--bind', str(source), str(target)], check=True)
            subprocess.run(['mount', '-o', 'remount,bind,ro', str(target)], check=True)
        subprocess.run(['mount', '--bind', str(preserved), str(live_results)], check=True)
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
        code = subprocess.call([sys.executable, str(WORKSPACE/'verify/experiments/run.py'), *arguments], env=env)
    finally:
        # Never use recursive directory cleanup on a bind-mount alias. Even an
        # interrupted child cannot cause cleanup to traverse live experiment data.
        subprocess.run(['umount', '-l', str(preserved)], check=False, capture_output=True)
        try:
            preserved.rmdir();temporary.rmdir()
        except OSError:
            pass
    return code


if __name__ == '__main__':
    if len(sys.argv) < 4 or sys.argv[1] != '_exec':
        raise SystemExit('Use experiments/run.py isolate')
    raise SystemExit(execute(sys.argv[2], sys.argv[3:]))
