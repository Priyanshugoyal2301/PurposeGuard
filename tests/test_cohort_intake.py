"""Declared cohort review: self-authored inert declarations only; no execution or study evidence."""
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from io import BytesIO, StringIO, TextIOWrapper
from contextlib import redirect_stdout, redirect_stderr

from purposeguard import cohort_intake as intake


FLAGS = ('source_authenticated', 'license_verified', 'independence_verified',
         'reviewer_authenticated', 'execution_authorized', 'study_qualified')
C, V, U = 'conforms_on_observed_trace', 'violation', 'inconclusive'
CELLS = [('allow', 'complete', C), ('allow', 'partial', U),
         ('deny', 'complete', V), ('deny', 'partial', U)]


def digest(label):
    return sha256(label.encode('ascii')).hexdigest()


def group(n, *, holdout=True):
    prefix = f'group-{n}'
    row = dict(family=prefix, ancestry='lineage-' + prefix, artifact_sha256=digest('artifact-' + prefix))
    if holdout:
        row.update(provenance_receipt_sha256=digest('provenance-' + prefix),
                   license_receipt_sha256=digest('license-' + prefix), cases=[])
        for j, (auth, complete, verdict) in enumerate(CELLS):
            name = f'{prefix}-case-{j}'
            row['cases'].append(dict(case_id=name, workflow_sha256=digest('workflow'),
                contract_sha256=digest('contract'), oracle_sha256=digest('oracle-' + name),
                expected_authorization=auth, capture_completeness=complete, expected_verdict=verdict))
    return row


def declaration(scope='synthetic_rehearsal'):
    obj = dict(schema_version='1.0', cohort_id='inert-cohort', scope=scope,
               development=[group(0, holdout=False)], holdout=[group(1), group(2)])
    obj['holdout'][1]['cases'][3]['expected_verdict'] = V
    return obj


def raw(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode('utf-8')


def cli(args):
    binary, stderr = BytesIO(), StringIO()
    stdout = TextIOWrapper(binary, encoding="ascii", newline="\n")
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = intake.main(args)
    stdout.flush()
    return code, binary.getvalue().decode("ascii"), stderr.getvalue()


class CohortIntakeTests(unittest.TestCase):
    def setUp(self):
        self.obj = declaration()

    def invalid(self, obj):
        with self.assertRaises((ValueError, TypeError, KeyError)):
            intake._review(raw(obj))

    def expected(self, manifest, body):
        return dict(schema_version='1.0', status='declaration_valid_for_review_only', scope=manifest['scope'],
                    manifest_sha256=sha256(body).hexdigest(), development_groups=1, holdout_groups=2,
                    holdout_cases=8, cell_counts={'allow.complete':2,'allow.partial':2,'deny.complete':2,'deny.partial':2},
                    outcome_counts={C:2,V:3,U:3}, **dict.fromkeys(FLAGS, False))

    def test_both_scopes_exact_independent_counts_no_authority(self):
        for scope in ('synthetic_rehearsal', 'external_candidate'):
            obj = declaration(scope)
            body = raw(obj)
            self.assertEqual(intake._review(body), self.expected(obj, body))

    def test_raw_hash_changes_whitespace_and_order_preserve_counts(self):
        a = raw(self.obj)
        b = json.dumps(self.obj, indent=2).encode('utf-8') + b'\n'
        self.assertNotEqual(sha256(a).digest(), sha256(b).digest())
        for body in (a,b):
            self.assertEqual(intake._review(body), self.expected(self.obj, body))
        self.assertEqual(intake._review(a), intake._review(a))

    def test_closed_shapes_each_nesting_level_and_wrong_json_types(self):
        paths = [(), ('development',0), ('holdout',0), ('holdout',0,'cases',0)]
        for path in paths:
            for action in ('extra','missing','wrong-type'):
                obj = deepcopy(self.obj)
                node = obj
                for component in path:
                    node = node[component]
                if action == 'extra': node['unapproved-private-field'] = 'secret'
                elif action == 'missing': node.pop(next(iter(node)))
                else: node[next(iter(node))] = True
                with self.subTest(path=path,action=action): self.invalid(obj)
        for obj in (None,True,[],0,{},'private'):
            self.invalid(obj)

    def test_no_cross_group_lineage_artifact_or_family_reuse(self):
        for field in ('family','ancestry','artifact_sha256'):
            for source in ('development','holdout'):
                obj=deepcopy(self.obj)
                obj['holdout'][1][field]=obj[source][0][field]
                with self.subTest(field=field,source=source): self.invalid(obj)
        for field in ('case_id','oracle_sha256'):
            for group_i, case_i in ((0,1),(1,0)):
                obj=deepcopy(self.obj)
                obj['holdout'][group_i]['cases'][case_i][field]=obj['holdout'][0]['cases'][0][field]
                with self.subTest(field=field,group_i=group_i): self.invalid(obj)

    def test_all_four_cells_required_and_expected_verdict_mapping(self):
        for index,(auth,complete,verdict) in enumerate(CELLS):
            for wrong in set((C,V,U))-{verdict}:
                obj=deepcopy(self.obj); obj['holdout'][0]['cases'][index]['expected_verdict']=wrong
                if (auth,complete,wrong)==('deny','partial',V):
                    self.assertEqual(intake._review(raw(obj))['outcome_counts'],{C:2,V:4,U:2})
                else: self.invalid(obj)
            obj=deepcopy(self.obj); row=obj['holdout'][0]['cases'][index]; source=obj['holdout'][0]['cases'][(index+1)%4]
            for key in ('expected_authorization','capture_completeness','expected_verdict'): row[key]=source[key]
            self.invalid(obj)
        for field,bad in (('expected_authorization','maybe'),('capture_completeness','failed'),('expected_verdict','safe')):
            obj=deepcopy(self.obj); obj['holdout'][0]['cases'][0][field]=bad; self.invalid(obj)

    def test_bounds_list_count_slug_digest_and_raw_keys(self):
        for field,n in (('development',0),('development',65),('holdout',1),('holdout',65)):
            obj=deepcopy(self.obj); obj[field]=[group(i+100,holdout=field=='holdout') for i in range(n)]; self.invalid(obj)
        for n in (0,3,5):
            obj=deepcopy(self.obj); obj['holdout'][0]['cases']=(obj['holdout'][0]['cases']*2)[:n]; self.invalid(obj)
        for name in ('-start','end-','UPPER','x'*65,'a/b','',True):
            obj=deepcopy(self.obj); obj['cohort_id']=name; self.invalid(obj)
        for bad in ('a'*63,'a'*65,'A'*64,'z'*64,True):
            obj=deepcopy(self.obj); obj['holdout'][0]['cases'][0]['oracle_sha256']=bad; self.invalid(obj)
        for body in (b'\xff', b'NaN', b'{"x":Infinity}', b'{}'+b' '*262144,
                     raw(self.obj).replace(b'"cohort_id":',b'"cohort_id":"dup","cohort_id":',1),
                     raw(self.obj).replace(b'"case_id":',b'"case_id":"dup","case_id":',1)):
            with self.subTest(body=body[:50]),self.assertRaises((ValueError,TypeError)): intake._review(body)

    def test_exact_maximum_groups_and_manifest_byte_boundary(self):
        obj=declaration(); obj['development']=[group(i,holdout=False) for i in range(64)]
        obj['holdout']=[group(i) for i in range(64,128)]
        body=raw(obj)
        self.assertLess(len(body),262144)
        padded=body+b' '*(262144-len(body))
        info=intake._review(padded)
        self.assertEqual((info['development_groups'],info['holdout_groups'],info['holdout_cases']),(64,64,256))
        self.assertEqual(info['cell_counts'],dict.fromkeys(('allow.complete','allow.partial','deny.complete','deny.partial'),64))
        self.assertEqual(info['outcome_counts'],{C:64,V:64,U:128})
        with self.assertRaises(ValueError): intake._review(padded+b' ')

    def test_hardlink_rejected_when_supported(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'inert.json'; p.write_bytes(raw(self.obj)); alias=Path(tmp)/'alias.json'
            try: os.link(p, alias)
            except OSError: return
            for path in (p,alias): self.assertEqual(cli(['--manifest',str(path)]),(2,'','purposeguard: invalid cohort declaration\n'))

    def test_fixed_cli_success_invalid_redacted_nonregular_and_links(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/'private-manifest.json'; body=raw(self.obj); p.write_bytes(body)
            self.assertEqual(cli(['--manifest',str(p)]),(0,json.dumps(self.expected(self.obj,body),sort_keys=True,separators=(',',':'))+'\n',''))
            for args in ([], ['--manifest'], ['--private-path',str(p)], ['--manifest',str(p),str(p)], ['--manifest',temp], ['--help','--manifest',str(p)]):
                self.assertEqual(cli(args),(2,'','purposeguard: invalid cohort declaration\n'))
            p.write_bytes(b'{"private":"sensitive"}')
            self.assertEqual(cli(['--manifest',str(p)]),(2,'','purposeguard: invalid cohort declaration\n'))
            p.write_bytes(body)
            link=Path(temp)/'private-link.json'
            try: link.symlink_to(p)
            except OSError: return  # Windows may disallow creation; no link test claim there.
            self.assertEqual(cli(['--manifest',str(link)]),(2,'','purposeguard: invalid cohort declaration\n'))
            alias=Path(temp)/'private-dir-link'
            try: alias.symlink_to(Path(temp),target_is_directory=True)
            except OSError: pass
            else: self.assertEqual(cli(['--manifest',str(alias/p.name)]),(2,'','purposeguard: invalid cohort declaration\n'))

    def test_help_fixed_and_no_reads(self):
        with patch.object(intake,'_read',side_effect=AssertionError('no reads')) as read:
            code,out,err=cli(['--help'])
            self.assertEqual((code,out,err),(0,'usage: python -m purposeguard cohort-intake --manifest PATH\n',''))
            read.assert_not_called()

    def test_pinned_fixture_actual_entrypoint_and_no_reference_access(self):
        fixture = Path(__file__).resolve().parents[1]/'benchmark/cohort-intake-v1/rehearsal.json'
        body=fixture.read_bytes()
        canonical=body.replace(b'\r\n',b'\n')
        self.assertEqual(len(canonical),5140)
        self.assertEqual(sha256(canonical).hexdigest(),'332c7eb46940d3ea6c9d673b7ee64bf92f6f1e96bd87a31aff1f70f96487d8e4')
        obj=json.loads(body)
        proc=subprocess.run([sys.executable,'-B','-m','purposeguard.cohort_intake','--manifest',str(fixture)],capture_output=True,timeout=30)
        self.assertEqual((proc.returncode,proc.stderr),(0,b''))
        self.assertEqual(json.loads(proc.stdout),self.expected(obj,body))
        with patch.object(intake,'_read',wraps=intake._read) as reads, \
                patch('subprocess.Popen',side_effect=AssertionError('execution forbidden')), \
                patch('socket.socket',side_effect=AssertionError('network forbidden')):
            self.assertEqual(cli(['--manifest',str(fixture)])[0],0)
            self.assertEqual(reads.call_count,1)

    def test_actual_direct_cli_rehearsal(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/'inert.json'; body=raw(self.obj); p.write_bytes(body)
            cmd=[sys.executable,'-B','-m','purposeguard.cohort_intake','--manifest',str(p)]
            proc=subprocess.run(cmd,capture_output=True,timeout=30)
            self.assertEqual((proc.returncode,proc.stderr),(0,b'')); self.assertEqual(json.loads(proc.stdout),self.expected(self.obj,body))
            self.assertEqual(subprocess.run(cmd,capture_output=True,timeout=30).stdout,proc.stdout)
            self.assertEqual(list(Path(temp).iterdir()),[p])


if __name__=='__main__': unittest.main()
