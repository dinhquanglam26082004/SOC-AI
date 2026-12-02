"""Synthetic STIX fixtures: deterministic parser, exact retrieval and context budget."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from rag.mitre_context import build_index, extract_mitre_ids, lookup, pack_context


def obj(kind, name, external_id, **kw):
    return dict(type=kind, id=kind+'--'+name, name=name,
                external_references=[{'source_name':'mitre-attack','external_id':external_id}], **kw)


def fixture():
    t = obj('attack-pattern','login','T1110.001',description='Password guessing behavior',x_mitre_platforms=['Linux','Windows'])
    parent = obj('attack-pattern','parent','T1110',description='Brute force behavior')
    other = obj('attack-pattern','account','T1078',description='Account use')
    dc = obj('x-mitre-data-component','Authentication','DC0002')
    linux = obj('x-mitre-analytic','linux','AN0001',description='Repeated SSH failures and subsequent successful login from the same source.',x_mitre_platforms=['Linux'],x_mitre_log_source_references=[{'x_mitre_data_component_ref':dc['id'],'name':'syslog','channel':'sshd'}])
    windows = obj('x-mitre-analytic','windows','AN0002',description='Repeated Windows logon failures.',x_mitre_platforms=['Windows'])
    revoked = obj('x-mitre-analytic','revoked','AN0003',description='Revoked analytic',revoked=True,x_mitre_platforms=['Linux'])
    det = obj('x-mitre-detection-strategy','strategy','DET0001',x_mitre_analytic_refs=[linux['id'],windows['id'],revoked['id']])
    rel = dict(type='relationship',id='relationship--1',relationship_type='detects',source_ref=det['id'],target_ref=t['id'])
    return build_index({'objects':[t,parent,other,dc,linux,windows,revoked,det,rel]},version='18.0',sha256='fixture',source='synthetic')


def alert(ids):
    return {'mitre':{'id':ids},'rule':{'description':'SSH failures','mitre':{'id':ids}},'agent':{'os':{'name':'Ubuntu'}}}


class TestMitre(unittest.TestCase):
    def test_join_and_platform(self):
        result = lookup(alert(['T1110.001']),fixture())
        self.assertEqual(result['status'],'ok')
        ds=result['techniques'][0]['detections']
        self.assertEqual([d['analytic'] for d in ds],['AN0001'])
        self.assertEqual(ds[0]['logs'][0]['component_id'],'DC0002')
        self.assertEqual(ds[0]['strategy'],'DET0001')
    def test_multiple_ids(self):
        a=alert([' t1110.001 ','T1078','T1110.001','invalid'])
        self.assertEqual(extract_mitre_ids(a),['T1110.001','T1078'])
        self.assertEqual(len(lookup(a,fixture())['techniques']),2)
    def test_raw_and_string(self):
        self.assertEqual(extract_mitre_ids({'raw_event':{'rule':{'mitre':{'id':'T1014'}}}}),['T1014'])
    def test_no_id(self):
        self.assertEqual(lookup({})['status'],'no_ids')
    def test_missing_and_parent(self):
        r=lookup(alert(['T1110.999','T9999']),fixture())
        self.assertEqual(r['status'],'partial')
        self.assertEqual(r['missing_ids'],['T1110.999','T9999'])
        self.assertEqual(r['techniques'][0]['match'],'parent_reference')
        self.assertEqual(r['techniques'][0]['id'],'T1110')
    def test_missing_index(self):
        with tempfile.TemporaryDirectory() as d, patch.dict('os.environ',{'SOC_AI_MITRE_INDEX':str(Path(d)/'missing.json')}):
            self.assertEqual(lookup(alert(['T1110.001']))['status'],'unavailable')
    def test_unknown_os(self):
        a=alert(['T1110.001']); a['agent']={}
        r=lookup(a,fixture())
        self.assertEqual(r['platform'],'unknown')
        self.assertEqual(len(r['techniques'][0]['detections']),2)
    def test_pack_budget(self):
        r=lookup(alert(['T1110.001','T1078']),fixture())
        for budget in (0,100,250,500,800,1200):
            p=pack_context(r,budget)
            if p is not None:
                self.assertLessEqual(len(json.dumps(p,ensure_ascii=False,separators=(',',':')).encode()),budget)
                self.assertEqual(p['trust'],'reference_only')
        p=pack_context(r,1200)
        self.assertEqual(len(p['techniques']),2)
        self.assertEqual(p['techniques'][0]['detections'][0]['analytic'],'AN0001')
    def test_old_bundle_rejected(self):
        with self.assertRaises(ValueError):
            build_index({'objects':[]},version='18.0',sha256='',source='')


if __name__=='__main__':
    unittest.main()
