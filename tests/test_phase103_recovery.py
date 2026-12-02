"""Policy regressions; run in the SOC-AI repository against patched Investigator."""
import unittest
from agents.investigation_investigator import initial_read_tools

REGISTRY = {'kernel': {'source':'rootcheck'}, 'auth':{'source':'auth'}, 'dns':{'source':'zeek.dns'},
            'search_knowledge':{'source':'knowledge'}, 'get_alert':{'source':'event_store'},
            'get_event_details':{'source':'evidence_store'}}
SOURCES = dict.fromkeys(['rootcheck','auth','zeek.dns','event_store','evidence_store','knowledge'],'observed')
OFFERED = {k:{'use':k} for k in REGISTRY}
TASK = {'id':'T1','candidate_sources':['rootcheck']}
TRIGGER = [{'evidence_type':'trigger','evidence_id':'E0'}]

def check(evidence=TRIGGER,batches=(),remaining=12,task=TASK,offered=OFFERED,sources=SOURCES):
    return initial_read_tools(task,offered,REGISTRY,sources,evidence,batches,remaining)

def batch(tool,status):
    return {'actions':[{'tool':tool,'status':status}]}

class RecoveryPolicy(unittest.TestCase):
    def test_trigger_only_requires_factual_reads_without_mapping(self):
        self.assertEqual(set(check()),{'kernel','auth','dns'})
    def test_guidance_not_independent_evidence(self):
        self.assertTrue(check(evidence=TRIGGER+[{'evidence_type':'guidance'}]))
    def test_reuse_incident_facts_without_forced_read(self):
        self.assertEqual(check(evidence=TRIGGER+[{'evidence_type':'observed'}]),{})
    def test_aggregate_available(self):
        self.assertEqual(check(evidence=TRIGGER+[{'evidence_type':'aggregate'}]),{})
    def test_valid_empty_query_resolves_acquisition_not_verdict(self):
        self.assertEqual(check(batches=[batch('kernel','empty')]),{})
    def test_failed_or_blocked_read_does_not_satisfy(self):
        for status in ('blocked','error','unavailable'):
            self.assertTrue(check(batches=[batch('kernel',status)]))
    def test_knowledge_does_not_satisfy(self):
        self.assertTrue(check(batches=[batch('search_knowledge','ok')]))
    def test_prior_empty_read_is_coverage_not_a_planner_routing_gate(self):
        self.assertEqual(check(batches=[batch('dns','empty')]), {})
    def test_no_tool_budget(self):
        self.assertEqual(check(remaining=0),{})
    def test_no_telemetry_grant(self):
        self.assertEqual(check(offered={'search_knowledge':{}}),{})
    def test_no_observed_source(self):
        self.assertEqual(check(sources={}),{})
    def test_new_task_can_reuse_prior_successful_candidate_read(self):
        self.assertEqual(check(task={'id':'T2','candidate_sources':['rootcheck']},batches=[batch('kernel','truncated')]),{})

if __name__=='__main__':unittest.main()
