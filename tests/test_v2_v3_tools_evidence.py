"""Focused V2/V3 reuse regressions; run with pytest from repository root."""
from agents.investigation_evidence_rank import condensed_aggregate, query_order, pack_ranked
from agents.investigation_tools import MODELS, CAPABILITIES, DESCRIPTIONS
from agents.investigation_catalog import tool_registry
from agents.investigation_inputs import KnowledgeQuestion


def test_neutral_single_catalog():
    registry = tool_registry(set(MODELS) | {'search_knowledge'}, KnowledgeQuestion)
    for name in registry:
        assert registry[name]['capability'] == CAPABILITIES[name][1]
        assert registry[name]['limits'] == CAPABILITIES[name][2]
        assert '2502' not in DESCRIPTIONS[name]
        assert '100142' not in DESCRIPTIONS[name]


def test_query_order_round_robin_aggregate_first_and_no_duplicate_lanes():
    a = {'status':'ok','evidence_ids':['A1','A2','A3']}
    b = {'status':'ok','evidence_ids':['B1','B2'], 'observations':{'aggregate_evidence_id':'BA'}}
    c = {'status':'ok','evidence_ids':['C1','C2']}
    assert query_order([a,b,c,a]) == ['A1','BA','C1','A2','B1','C2','A3','B2']
    assert query_order([{'status':'error','evidence_ids':['X']}]) == []


def test_aggregate_projection_preserves_negative_values_scope_and_identity():
    item = {'evidence_id':'EV-1','source_record_id':'source-1','evidence_type':'aggregate',
            'event_time':'2026-12-03T00:00:00Z','data':{'flow_summary':{
                'scope':{'agent_id':'002','src_ip':'192.0.2.1'},'matched_records':0,
                'missing_fields':{'orig_pkts':0},'complete':False,'coverage':'x'*400}}}
    import copy
    original = copy.deepcopy(item)
    projected = condensed_aggregate(item)
    d = projected['data']['flow_summary']
    assert d['matched_records'] == 0 and d['complete'] is False
    assert d['missing_fields']['orig_pkts'] == 0 and d['scope']['agent_id'] == '002'
    assert projected['source_record_id'] == 'source-1' and projected['evidence_id'] == 'EV-1'
    assert item == original
    packet = pack_ranked([item], 10000, first=['EV-1'])
    assert packet['allowed_factual_evidence_ids'] == ['EV-1']
    assert packet['evidence'][0]['data']['flow_summary']['complete'] is False
    assert packet['context_truncated']
