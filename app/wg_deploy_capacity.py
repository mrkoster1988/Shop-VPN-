"""Read-only capacity recommendation for the current WireGuard fleet.

Use the actual readiness projection, not mere API reachability or guessed
capacity. No provider credentials, purchasing, DNS or state mutations.
"""
import math

HIGH_LOAD = 0.80
MIN_READY_STANDARD = 2
ACTIVE_PREPARATION = frozenset(('pending','approved'))


def plan(nodes,jobs,policy):
    enabled=policy.get('enabled') is True
    standard=[n for n in nodes if not n.get('archived')
              and n.get('readiness',{}).get('configuration_scope')=='standard']
    ready=[n for n in standard if n.get('readiness',{}).get('eligible_for_new') is True]
    finite=[]
    for n in ready:
        score=n.get('load_score')
        if type(score) in (int,float) and math.isfinite(score) and 0<=score<1:
            finite.append(float(score))
    complete_metrics=len(finite)==len(ready)
    all_high=bool(ready) and complete_metrics and min(finite)>=HIGH_LOAD
    unlimited=any(n.get('capacity')==0 for n in ready)
    known_slots=0
    for n in ready:
        capacity,occupied=n.get('capacity'),n.get('occupied')
        if type(capacity) is int and capacity>0 and type(occupied) is int and occupied>=0:
            known_slots+=max(0,capacity-occupied)
    preparing=sum(j.get('decision') in ACTIVE_PREPARATION and j.get('stage')!='admitted'
                  for j in jobs)
    reasons=[]
    if not enabled:
        state='policy_disabled'
    elif len(ready)<MIN_READY_STANDARD:
        state='review_resilience'
        reasons.append('fewer_than_two_ready_standard_nodes')
    elif not complete_metrics:
        state='insufficient_metrics'
    elif all_high:
        state='review_capacity'
        reasons.append('all_ready_nodes_high_load')
    elif not unlimited and known_slots==0:
        state='review_capacity'
        reasons.append('no_known_free_slots')
    else:
        state='no_expansion_signal'
    # An in-flight deployment deserves attention before requesting another.
    if preparing and state in ('review_capacity','review_resilience'):
        reasons.append('deployment_already_in_progress')
    return {'state':state,'reasons':reasons,'ready_standard_nodes':len(ready),
            'standard_nodes':len(standard),'preparing_jobs':preparing,
            'known_free_slots':known_slots,'has_unlimited_node':unlimited,
            'metrics_complete':complete_metrics,'load_threshold_percent':80,
            'automatic_purchase':False,'automatic_activation':False,
            'scope':'current_observation_not_forecast'}
