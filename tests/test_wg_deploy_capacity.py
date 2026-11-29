from app.wg_deploy_capacity import plan


def node(score=.4,capacity=100,occupied=20,ready=True,scope='standard'):
    return {'capacity':capacity,'occupied':occupied,'load_score':score,'archived':False,
            'readiness':{'configuration_scope':scope,'eligible_for_new':ready}}


def test_capacity_advice_only_uses_eligible_standard_nodes():
    result=plan([node(.9),node(.95),node(.1,scope='guest'),node(.1,ready=False)],[],
                {'enabled':True})
    assert result['state']=='review_capacity'
    assert result['ready_standard_nodes']==2
    assert result['known_free_slots']==160
    assert result['reasons']==['all_ready_nodes_high_load']
    assert not result['automatic_purchase'] and not result['automatic_activation']


def test_low_load_or_unlimited_is_not_guessed_as_full():
    assert plan([node(.1,0),node(.2,0)],[],{'enabled':True})['state']=='no_expansion_signal'
    assert plan([node(.9),node(.3)],[],{'enabled':True})['state']=='no_expansion_signal'
    assert plan([node(None),node(.9)],[],{'enabled':True})['state']=='insufficient_metrics'


def test_resilience_and_inflight_job_are_separate_signals():
    result=plan([node()],[{'decision':'approved','stage':'tls_pending'}],{'enabled':True})
    assert result['state']=='review_resilience'
    assert 'deployment_already_in_progress' in result['reasons']
    assert plan([],[],{'enabled':False})['state']=='policy_disabled'
