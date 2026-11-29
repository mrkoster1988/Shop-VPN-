"""Bounded interpretation of validated WireGuard probe evidence.

Observation, admission and destructive recovery are different decisions. An
unavailable control service grants neither a successful traffic lease nor a
failure vote. Missing capacity metrics may block admission while the measured
traffic path is still proved. This module performs no I/O and retains no last
good evidence; callers enforce identity, ordering and freshness before using it.
"""
from dataclasses import asdict, dataclass


DATAPATH_FAILURES = frozenset({
    'dns_failed', 'https_failed', 'handshake_missing',
    'handshake_stale', 'traffic_missing',
})
CONTROL_SERVICE_FAILURES = frozenset({'https_service_unavailable'})
METRIC_FIELDS = ('cpu_percent', 'rx_bps', 'tx_bps', 'bandwidth_capacity_bps')
FAILURE_CONFIRMATIONS = 2


def failure_domain(code):
    if code is None:
        return None
    if code in DATAPATH_FAILURES:
        return 'datapath'
    if code in CONTROL_SERVICE_FAILURES:
        return 'control_service'
    if code == 'metrics_failed':
        return 'metrics'
    # Validated environment, identity, route and runner failures describe the
    # checker, not proof that an existing customer peer has stopped working.
    return 'observer'


def _traffic_failure(data, handshake_max_age):
    if not data['dns_ok']:
        return 'dns_failed'
    if not data['https_ok']:
        return 'https_failed'
    if not data['handshake_at']:
        return 'handshake_missing'
    if data['finished_at'] - data['handshake_at'] > handshake_max_age:
        return 'handshake_stale'
    if not data['rx_delta_bytes'] or not data['tx_delta_bytes']:
        return 'traffic_missing'
    return None


@dataclass(frozen=True)
class Observation:
    failure_code: str | None
    failure_domain: str | None
    traffic_verified: bool
    traffic_status: str
    metrics_status: str
    healthy: bool
    failover_evidence: bool

    def public(self):
        return asdict(self)


def assess(data, *, require_metrics, handshake_max_age):
    """Interpret one validated measurement at its own completion time.

    Explicit non-datapath failures take precedence over unfinished boolean
    fields. In particular, a service error with ``https_ok=False`` must never
    be reinterpreted as ``https_failed``. Old reports with no failure code
    retain the existing boolean/handshake/counter interpretation.
    """
    declared = data['failure_code']
    path_failure = _traffic_failure(data, handshake_max_age)
    metrics_available = (not require_metrics or (
        declared != 'metrics_failed'
        and all(data[field] is not None for field in METRIC_FIELDS)))
    code = declared or path_failure or ('metrics_failed' if not metrics_available else None)
    domain = failure_domain(code)
    traffic = path_failure is None and declared in (None, 'metrics_failed')
    traffic_status = ('verified' if traffic else 'failed' if domain == 'datapath'
                      else 'check_unavailable' if domain in ('control_service', 'observer')
                      else 'unknown')
    return Observation(
        failure_code=code, failure_domain=domain, traffic_verified=traffic,
        traffic_status=traffic_status,
        metrics_status=('not_requested' if not require_metrics
                        else 'available' if metrics_available else 'unavailable'),
        healthy=traffic and metrics_available,
        failover_evidence=domain == 'datapath',
    )


def unknown(*, metrics='unknown'):
    """Safe defaults for absent, revoked or mismatched observation sources."""
    return {'failure_domain': None, 'traffic_verified': False,
            'traffic_status': 'unknown', 'metrics_status': metrics,
            'failover_evidence': False}


def recovery_decision(state, *, consecutive, reported_at, now, ttl):
    """A fresh, consecutive datapath vote can authorize recovery planning.

    This does not authorize a move by itself: the fleet still needs a healthy
    destination, an active policy and the existing entitlement/placement gates.
    A saturated counter is sufficient; historical totals do not add evidence.
    """
    counter_fresh = (reported_at is not None and 0 <= now - reported_at <= ttl
                     and reported_at == state['checked_at'])
    count = min(FAILURE_CONFIRMATIONS, max(0, consecutive)) if counter_fresh else 0
    if state['status'] == 'stale':
        reason = 'observation_stale'
    elif state['traffic_verified']:
        reason = 'traffic_verified'
    elif state['failure_domain'] == 'control_service':
        reason = 'control_service_unavailable'
    elif state['failure_domain'] == 'observer':
        reason = 'observer_unavailable'
    elif state['failure_domain'] == 'metrics':
        reason = 'metrics_unavailable'
    elif not state['failover_evidence']:
        reason = 'observation_unavailable'
    elif count < FAILURE_CONFIRMATIONS:
        reason = 'awaiting_confirmation'
    else:
        reason = 'confirmed_datapath_failure'
    if not state['failover_evidence']:
        count = 0
    return {'confirmed': reason == 'confirmed_datapath_failure', 'reason': reason,
            'consecutive_failures': count, 'required_failures': FAILURE_CONFIRMATIONS}
