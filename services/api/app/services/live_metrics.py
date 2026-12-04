"""Read-only public endpoint, GeoIP cache and endpoint-change history."""
from app.db import get_connection


def serialize_metrics(row, now):
    sampled = row.get('metrics_sampled_at')
    age = (now-sampled).total_seconds() if sampled else None
    fresh = bool(row.get('metrics_present') and age is not None and 0 <= age <= 20)
    return {
        'public_ip': row.get('public_ip'),
        'endpoint_seen_at': row.get('endpoint_seen_at'),
        'location': {
            'status': row.get('geo_status') or 'pending', 'provider':'GeoJS',
            **{key:row.get('geo_'+key) for key in ('region','country','country_code','city','organization','asn',
                                                  'latitude','longitude','timezone','accuracy_km','looked_up_at')},
        },
        'traffic': {
            'available':fresh, 'sampled_at':sampled,
            'rx_bytes_per_second':row.get('rx_bytes_per_second') if fresh else None,
            'tx_bytes_per_second':row.get('tx_bytes_per_second') if fresh else None,
            'counter_epoch':row.get('counter_epoch'), 'perspective':'server',
        },
    }


def endpoint_history(user_id, limit=50, before_id=None):
    with get_connection() as conn, conn.cursor() as cur:
        cur.execute('''SELECT id FROM zvpn.vpn_users WHERE id=%s AND deleted_at IS NULL AND status<>'deleted' ''', (user_id,))
        if not cur.fetchone():
            return None
        cur.execute('''SELECT e.id, e.observed_at, host(e.previous_ip) AS previous_ip,host(e.endpoint_ip) AS public_ip,
                      e.event_type,g.region,g.country,g.organization,g.asn
                      FROM zvpn.peer_endpoint_events e JOIN zvpn.vpn_peers p ON p.id=e.peer_id
                      LEFT JOIN zvpn.ip_location_cache g ON g.ip=e.endpoint_ip
                      WHERE p.vpn_user_id=%s AND (%s::bigint IS NULL OR e.id<%s)
                      ORDER BY e.id DESC LIMIT %s''', (user_id,before_id,before_id,limit+1))
        rows=cur.fetchall()
        return {'items':rows[:limit],'has_more':len(rows)>limit,
                'next_before_id':rows[limit-1]['id'] if len(rows)>limit else None,
                'location_note':'Approximate cached lookup; IP-change timestamps are server observations.'}
