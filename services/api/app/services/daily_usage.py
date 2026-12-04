from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo
from app.db import get_connection

IST=ZoneInfo('Asia/Kolkata')


def usage_days(rows,now):
    today=now.astimezone(IST).date()
    by_date={row['usage_date']:row for row in rows}
    result=[]
    for offset in range(4):
        day=today-timedelta(days=offset)
        row=by_date.get(day)
        if not row:
            result.append(dict(date=day.isoformat(),recorded=False,rx_bytes=None,tx_bytes=None,total_bytes=None,
                               status='not_recorded',observed_from=None,observed_through=None,
                               counter_resets=0,estimated=False))
            continue
        midnight=datetime.combine(day+timedelta(days=1),time.min,tzinfo=IST)
        incomplete_end=day<today and row['observed_through']<midnight-timedelta(seconds=20)
        partial=bool(row['partial_start'] or row['has_gaps'] or row['counter_resets'] or incomplete_end)
        rx,tx=int(row['rx_bytes']),int(row['tx_bytes'])
        result.append(dict(date=day.isoformat(),recorded=True,rx_bytes=rx,tx_bytes=tx,total_bytes=rx+tx,
                           status='partial' if partial else 'recorded',observed_from=row['observed_from'],
                           observed_through=row['observed_through'],counter_resets=int(row['counter_resets']),
                           estimated=bool(row['estimated'])))
    return result


def daily_usage(user_id):
    with get_connection() as conn,conn.cursor() as cur:
        cur.execute("SELECT id FROM zvpn.vpn_users WHERE id=%s AND deleted_at IS NULL AND status<>'deleted'",(user_id,))
        if not cur.fetchone():return None
        cur.execute('SELECT now() AS at')
        now=cur.fetchone()['at']
        oldest=now.astimezone(IST).date()-timedelta(days=3)
        cur.execute('''SELECT d.usage_date,SUM(d.rx_bytes) AS rx_bytes,SUM(d.tx_bytes) AS tx_bytes,
            MIN(d.observed_from) AS observed_from,MAX(d.observed_through) AS observed_through,
            bool_or(d.partial_start) AS partial_start,bool_or(d.has_gaps) AS has_gaps,
            bool_or(d.estimated) AS estimated,SUM(d.counter_resets) AS counter_resets
            FROM zvpn.peer_usage_daily d JOIN zvpn.vpn_peers p ON p.id=d.peer_id
            WHERE p.vpn_user_id=%s AND d.usage_date>=%s GROUP BY d.usage_date''',(user_id,oldest))
        rows=cur.fetchall()
        cur.execute('''SELECT MIN(c.tracking_started_at) AS since FROM zvpn.peer_usage_cursor c
                       JOIN zvpn.vpn_peers p ON p.id=c.peer_id WHERE p.vpn_user_id=%s''',(user_id,))
        since=cur.fetchone()['since']
        return dict(timezone='Asia/Kolkata',server_time_utc=now,tracking_started_at=since,
                    items=usage_days(rows,now),perspective='server',
                    note='Sampled WireGuard traffic. RX = user upload; TX = user download. Midnight-crossing intervals are split proportionally. Counter resets and collection gaps can leave unmeasured traffic; partial totals are not billing records.')
