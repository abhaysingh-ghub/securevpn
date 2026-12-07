from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import infrastructure_monitor as monitor


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('infrastructure_api', ROOT / 'services/api/app/services/infrastructure.py')
api = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(api)


class InfrastructureTests(unittest.TestCase):
    def test_local_ipv4_prefers_the_primary_interface_and_excludes_docker_bridges(self):
        links = json.dumps([
            {'ifname': 'eth0', 'addr_info': [{'local': '10.23.0.4'}]},
            {'ifname': 'docker0', 'linkinfo': {'info_kind': 'bridge'}, 'addr_info': [{'local': '172.17.0.1'}]},
        ])
        for routes in ('[{"dev":"eth0"}]', '[]'):
            with self.subTest(routes=routes), patch.object(monitor, 'command_output', side_effect=(routes, links)):
                self.assertEqual(monitor.host_addresses('127.0.0.1'), ['10.23.0.4'])

    def test_compose_results_include_only_expected_services(self):
        expected = {'Project': 'securevpn', 'Service': 'wireguard', 'ID': 'wg', 'State': 'running', 'Health': 'healthy'}
        stopped = {'Project': 'securevpn', 'Service': 'bulk-worker', 'ID': 'bulk', 'State': 'exited', 'Health': ''}
        orphan = {**expected, 'Service': 'old-monitor', 'ID': 'old'}
        unrelated = {**expected, 'Project': 'unrelated', 'Service': 'api', 'ID': 'other'}
        rows = [expected, stopped, orphan, unrelated]
        for output in (json.dumps(rows), '\n'.join(map(json.dumps, rows))):
            with self.subTest(output=output), patch.object(monitor, 'command_output', side_effect=(output, 'wg 2\nbulk 0\n')):
                services = monitor.docker_sample(Path('/var/lib/securevpn'))
                self.assertEqual({row['name'] for row in services}, set(monitor.MONITORED_SERVICES))
                by_name = {row['name']: row for row in services}
                self.assertEqual(by_name['wireguard']['restarts'], 2)
                self.assertEqual(by_name['bulk-worker']['state'], 'exited')
                self.assertEqual(by_name['api']['state'], 'missing')

    def test_docker_unreachable_differs_from_missing_services(self):
        with patch.object(monitor, 'command_output', side_effect=subprocess.TimeoutExpired('docker', 4)):
            self.assertIsNone(monitor.docker_sample(Path('/var/lib/securevpn')))

    def test_stale_snapshot_hides_old_host_and_service_measurements(self):
        now = datetime.now(timezone.utc)
        sample = {'collected_at': now.isoformat(), 'interval_seconds': 10,
                  'vpn_endpoint': 'vpn.example.net:51820', 'host': {'cpu_percent': 12}, 'services': []}
        self.assertEqual(api.present(sample, now)['host'], sample['host'])
        stale = api.present(sample, now + timedelta(seconds=21))
        self.assertTrue(stale['stale'])
        self.assertIsNone(stale['host'])
        self.assertIsNone(stale['services'])


if __name__ == '__main__':
    unittest.main()
