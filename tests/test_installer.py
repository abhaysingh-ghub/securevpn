import ast
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('securevpn_installer', ROOT / 'installer.py')
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)
EXAMPLE = json.loads((ROOT/'config/answers.example.json').read_text())


class InstallerTests(unittest.TestCase):
    def test_valid_configuration(self):
        result = installer.validate(EXAMPLE)
        self.assertEqual(result['endpoint'], 'vpn.example.net:51825')
        self.assertEqual(result['vpn_ip'], '10.91.0.1')
        self.assertEqual(result['first_client'], '10.91.0.2')
        self.assertEqual(result['last_client'], '10.91.0.254')
        self.assertEqual(result['allowed_networks'], EXAMPLE['allowed_networks'])
        self.assertEqual(result['dashboard_bind'], '127.0.0.1')

    def test_networks_preserve_order_without_duplicates(self):
        result = installer.validate({**EXAMPLE, 'allowed_networks':'10.51.0.0/24, 10.50.0.0/24 10.51.0.0/24'})
        self.assertEqual(result['allowed_networks'], ['10.51.0.0/24', '10.50.0.0/24'])

    def test_bridges_avoid_configured_networks(self):
        routes = [installer.ipv4_network('198.18.0.0/27')]
        self.assertEqual(installer.choose_bridge_networks(routes), ['198.18.0.32/28', '198.18.0.48/28', '198.18.0.64/28'])

    def test_denies_invalid_or_overlapping_inputs(self):
        cases = {
            'vpn_cidr':['10.91.0.3/24','20.91.0.0/24','10.91.0.0/30'],
            'allowed_networks':[['10.91.0.0/25'], ['0.0.0.0/0'], ['x'], []],
            'vpn_host':['https://vpn.example.net','999.2.3.4','wireguard:51825','0.0.0.0'],
            'vpn_port':[0,65536,'a',True],
            'admin_user':['--admin','name with spaces'],
        }
        for field, values in cases.items():
            for value in values:
                with self.subTest(field=field,value=value), self.assertRaises(ValueError):
                    installer.validate({**EXAMPLE,field:value})

    def test_release_and_architecture(self):
        for version, point_release in [('24.04', '24.04.3'), ('26.04', '26.04.1')]:
            for arch in ('x86_64', 'aarch64'):
                with self.subTest(version=version, arch=arch):
                    name = f'Ubuntu {point_release} LTS'
                    self.assertEqual(installer.target_check({'ID': 'ubuntu', 'VERSION_ID': version, 'PRETTY_NAME': name}, arch), name)
        with self.assertRaises(ValueError):
            installer.target_check({'ID':'ubuntu','VERSION_ID':'22.04'}, 'x86_64')
        with self.assertRaises(ValueError):
            installer.target_check({'ID':'debian','VERSION_ID':'24.04'}, 'x86_64')
        with self.assertRaises(ValueError):
            installer.target_check({'ID':'ubuntu','VERSION_ID':'26.04'}, 'armv7l')

    def test_wizard_asks_only_for_base_settings(self):
        answers = iter(('vpn.example.net','','','10.50.0.0/24','','','',''))
        with patch('builtins.input', side_effect=lambda _: next(answers)):
            result = installer.wizard()
        self.assertEqual(result['allowed_networks'], ['10.50.0.0/24'])
        self.assertEqual(result['admin_user'], 'admin')

    def test_core_assets(self):
        for file in ROOT.joinpath('services').rglob('*.py'):
            ast.parse(file.read_text(encoding='utf-8'), filename=str(file))
        schema = (ROOT/'database/10-schema.sql').read_text()
        self.assertIn('CREATE TABLE zvpn.vpn_users', schema)
        self.assertNotIn('COPY zvpn.', schema)
        self.assertNotIn('INSERT INTO zvpn.console_users VALUES', schema)
        rbac = json.loads((ROOT/'database/rbac.json').read_text())
        self.assertEqual({role['name'] for role in rbac['roles']}, {'SuperAdmin','VPNOperator','ReadOnly'})
        controller = (ROOT/'services/controller/controller.py').read_text(encoding='utf-8')
        self.assertIn('"MTU = 1280"', controller)


if __name__ == '__main__':
    unittest.main()
