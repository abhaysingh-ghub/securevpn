import argparse
import ast
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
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


class FakeDocker:
    """Record installer commands and answer docker queries for SECUREVPN resources only."""

    def __init__(self, in_use=()):
        self.calls, self.in_use = [], set(in_use)

    def __call__(self, *args, capture=False, input_text=None, check=True, cwd=None):
        self.calls.append(args)
        output, code = '', 0
        label = f'label=com.docker.compose.project={installer.COMPOSE_PROJECT}'
        if args[:2] == ('docker', 'ps') and label in args:
            output = 'c1\nc2\n'
        elif args[:3] == ('docker', 'volume', 'ls') and label in args:
            output = 'securevpn_database_data\n'
        elif args[:3] == ('docker', 'network', 'ls') and label in args:
            output = 'n1\nn2\nn3\n'
        elif args[:3] == ('docker', 'image', 'ls'):
            output = {'securevpn-local/api': 'securevpn-local/api:0.1.3\n',
                      'securevpn-local/dashboard': 'securevpn-local/dashboard:0.1.2\nsecurevpn-local/dashboard:<none>\n'}.get(args[-1], '')
        elif args[:3] == ('docker', 'image', 'rm') and args[3] in self.in_use:
            code = 1
        return subprocess.CompletedProcess(args, code, output, '')


class UninstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.state, self.unit = root / 'securevpn', root / 'securevpn-infrastructure.service'
        (self.state / 'secrets').mkdir(parents=True)
        (self.state / 'install.json').write_text(json.dumps({'image_prefix': 'securevpn-local', 'version': '0.1.3'}))
        self.unit.write_text('[Unit]\n')
        for name, value in (('STATE', self.state), ('MONITOR_UNIT', self.unit)):
            patcher = patch.object(installer, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        self.temp.cleanup()

    def uninstall(self, fake, yes=True, typed=''):
        with patch.object(installer, 'run', fake), patch('builtins.input', return_value=typed), \
                patch('sys.stdout', new_callable=io.StringIO) as output:
            installer.uninstall(argparse.Namespace(yes=yes))
        return output.getvalue()

    def test_removes_only_securevpn_resources(self):
        fake = FakeDocker(in_use={'postgres:18.6-bookworm'})
        output = self.uninstall(fake)
        label = f'label=com.docker.compose.project={installer.COMPOSE_PROJECT}'
        for query in [call for call in fake.calls if call[1:2] == ('ps',) or call[2:3] == ('ls',) and call[1] in ('volume', 'network')]:
            self.assertIn(label, query)
        self.assertIn(('docker', 'rm', '-f', 'c1', 'c2'), fake.calls)
        self.assertIn(('docker', 'volume', 'rm', 'securevpn_database_data'), fake.calls)
        self.assertIn(('docker', 'network', 'rm', 'n1', 'n2', 'n3'), fake.calls)
        removed_images = [call[3] for call in fake.calls if call[1:3] == ('image', 'rm')]
        self.assertEqual(removed_images, ['securevpn-local/api:0.1.3', 'securevpn-local/dashboard:0.1.2', 'postgres:18.6-bookworm'])
        self.assertFalse(any('--force' in call or '-f' in call for call in fake.calls if call[1:3] == ('image', 'rm')))
        self.assertFalse(any(call[1:2] in (('system',), ('builder',)) or 'prune' in call for call in fake.calls))
        self.assertFalse(any(call[:1] == ('apt-get',) for call in fake.calls))
        self.assertIn(('systemctl', 'disable', '--now', installer.MONITOR_SERVICE), fake.calls)
        self.assertIn('Kept image postgres:18.6-bookworm', output)
        self.assertFalse(self.state.exists())
        self.assertFalse(self.unit.exists())

    def test_confirmation_is_required(self):
        fake = FakeDocker()
        output = self.uninstall(fake, yes=False, typed='yes')
        self.assertIn('Uninstall cancelled', output)
        self.assertTrue(self.state.exists())
        self.assertTrue(self.unit.exists())
        self.assertFalse(any('rm' in call or 'disable' in call for call in fake.calls))

    def test_typed_confirmation_uninstalls(self):
        self.uninstall(FakeDocker(), yes=False, typed='uninstall')
        self.assertFalse(self.state.exists())

    def test_nothing_installed(self):
        shutil.rmtree(self.state)
        self.unit.unlink()
        fake = FakeDocker()
        with patch.object(installer, 'available', return_value=False):
            output = self.uninstall(fake)
        self.assertIn('not installed', output)
        self.assertEqual(fake.calls, [])


if __name__ == '__main__':
    unittest.main()
