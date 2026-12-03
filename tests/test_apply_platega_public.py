import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from dotenv import dotenv_values

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import apply_platega_public as config


class PublicSettings(unittest.TestCase):
    def test_matches_owner_approved_example(self):
        example = Path(__file__).resolve().parents[1] / 'docs/pushok-platega-public.env.example'
        self.assertEqual(config.PUBLIC, dict(dotenv_values(example)))

    def test_edit_bindings_preserves_multiline_values_and_comments(self):
        raw = ("A='one\r\nLEGAL_ENTITY_NAME=no\r\ntwo'\r\n\r\n"
               "export LEGAL_ENTITY_NAME = 'old\r\nname' # owner\r\n"
               "'LEGAL_SUPPORT_TELEGRAM' # optional\r\nLEGAL_DOCUMENT_DATE=old  # date\r\n"
               'BANK_REVIEW_MODE=true\r\nK=keep#literal')
        spans = config.fields_in_source(raw, config.PUBLIC)
        result = config.replace_fields(raw, spans).decode()
        values = dotenv_values(stream=io.StringIO(result))
        self.assertEqual({k: values[k] for k in config.PUBLIC}, config.PUBLIC)
        self.assertIn("A='one\r\nLEGAL_ENTITY_NAME=no\r\ntwo'\r\n\r\n", result)
        self.assertIn("' # owner\r\n", result)
        self.assertIn("'  # date\r\n", result)
        self.assertIn("' # optional\r\n", result)
        self.assertIn("BANK_REVIEW_MODE=true\r\nK=keep#literal\r\n", result)
        self.assertEqual(config.replace_fields(result, config.fields_in_source(result, config.PUBLIC)).decode(), result)

    def test_reject_ambiguous_source(self):
        for raw in ('LEGAL_DOCUMENT_DATE=old\nexport LEGAL_DOCUMENT_DATE=new\n', "X='unclosed\n"):
            with self.assertRaises(ValueError):
                config.fields_in_source(raw, config.PUBLIC)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.env = self.root / '.env'
        self.original = b'PUBLIC_URL=https://shop.pushok.shop\nBANK_REVIEW_MODE=true\nUNCHANGED=opaque\n'
        self.env.write_bytes(self.original)
        self.env.chmod(0o600)
        self.render_count = self.restarts = self.checks = 0
        self.fail_pages = self.change_extra = self.fail_restart = False
        state = self.root / 'private'
        state.mkdir(mode=0o700)
        self.patch(config.auto, 'STATE', state)
        self.patch(config.edge, 'status', lambda root: {'state': 'complete'})
        self.patch(config.edge, 'probe', self.probe)
        self.patch(config.edge, 'compose_files', lambda root: [])
        self.patch(config.edge, 'run', self.docker)
        self.patch(config, 'check_pages', self.pages)

    def patch(self, obj, name, value):
        patcher = patch.object(obj, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def probe(self, root):
        return dict(runtime_version='v2.050', compose_files=['compose.mtproxy-edge.yaml', 'compose.wg-ip.yaml'],
                    volume='existing', image_id='existing', container_id='current', fingerprint=self.env.read_bytes())

    def docker(self, command, **kwargs):
        if command[1] == 'exec':
            # Exercise the exact program shipped to the container, including its stdin boundary.
            python = command.index('python')
            return subprocess.check_output([sys.executable, *command[python + 1:]], input=kwargs['input']).decode()
        if 'config' in command:
            self.render_count += 1
            env = dict(dotenv_values(self.env))
            if self.change_extra and self.render_count == 2:
                env['UNCHANGED'] = 'another value'
            return json.dumps({'services': {'shop': {'environment': env}}})
        if 'up' in command:
            self.restarts += 1
            self.assertEqual(command[-1], 'shop')
            self.assertIn('--no-deps', command)
            self.assertIn('--no-build', command)
            if self.fail_restart and self.restarts == 1:
                raise config.edge.Rejected('restart')
            return ''
        self.fail(command)

    def pages(self):
        self.checks += 1
        if self.fail_pages:
            raise config.edge.Rejected('public page')

    def test_apply_and_repeat(self):
        config.apply(self.root)
        backup, = config.auto.STATE.glob('*/shop.env')
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(backup.read_bytes(), self.original)
        self.assertEqual(dotenv_values(self.env)['UNCHANGED'], 'opaque')
        config.apply(self.root)
        self.assertEqual(self.restarts, 1)
        self.assertEqual(self.checks, 2)

    def test_restore_when_compose_overrides_or_expands_another_field(self):
        self.change_extra = True
        with self.assertRaisesRegex(config.edge.Rejected, 'Compose'):
            config.apply(self.root)
        self.assertEqual(self.env.read_bytes(), self.original)
        self.assertEqual(self.restarts, 0)

    def test_restore_env_and_running_service_after_failed_verification(self):
        self.fail_pages = True
        with self.assertRaisesRegex(config.edge.Rejected, 'public page'):
            config.apply(self.root)
        self.assertEqual(self.env.read_bytes(), self.original)
        self.assertEqual(self.restarts, 2)

    def test_restore_after_partial_restart(self):
        self.fail_restart = True
        with self.assertRaisesRegex(config.edge.Rejected, 'restart'):
            config.apply(self.root)
        self.assertEqual(self.env.read_bytes(), self.original)
        self.assertEqual(self.restarts, 2)

    def test_existing_email_kept_and_reported(self):
        with self.env.open('ab') as out:
            out.write(b'LEGAL_SUPPORT_EMAIL=ops@example.org\n')
        with self.assertRaisesRegex(config.edge.Rejected, 'LEGAL_SUPPORT_EMAIL'):
            config.apply(self.root)
        self.assertEqual(self.restarts, 0)
        self.assertEqual(dotenv_values(self.env)['LEGAL_SUPPORT_EMAIL'], 'ops@example.org')
