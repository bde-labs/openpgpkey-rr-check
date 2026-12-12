import subprocess
import sys
import unittest
from pathlib import Path

from openpgpkey_rr_check.cli import check_bytes


class CheckTests(unittest.TestCase):
    def verdicts(self, values, expected):
        for value in values:
            with self.subTest(value=value[:80]):
                self.assertEqual(check_bytes(value), expected)

    def command(self, *args, data=b'', module='openpgpkey_rr_check'):
        return subprocess.run([sys.executable, '-B', '-m', module, *args], input=data, capture_output=True)

    def test_clean_with_and_without_prefix(self):
        self.verdicts([v + end for v in (b'OPENPGPKEY AA==', b'openpgpkey AA==', b'OpenPGPKey AA==', b'AA==') for end in (b'', b'\n')], '')

    def test_clean_padding_alphabet_and_spare_bits(self):
        self.verdicts([b'AAA=', b'aa==', b'A+/=', b'AB==', b'OPENPGPKEY AAAA'], '')

    def test_clean_max_size(self):
        self.verdicts([b'OPENPGPKEY ' + b'A' * 87380], '')
        self.verdicts([b'OPENPGPKEY' + b'A' * 87380], 'error bad-type')

    def test_clean_space_tab_lf_and_no_newline(self):
        self.verdicts([b' \tOPENPGPKEY AA== \t\n', b'OPENPGPKEY\tAA==', b'AA=='], '')

    def test_bad_type(self):
        self.verdicts([b'FOO', b'FOO AA==', b'AAAA', b'AAA', b'IN OPENPGPKEY AA==', b'A A', b'A' * 262144], 'error bad-type')

    def test_bad_shape_tokens_and_parens(self):
        self.verdicts([b'', b'\n', b' \t', b'OPENPGPKEY', b'AA== AA==', b'OPENPGPKEY AA== AA==', b'(', b')', b'OPENPGPKEY AA(==', b'OPENPGPKEY AA== ; (note)', b'OPENPGPKEY ' + b'A' * 87382 + b' =='], 'error bad-shape')

    def test_bad_shape_allowlist(self):
        self.verdicts([b'AA==\r\n', b'OPENPGPKEY\vAA==', b'AA==\nAA==', b'\xef\xbb\xbfAA==', 'é'.encode(), b'\x7f'], 'error bad-shape')

    def test_bad_key_alphabet_and_padding(self):
        self.verdicts([b'OPENPGPKEY A===', b'====', b'=AAA', b'OPENPGPKEY AAA', b'AA+', b'AA-A', b'AA_A', b'AA.A', b'-----BEGIN', b'AAAA;AAAA', b'AA"A', b'AA\\A', b'OPENPGPKEY OPENPGPKEY', b'OPENPGPKEYAA=='], 'error bad-key')

    def test_bad_key_size(self):
        self.verdicts([b'1' * 262144, b'OPENPGPKEY ' + b'A' * 87384, b'OPENPGPKEY ' + b'A' * 87382 + b'=='], 'error bad-key')

    def test_too_long_beats_nul(self):
        self.verdicts([b'\0' + b'A' * 262144, b'A' * 262144 + b'\n', b'1' * 262144 + b'\n'], 'error too-long')

    def test_bad_encoding_nul_and_non_utf8(self):
        self.verdicts([b'AA\0=', b'\xff'], 'error bad-encoding')

    def test_usage_missing_extra_and_newline(self):
        for args in ((), ('-', 'x\ny')):
            result = self.command(*args)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'usage\n'))

    def test_unreadable_missing_directory_and_dash_h(self):
        for path in ('missing\npath', 'missing-path', '.', '-h', '--help'):
            result = self.command(path)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'unreadable\n'))

    def test_stdin_dash(self):
        for data, code, output in ((b'AA==\n', 0, b''), (b'A===\n', 1, b'error bad-key\n'), (b'\0' + b'A' * 262144, 1, b'error too-long\n')):
            result = self.command('-', data=data)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (code, output, b''))

    def test_marker_absent_from_output(self):
        result = self.command('-', data=b'marker-invalid')
        self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b'error bad-key\n', b''))

    def test_commands_match_on_samples(self):
        for name in ('clean.txt', 'failing.txt'):
            path = Path('samples') / name
            verdict = check_bytes(path.read_bytes())
            for module in ('openpgpkey_rr_check', 'openpgpkey_rr_check.cli'):
                result = self.command(str(path), module=module)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (int(bool(verdict)), (verdict + '\n').encode() if verdict else b'', b''))


if __name__ == '__main__':
    unittest.main()
