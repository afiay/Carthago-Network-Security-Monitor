"""Portable audit-tool regression; no host metadata, Git changes, or product execution."""
import contextlib, importlib.util, io, pathlib, sys, tempfile, unittest, warnings, zipfile
from unittest.mock import patch
sys.dont_write_bytecode=True
HERE=pathlib.Path(__file__).resolve().parent

def load(name, file):
    s=importlib.util.spec_from_file_location(name,file); m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
hf=load('hf',HERE/'Run-F-Readiness-HF1.py')
original=load('original',HERE/'historical/Run-F-Readiness.py')

@contextlib.contextmanager
def windows_names():
    # Model Python 3.13's Windows filename sanitization without altering archive bytes.
    old=zipfile._sanitize_filename
    with patch.object(zipfile,'_sanitize_filename',lambda n:old(n).replace('\\','/')):
        yield

def archive_with(names):
    # Construct via raw central-directory names on the portable test runner.
    f=io.BytesIO()
    with warnings.catch_warnings(), patch.object(zipfile,'_sanitize_filename',lambda n:n):
        warnings.simplefilter('ignore',UserWarning)
        with zipfile.ZipFile(f,'w') as z:
            for n in names:z.writestr(n,b'x')
    f.seek(0);return zipfile.ZipFile(f)

class RecoveryTests(unittest.TestCase):
    def test_original_defect_reproduced(self):
        with windows_names(), self.assertRaisesRegex(ValueError,'native manifest coverage'):
            original.check_native(HERE/'evidence')
    def test_native_unmodified(self):
        r=hf.check_native(HERE/'evidence');self.assertEqual((r['native_payloads'],r['nested_witness_payloads'],r['native_events']),(15,11,11));self.assertEqual(r['source_termination'],'Unverified')
    def test_windows_normalization_equivalence(self):
        expected=hf.check_native(HERE/'evidence')
        with windows_names():self.assertEqual(hf.check_native(HERE/'evidence'),expected)
    def test_separator_collision_rejected(self):
        with archive_with(['witness\\a','witness/a']) as z, self.assertRaisesRegex(hf.ContractError,'archive member collision'):
            hf.raw_member_index(z)
    def test_duplicate_member_rejected(self):
        with archive_with(['witness/a','witness/a']) as z, self.assertRaisesRegex(hf.ContractError,'archive member collision'):
            hf.raw_member_index(z)
    def test_unsafe_member_rejected(self):
        for name in ['../a','/a','witness//a','C:/a']:
            with self.subTest(name=name),archive_with([name]) as z,self.assertRaisesRegex(hf.ContractError,'unsafe archive member name'):
                hf.raw_member_index(z)
    def test_changed_pin_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'evidence.zip';p.write_bytes(b'changed')
            with self.assertRaises(hf.ContractError) as c:hf.pinned(p,hf.NATIVE_SHA)
            self.assertEqual(c.exception.reason_code,'INPUT_PIN_MISMATCH')
    def test_original_failure_preserved(self):
        r=hf.check_failure(HERE/'historical');self.assertEqual(r['manifest_payloads'],1);self.assertEqual(r['exact_host_assertion'],'UNRECORDED')
    def test_e_preserved(self):
        self.assertEqual(hf.check_e(HERE/'evidence')['regression_inventory_retained'],15888)
if __name__=='__main__':unittest.main(verbosity=2)
