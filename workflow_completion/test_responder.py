import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('responder', Path(__file__).with_name('responder.py'))
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


class ResponseGuards(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.data_patch = patch.object(r, 'DATA', Path(self.temp.name))
        self.data_patch.start()
        r.initialize()

    def tearDown(self):
        self.data_patch.stop()
        self.temp.cleanup()

    def incident(self, stage):
        rec = dict(id='incident-1', uid='uid-original', pod='dvwa-original', stage=stage,
                   rawAlert={'rule':'test'}, createdAt=r.now(), environment='prod')
        with r.db() as c:
            c.execute('INSERT INTO incidents VALUES (?,?,?,?)', (rec['id'], rec['uid'], stage, json.dumps(rec)))
        return rec

    def test_uid_change_stops_action(self):
        with patch.object(r, 'kube', return_value={'metadata':{'uid':'uid-new'}}):
            with self.assertRaisesRegex(ValueError, 'UID change'):
                r.target({'pod':'dvwa-original', 'uid':'uid-original'})

    def test_delete_before_evidence_is_refused(self):
        rec = self.incident('isolated')
        with patch.object(r, 'kube') as api:
            with self.assertRaisesRegex(ValueError, 'Ordre'):
                r.operate('replace', {'incidentId':rec['id']})
            api.assert_not_called()

    def test_prod_requires_approval(self):
        rec = self.incident('context')
        output = r.operate('policy', {'incidentId':rec['id']})
        self.assertTrue(output['needsApproval'])
        self.assertEqual(output['stage'], 'awaiting_approval')
        with self.assertRaisesRegex(ValueError, 'Ordre'):
            r.operate('isolate', {'incidentId':rec['id']})

    def test_durable_uid_deduplication_constraint(self):
        self.incident('context')
        with r.db() as c:
            with self.assertRaises(r.sqlite3.IntegrityError):
                c.execute('INSERT INTO incidents VALUES (?,?,?,?)', ('other', 'uid-original', 'context', '{}'))

    def test_evidence_tampering_blocks_delete(self):
        rec = self.incident('evidence_verified')
        dest = Path(self.temp.name) / 'proof'
        dest.mkdir()
        rec['evidencePath'] = str(dest)
        (dest / 'pod.json').write_text(json.dumps({'metadata':{'uid':rec['uid']}}))
        hashes = {'pod.json':r.hashlib.sha256((dest / 'pod.json').read_bytes()).hexdigest()}
        (dest / 'SHA256SUMS.json').write_text(json.dumps(hashes))
        (dest / 'pod.json').write_text('tampered')
        r.save(rec)
        with patch.object(r, 'kube') as api:
            with self.assertRaisesRegex(ValueError, 'Integrite'):
                r.operate('replace', {'incidentId':rec['id']})
            api.assert_not_called()

    def test_synthetic_event_refused(self):
        with self.assertRaisesRegex(ValueError, 'test'):
            r.context({'rawAlert':{'test':True}})


if __name__ == '__main__':
    unittest.main()
