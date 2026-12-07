# test_spiderfootexposure.py
import unittest

from spiderfoot.exposure import (build_exposure_report, categorize,
                                 exposure_score, mask_value, score_level)


def _event(etype, data, module='sfp_test', scan_id='SCAN1', fp=0, parent_fp=0, descr=None):
    """Build a row shaped like SpiderFootDb.scanResultEvent()."""
    return [0, data, 'source', module, etype, 100, 100, 0, 'hash', 'srchash',
            descr or etype, 'ENTITY', scan_id, fp, parent_fp]


class TestSpiderFootExposure(unittest.TestCase):
    """
    Test spiderfoot.exposure
    """

    def test_categorize(self):
        self.assertEqual(categorize('EMAILADDR_COMPROMISED'), 'leaks')
        self.assertEqual(categorize('PHYSICAL_ADDRESS'), 'sensitive')
        self.assertEqual(categorize('MALICIOUS_IPADDR'), 'threat')
        self.assertEqual(categorize('VULNERABILITY_CVE_HIGH'), 'threat')
        self.assertEqual(categorize('ACCOUNT_EXTERNAL_OWNED'), 'online')
        self.assertEqual(categorize('USERNAME'), 'identity')
        self.assertEqual(categorize('IP_ADDRESS'), 'infra')
        self.assertEqual(categorize('RAW_RIR_DATA'), 'other')

    def test_mask_value_hides_secrets(self):
        self.assertNotIn('hunter2', mask_value('PASSWORD_COMPROMISED', 'hunter2'))
        self.assertNotIn('Rua', mask_value('PHYSICAL_ADDRESS', 'Rua X, 10'))
        self.assertEqual(mask_value('EMAILADDR', 'a@b.com'), 'a@b.com')
        self.assertEqual(mask_value('LINKED_URL_EXTERNAL', '<SFURL>http://x</SFURL>'), 'http://x')

    def test_exposure_score(self):
        self.assertEqual(exposure_score(0), 0)
        self.assertTrue(0 < exposure_score(10) < exposure_score(100) <= 100)
        self.assertEqual(score_level(0), 'Baixa')
        self.assertEqual(score_level(80), 'Crítica')

    def test_build_exposure_report(self):
        scans = {
            'SCAN1': ['scan email', 'a@b.com', 0, 0, 0, 'FINISHED'],
            'SCAN2': ['scan user', 'auser', 0, 0, 0, 'FINISHED'],
        }
        events = [
            _event('ROOT', 'a@b.com'),
            _event('EMAILADDR', 'a@b.com', scan_id='SCAN1'),
            _event('EMAILADDR', 'a@b.com', scan_id='SCAN2', module='sfp_other'),
            _event('EMAILADDR_COMPROMISED', 'a@b.com [Breach]'),
            _event('PASSWORD_COMPROMISED', 'secret1'),
            _event('PASSWORD_COMPROMISED', 'secret2'),
            _event('ACCOUNT_EXTERNAL_OWNED', 'GitHub: auser', scan_id='SCAN2'),
            _event('USERNAME', 'wrong', fp=1),
        ]
        correlations = {'SCAN1': [[1, 'Email in breach', 'r1', 'HIGH', 'rule', 'descr', 'logic', 2]], 'SCAN2': []}

        report = build_exposure_report(scans, events, correlations)
        cats = {c['key']: c for c in report['categories']}

        self.assertEqual(report['false_positives'], 1)
        self.assertEqual(cats['identity']['count'], 1)
        self.assertEqual(cats['identity']['items'][0]['scans'], ['SCAN1', 'SCAN2'])
        self.assertEqual(cats['leaks']['count'], 3)
        self.assertEqual(cats['online']['count'], 1)
        self.assertEqual(report['total'], 5)
        self.assertEqual(report['risk_counts']['HIGH'], 1)
        self.assertEqual(report['priorities'][0]['key'], 'leaks')
        self.assertTrue(report['score'] > 0)

        rendered = str(report)
        self.assertNotIn('secret1', rendered)
        self.assertNotIn('secret2', rendered)
