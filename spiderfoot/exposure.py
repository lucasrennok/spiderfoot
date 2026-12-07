# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         exposure
# Purpose:      Build a consolidated exposure audit report from one or more
#               scans: findings grouped by category, metrics, an exposure
#               score and remediation advice.
#
# License:      MIT
# -------------------------------------------------------------------------------
"""Consolidated exposure audit report for one or more scans.

The report is meant for auditing your own exposure, or the exposure of
someone who authorized it. It focuses on what is exposed and how to reduce
it, and masks secrets and sensitive personal data instead of repeating them.
"""

import math
from collections import Counter, OrderedDict

# Row layout returned by SpiderFootDb.scanResultEvent()
_DATA = 1
_SOURCE_DATA = 2
_MODULE = 3
_TYPE = 4
_TYPE_DESCR = 10
_SCAN_ID = 12
_FP = 13
_PARENT_FP = 14

# Row layout returned by SpiderFootDb.scanCorrelationList()
_CORR_TITLE = 1
_CORR_RISK = 3
_CORR_RULE_NAME = 4
_CORR_EVENT_COUNT = 7

CATEGORIES = OrderedDict([
    ('leaks', {
        'label': 'Vazamentos e credenciais',
        'weight': 10,
        'advice': [
            'Troque a senha de todos os serviços ligados aos dados vazados, começando pelo e-mail principal.',
            'Ative a verificação em duas etapas (2FA) nas contas importantes.',
            'Use um gerenciador de senhas e não repita senhas entre serviços.',
            'Acompanhe novos vazamentos em haveibeenpwned.com.',
        ],
    }),
    ('sensitive', {
        'label': 'Dados pessoais sensíveis',
        'weight': 8,
        'advice': [
            'Peça a remoção ao site onde o dado foi encontrado (direito de eliminação, art. 18 da LGPD).',
            'Se for cartão ou conta bancária, avise o banco e peça a troca do cartão.',
            'Evite publicar endereço, data de nascimento e documentos em perfis públicos.',
        ],
    }),
    ('threat', {
        'label': 'Reputação e vulnerabilidades',
        'weight': 6,
        'advice': [
            'Verifique por que o item aparece em listas de bloqueio ou de atividade maliciosa.',
            'Aplique as correções das vulnerabilidades apontadas, começando pelas críticas.',
            'Feche buckets de armazenamento abertos e renove certificados vencidos.',
        ],
    }),
    ('online', {
        'label': 'Presença online',
        'weight': 2,
        'advice': [
            'Revise as configurações de privacidade dos perfis encontrados.',
            'Apague contas antigas que você não usa mais.',
            'Evite usar o mesmo nome de usuário em todos os serviços: isso facilita ligar as contas entre si.',
        ],
    }),
    ('identity', {
        'label': 'Identificadores',
        'weight': 1,
        'advice': [
            'Use e-mails diferentes para cadastros, trabalho e contas importantes.',
            'Não deixe telefone e e-mail pessoais visíveis em perfis e sites públicos.',
        ],
    }),
    ('infra', {
        'label': 'Infraestrutura',
        'weight': 0.5,
        'advice': [
            'Mantenha um inventário dos domínios, IPs e serviços expostos.',
            'Feche portas e serviços que não precisam estar acessíveis pela internet.',
        ],
    }),
    ('other', {
        'label': 'Outros dados',
        'weight': 0,
        'advice': [],
    }),
])

_EXACT = {
    'leaks': [
        'EMAILADDR_COMPROMISED', 'PASSWORD_COMPROMISED', 'HASH_COMPROMISED',
        'PHONE_NUMBER_COMPROMISED', 'ACCOUNT_EXTERNAL_OWNED_COMPROMISED',
        'ACCOUNT_EXTERNAL_USER_SHARED_COMPROMISED', 'LEAKSITE_URL',
        'LEAKSITE_CONTENT', 'DARKNET_MENTION_URL', 'DARKNET_MENTION_CONTENT',
    ],
    'sensitive': [
        'CREDIT_CARD_NUMBER', 'IBAN_NUMBER', 'DATE_HUMAN_DOB',
        'PHYSICAL_ADDRESS', 'PHYSICAL_COORDINATES',
    ],
    'threat': [
        'CLOUD_STORAGE_BUCKET_OPEN', 'AFFILIATE_INTERNET_NAME_HIJACKABLE',
        'SSL_CERTIFICATE_EXPIRED', 'SSL_CERTIFICATE_EXPIRING',
        'SSL_CERTIFICATE_MISMATCH', 'TOR_EXIT_NODE',
    ],
    'online': [
        'ACCOUNT_EXTERNAL_OWNED', 'SIMILAR_ACCOUNT_EXTERNAL', 'SOCIAL_MEDIA',
        'PUBLIC_CODE_REPO', 'APPSTORE_ENTRY', 'WIKIPEDIA_PAGE_EDIT',
        'JOB_TITLE',
    ],
    'identity': [
        'EMAILADDR', 'EMAILADDR_GENERIC', 'AFFILIATE_EMAILADDR',
        'PHONE_NUMBER', 'HUMAN_NAME', 'USERNAME', 'PGP_KEY',
    ],
    'infra': [
        'DOMAIN_NAME', 'DOMAIN_NAME_PARENT', 'DOMAIN_REGISTRAR',
        'INTERNET_NAME', 'INTERNET_NAME_UNRESOLVED', 'IP_ADDRESS',
        'IPV6_ADDRESS', 'INTERNAL_IP_ADDRESS', 'TCP_PORT_OPEN',
        'UDP_PORT_OPEN', 'SSL_CERTIFICATE_ISSUED', 'CLOUD_STORAGE_BUCKET',
        'WEBSERVER_TECHNOLOGY', 'SOFTWARE_USED', 'OPERATING_SYSTEM',
        'NETBLOCK_OWNER', 'NETBLOCKV6_OWNER', 'PROVIDER_HOSTING',
        'CO_HOSTED_SITE', 'SIMILARDOMAIN', 'VPN_HOST', 'PROXY_HOST',
    ],
}

_PREFIXES = {
    'threat': ('MALICIOUS_', 'BLACKLISTED_', 'DEFACED_', 'VULNERABILITY_'),
}

EVENT_CATEGORY = {etype: cat for cat, types in _EXACT.items() for etype in types}

# Values that are secrets or sensitive personal data: the report says where
# they were found, but never repeats them.
MASKED_TYPES = frozenset([
    'PASSWORD_COMPROMISED', 'HASH_COMPROMISED', 'CREDIT_CARD_NUMBER',
    'IBAN_NUMBER', 'DATE_HUMAN_DOB', 'PHYSICAL_ADDRESS',
    'PHYSICAL_COORDINATES', 'LEAKSITE_CONTENT', 'DARKNET_MENTION_CONTENT',
])

RISK_POINTS = {'HIGH': 15, 'MEDIUM': 5, 'LOW': 1, 'INFO': 0}

SCORE_LEVELS = [
    (75, 'Crítica'),
    (50, 'Alta'),
    (25, 'Moderada'),
    (0, 'Baixa'),
]


def categorize(event_type: str) -> str:
    """Return the report category of a SpiderFoot event type.

    Args:
        event_type (str): event type, e.g. EMAILADDR_COMPROMISED

    Returns:
        str: category key from CATEGORIES
    """
    if event_type in EVENT_CATEGORY:
        return EVENT_CATEGORY[event_type]
    for cat, prefixes in _PREFIXES.items():
        if event_type.startswith(prefixes):
            return cat
    return 'other'


def mask_value(event_type: str, value: str) -> str:
    """Hide secrets and sensitive personal data.

    Args:
        event_type (str): event type
        value (str): event data

    Returns:
        str: the value, or a masked placeholder for sensitive types
    """
    value = str(value).replace('<SFURL>', '').replace('</SFURL>', '')
    if event_type in MASKED_TYPES:
        return '[oculto no relatório]'
    if len(value) > 200:
        return value[:200] + '…'
    return value


def exposure_score(raw_points: float) -> int:
    """Turn raw points into a 0-100 score that saturates smoothly.

    Args:
        raw_points (float): weighted sum of findings and correlations

    Returns:
        int: score from 0 to 100
    """
    if raw_points <= 0:
        return 0
    return int(round(100 * (1 - math.exp(-raw_points / 60.0))))


def score_level(score: int) -> str:
    """Return the label for an exposure score.

    Args:
        score (int): score from 0 to 100

    Returns:
        str: level label
    """
    for threshold, label in SCORE_LEVELS:
        if score >= threshold:
            return label
    return SCORE_LEVELS[-1][1]


def build_exposure_report(scans: dict, events: list, correlations: dict) -> dict:
    """Build the consolidated exposure report.

    Args:
        scans (dict): scan ID -> row from SpiderFootDb.scanInstanceGet()
        events (list): rows from SpiderFootDb.scanResultEvent() for all scans
        correlations (dict): scan ID -> rows from SpiderFootDb.scanCorrelationList()

    Returns:
        dict: report data
    """
    findings = OrderedDict((cat, OrderedDict()) for cat in CATEGORIES)
    modules = Counter()
    per_scan = Counter()
    false_positives = 0

    for row in events:
        etype = row[_TYPE]
        if etype == 'ROOT':
            continue
        if row[_FP] or (len(row) > _PARENT_FP and row[_PARENT_FP]):
            false_positives += 1
            continue

        cat = categorize(etype)
        value = mask_value(etype, row[_DATA])
        # Group by the real value so masked items are still counted apart
        key = (etype, str(row[_DATA]))
        item = findings[cat].get(key)
        if item is None:
            item = {
                'type': etype,
                'type_descr': row[_TYPE_DESCR] or etype,
                'value': value,
                'masked': etype in MASKED_TYPES,
                'modules': set(),
                'scans': set(),
                'count': 0,
            }
            findings[cat][key] = item
        item['modules'].add(str(row[_MODULE]))
        item['scans'].add(row[_SCAN_ID])
        item['count'] += 1
        modules[str(row[_MODULE])] += 1
        per_scan[row[_SCAN_ID]] += 1

    categories = []
    raw_points = 0.0
    for cat, info in CATEGORIES.items():
        items = sorted(findings[cat].values(), key=lambda i: (i['type_descr'], i['value']))
        for item in items:
            item['modules'] = sorted(item['modules'])
            item['scans'] = sorted(item['scans'])
        raw_points += len(items) * info['weight']
        categories.append({
            'key': cat,
            'label': info['label'],
            'weight': info['weight'],
            'count': len(items),
            'items': items,
            'advice': info['advice'] if items else [],
        })

    corr_list = []
    risk_counts = Counter({'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0})
    for scan_id, rows in correlations.items():
        for row in rows:
            risk = str(row[_CORR_RISK]).upper()
            risk_counts[risk] += 1
            raw_points += RISK_POINTS.get(risk, 0)
            corr_list.append({
                'scan_id': scan_id,
                'title': row[_CORR_TITLE],
                'rule': row[_CORR_RULE_NAME],
                'risk': risk,
                'events': row[_CORR_EVENT_COUNT],
            })
    risk_order = {'HIGH': 0, 'MEDIUM': 1, 'LOW': 2, 'INFO': 3}
    corr_list.sort(key=lambda c: (risk_order.get(c['risk'], 9), c['title']))

    scan_list = []
    for scan_id, info in scans.items():
        scan_list.append({
            'id': scan_id,
            'name': info[0],
            'target': info[1],
            'status': info[5],
            'findings': per_scan.get(scan_id, 0),
        })

    total = sum(c['count'] for c in categories)
    score = exposure_score(raw_points)
    max_cat = max([c['count'] for c in categories] + [1])

    return {
        'scans': scan_list,
        'total': total,
        'false_positives': false_positives,
        'categories': categories,
        'max_category_count': max_cat,
        'modules': modules.most_common(10),
        'correlations': corr_list,
        'risk_counts': dict(risk_counts),
        'score': score,
        'level': score_level(score),
        'priorities': [c for c in categories if c['count'] and c['advice']],
    }
