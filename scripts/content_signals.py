"""Explainable content triage; never produces a ground-truth binary label."""
import csv
import io
import os
import re
import sys
import unicodedata
from urllib.parse import urlsplit

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(_HERE), 'lib'))  # repo layout; flat mirror has psl beside us
from psl import registered_domain

# v2 (2026-12-18): a review of the 869 hosts v1 called suspected_phishing found about 1% real.
# 793 rose on payment words alone; registry aliases taken from every label of every trusted
# domain matched 'hieu', 'mail', 'data', 'hdnd'; the 'Đã thông báo Bộ Công Thương' footer badge
# and share/login icons named brands on ordinary shops; 131 pages of trusted domains themselves
# were flagged for naming another agency. Each of those is a rule below.
# v2.1 (2026-12-18): adds brand_registry_extra.csv (Garena and licensed lenders, WHOIS-checked).
VERSION = 'content-triage-v2.1'

# Label words that are ordinary words, not names, when they are a trusted domain's registrable label.
GENERIC_LABELS = {'www', 'com', 'net', 'org', 'gov', 'edu', 'vn', 'dichvucong', 'portal', 'online', 'shop',
                  'bank', 'store', 'congty', 'mail', 'data', 'media', 'info', 'asia', 'check', 'most',
                  'idea', 'vista', 'mega', 'logistics', 'canada', 'covid', 'news', 'home', 'group'}
# Platforms whose name sits in share buttons, app-store badges and 'sign in with' links on any
# site: they count as a claimed identity only in the page title.
TITLE_ONLY_DOMAINS = {'facebook.com', 'instagram.com', 'whatsapp.com', 'apple.com', 'google.com',
                      'youtube.com', 'tiktok.com', 'zalo.me', 'twitter.com', 'x.com', 'linkedin.com',
                      'telegram.org', 'microsoft.com'}
# E-commerce registration badges ('Đã thông báo Bộ Công Thương') name the ministry on every shop.
BADGE_RE = re.compile(r'(?:da\s+)?(?:thong\s+bao|dang\s+ky)(?:\s+voi)?\s+bo\s+cong\s+thuong')


def fold(text):
    return ''.join(c for c in unicodedata.normalize('NFKD', str(text).lower().replace('đ','d')) if not unicodedata.combining(c))


def host(url):
    try:
        return (urlsplit(url if '://' in url else 'https://' + url).hostname or '').encode('idna').decode().lower().rstrip('.')
    except ValueError:
        return ''


def same_site(value, domain):
    return bool(value and domain) and (value == domain or value.endswith('.' + domain))


# Brands the trusted-domain ledger lacks or names badly (Garena, licensed lenders), each with the
# WHOIS evidence for its domains. Kept apart from the ledger, which is also the gold benign stratum.
EXTRA_REGISTRY = os.path.join(_HERE, 'brand_registry_extra.csv')


def extra_records(path=EXTRA_REGISTRY):
    """Hand-checked brands: explicit domains and aliases, no label rule."""
    if not path or not os.path.exists(path):
        return []
    out = []
    with open(path, encoding='utf-8', newline='') as f:
        for row in csv.DictReader(f):
            domains = [host(d) for d in row['domains'].split(';') if host(d)]
            aliases = sorted({fold(a.strip()) for a in row['aliases'].split(';') if a.strip()})
            if domains and aliases:
                out.append({'name': row['brand'], 'domains': domains, 'aliases': aliases})
    return out


def registry(path, data=None, extra=EXTRA_REGISTRY):
    """Build identity references from this collection's trusted-domain ledger plus the hand-checked
    extra brands (extra=None leaves them out)."""
    records = {}
    data = path.read_bytes() if data is None else data
    for row in csv.DictReader(io.StringIO(data.decode('utf-8-sig'), newline='')):
        domain = host(row['domain'])
        if not domain:
            continue
        # www is a registry alias here, never a dataset join key.
        domain = domain.removeprefix('www.')
        name = row.get('org_name','').strip()
        # Only the registrable label names the owner ('asia' in goldenowl.asia does not), and only
        # for an entry that is itself the registrable domain: a subdomain entry belongs to a unit,
        # not to the apex owner (edu.viettel.vn is a district school office, not Viettel; 'hdnd' and
        # 'mail' are subdomain labels of provincial portals). Such units keep their org-name alias.
        apex = registered_domain(domain)
        label = apex.split('.')[0] if apex == domain else ''
        aliases = {label} if len(label) >= 4 and label not in GENERIC_LABELS and not label.isdigit() else set()
        if len(name) >= 8:
            aliases.add(fold(name))
        if domain == 'dichvucong.gov.vn':
            aliases.update(['dich vu cong quoc gia', 'cong dich vu cong quoc gia'])
        if domain == 'bocongan.gov.vn':
            aliases.add('bo cong an')
        records[domain] = {'name': name, 'domains': [domain], 'aliases': sorted(aliases)}
    return list(records.values()) + extra_records(extra)


def mentions(text, alias, folded=False):
    """Whole-word match of a folded alias. Pass folded=True when text is already folded: analyze()
    folds a frame once instead of once per alias, and the substring test skips the regex for the
    thousands of registry aliases that cannot match."""
    text = text if folded else fold(text)
    alias = fold(alias)
    return alias in text and bool(re.search(r'(?<!\w)' + re.escape(alias) + r'(?!\w)', text))


_TRUSTED = {}


def trusted_domains(brands):
    """Every registry domain, cached per brand list (the inspector builds it once per run)."""
    key = id(brands)
    if key not in _TRUSTED:
        _TRUSTED.clear()
        _TRUSTED[key] = [d for b in brands for d in b['domains']]
    return _TRUSTED[key]


def analyze(capture, brands):
    out = {'policy_version': VERSION, 'content_status': 'unavailable', 'review_priority': 'retry',
           'suggested_label': '', 'verified': False, 'reasons': [], 'brand_matches': [],
           'sensitive_fields': [], 'form_actions': []}
    if capture.get('capture_status') != 'captured':
        return out
    frames = capture.get('frames', [])
    text = fold(' '.join(f.get('text','') for f in frames))
    if capture.get('http_status', 0) in {401,403,429,503} or any(s in text for s in ['verify you are human','checking your browser','just a moment','access denied']):
        out['content_status'] = 'blocked_or_challenge'
        return out
    if not text.strip() or (capture.get('http_status') or 0) >= 400:
        out['content_status'] = 'empty_or_error'
        return out
    mismatches, sensitive = [], []
    trusted = trusted_domains(brands)
    for frame in frames:
        title = BADGE_RE.sub(' ', fold(frame.get('title','')))
        identity = title + ' ' + BADGE_RE.sub(' ', fold(frame.get('identity','')))
        frame_host = host(frame.get('url',''))
        # A page on a registry domain naming another organisation is a citation, not a claim.
        on_trusted = any(same_site(frame_host, d) for d in trusted)
        for brand in brands:
            scope = title if any(d in TITLE_ONLY_DOMAINS for d in brand['domains']) else identity
            matched = [a for a in brand['aliases'] if mentions(scope, a, folded=True)]
            if matched:
                known = any(same_site(frame_host, d) for d in brand['domains'])
                match = {'brand': brand['name'], 'matched_aliases': matched, 'frame_url': frame.get('url'),
                         'known_domain_match': known, 'reference_domains': brand['domains']}
                out['brand_matches'].append(match)
                if not known and not on_trusted:
                    mismatches.append(match)
        for field in frame.get('inputs',[]):
            descriptor = fold(' '.join(str(v) for v in field.values()))
            kind = None
            if field.get('type') == 'password': kind = 'password'
            elif re.search(r'\botp\b|one-time-code|ma xac (?:thuc|nhan)', descriptor): kind = 'otp'
            elif re.search(r'cc-number|cc-csc|\bcvv\b|\bcvc\b|so the|card.?number', descriptor): kind = 'payment_card'
            # Scratch-card top-up lures take the card code and serial, not a password.
            elif re.search(r'\bma the\b|\bseri(?:al)?\b|ma pin', descriptor): kind = 'prepaid_card'
            elif re.search(r'\bcccd\b|\bcmnd\b|can cuoc|national.?id', descriptor): kind = 'national_id'
            if kind:
                sensitive.append({'kind': kind, 'frame_url': frame.get('url'), 'field': field})
        out['form_actions'].extend({'frame_url':frame.get('url'), **f} for f in frame.get('forms', []))
    transfer = bool(re.search(r'chuyen khoan|nop (?:phi|phat)|thanh toan|transfer money', text))
    out['sensitive_fields'] = sensitive
    out['content_status'] = 'captured_no_strong_signal'
    out['review_priority'] = 'normal'
    if mismatches:
        out['reasons'].append('brand_identity_on_domain_not_in_reference_registry')
        out['content_status'] = 'possible_impersonation'
        out['review_priority'] = 'medium'
        # Link sensitive inputs to the same frame that asserts the identity. Payment words alone
        # (every shop says 'thanh toán') stay a medium-priority note, not a suspicion.
        same_frame = any(s['frame_url'] == m['frame_url'] for s in sensitive for m in mismatches)
        if same_frame:
            out['reasons'].append('sensitive_input_on_brand_frame')
            out['content_status'] = 'suspected_phishing'
            out['review_priority'] = 'high'
            out['suggested_label'] = 'phishing'
        elif transfer:
            out['reasons'].append('payment_language_requires_context_review')
    if sensitive and not mismatches:
        out['reasons'].append('sensitive_inputs_without_unmatched_brand_identity')
    out['reasons'].append('registry_is_incomplete_authorization_requires_human_review')
    return out
