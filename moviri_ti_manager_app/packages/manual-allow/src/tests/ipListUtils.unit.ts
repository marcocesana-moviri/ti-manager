import {
    calculateExpiryDate,
    computeKpis,
    formatAverageDuration,
    IpListRow,
    ipToNumber,
    isValidCIDR,
    normalizeKey,
    parseAndNormalizeIps,
    parseBulkUploadLines,
} from '../ipListUtils';

const row = (overrides: Partial<IpListRow>): IpListRow => ({
    _key: 'k',
    ip: '1.2.3.4/32',
    user: 'u',
    reason: 'r',
    timestamp: '',
    expirydate: '',
    ...overrides,
});

describe('isValidCIDR', () => {
    test.each(['1.2.3.4/32', '10.0.0.0/8', '0.0.0.0/0', '255.255.255.255/32'])('accepts %s', (v) =>
        expect(isValidCIDR(v)).toBe(true),
    );
    test.each(['1.2.3.4', '256.1.1.1/32', '1.2.3.4/33', 'ip/32', '01.2.3.4/32'])(
        'rejects %s',
        (v) => expect(isValidCIDR(v)).toBe(false),
    );
});

test('parseAndNormalizeIps splits, appends /32 and de-duplicates', () => {
    expect(parseAndNormalizeIps(' 1.2.3.4, 1.2.3.4/32;10.0.0.0/24\n5.6.7.8 ')).toEqual([
        '1.2.3.4/32',
        '10.0.0.0/24',
        '5.6.7.8/32',
    ]);
});

describe('parseBulkUploadLines', () => {
    test('skips BOM, header, comments and blank lines', () => {
        const text =
            '\uFEFFip,user,reason\r\n# comment\r\n\r\n1.2.3.4,alice,bad, very bad\r\n10.0.0.0/24';
        expect(parseBulkUploadLines(text)).toEqual([
            { ip: '1.2.3.4/32', user: 'alice', reason: 'bad, very bad' },
            { ip: '10.0.0.0/24', user: '', reason: '' },
        ]);
    });

    test('keeps invalid entries so the caller can report them', () => {
        expect(parseBulkUploadLines('not-an-ip,bob')).toEqual([
            { ip: 'not-an-ip/32', user: 'bob', reason: '' },
        ]);
    });
});

test('normalizeKey replaces slashes', () => {
    expect(normalizeKey('10.0.0.0/24')).toBe('10.0.0.0_24');
});

test('calculateExpiryDate', () => {
    const now = new Date('2026-01-01T00:00:00.000Z');
    expect(calculateExpiryDate('2', 'h', now)).toBe('2026-01-01T02:00:00.000Z');
    expect(calculateExpiryDate('1', 'd', now)).toBe('2026-01-02T00:00:00.000Z');
    expect(calculateExpiryDate('5', 'never', now)).toBe('');
    expect(calculateExpiryDate('0', 'h', now)).toBe('');
});

test('ipToNumber orders addresses numerically', () => {
    expect(ipToNumber('10.0.0.2/32')).toBeLessThan(ipToNumber('10.0.0.10/32'));
    expect(ipToNumber('255.255.255.255/32')).toBe(4294967295);
});

test('formatAverageDuration', () => {
    expect(formatAverageDuration(30 * 60 * 1000)).toBe('30 Mins');
    expect(formatAverageDuration(2 * 60 * 60 * 1000)).toBe('2.0 Hours');
    expect(formatAverageDuration(48 * 60 * 60 * 1000)).toBe('2.0 Days');
});

test('computeKpis ignores expired rows', () => {
    const nowMs = Date.parse('2026-01-01T12:00:00.000Z');
    const kpis = computeKpis(
        [
            row({ expirydate: '' }),
            row({ timestamp: '2026-01-01T10:00:00.000Z', expirydate: '2026-01-01T14:00:00.000Z' }),
            row({ timestamp: '2025-12-31T00:00:00.000Z', expirydate: '2026-01-01T00:00:00.000Z' }),
        ],
        nowMs,
    );
    expect(kpis).toEqual({ totalActive: 2, permanentCount: 1, averageDuration: '4.0 Hours' });
});
