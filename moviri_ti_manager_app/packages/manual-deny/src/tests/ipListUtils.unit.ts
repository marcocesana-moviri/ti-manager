import {
    calculateExpiryDate,
    computeKpis,
    formatAverageDuration,
    groupUploadedLists,
    IpListRow,
    ipSortKey,
    isValidCIDR,
    normalizeKey,
    parseAndNormalizeIps,
    normalizeCidr,
    parseBulkUploadLines,
    runWithConcurrency,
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

describe('IPv6 support', () => {
    // Expected values produced by Python's ipaddress, as used by the add-on
    test.each([
        ['2001:DB8:0:0:0:0:0:1', '2001:db8::1/128'],
        ['2001:db8::/32', '2001:db8::/32'],
        ['2001:0db8:0000:0000:0001:0000:0000:0001', '2001:db8::1:0:0:1/128'],
        ['::', '::/128'],
        ['1::', '1::/128'],
        ['::ffff:192.0.2.1', '::ffff:c000:201/128'],
        ['2001:db8:0:1:1:1:1:1', '2001:db8:0:1:1:1:1:1/128'],
        ['fe80:0:0:1:0:0:0:1', 'fe80:0:0:1::1/128'],
    ])('normalizes %s to %s', (input, expected) => {
        expect(normalizeCidr(input)).toBe(expected);
        expect(isValidCIDR(expected)).toBe(true);
    });

    test.each([
        '2001:db8::1::1',
        '2001:db8::/129',
        '12345::1',
        'gggg::1',
        '1:2:3:4:5:6:7:8:9',
        '::/',
    ])('rejects %s', (input) => expect(normalizeCidr(input)).toBeNull());

    test('parsing produces canonical IPv6 so duplicates match the backend form', () => {
        expect(parseAndNormalizeIps('2001:DB8::1, 2001:db8:0::1/128')).toEqual(['2001:db8::1/128']);
    });
});

test('ipSortKey orders IPv4 numerically, then IPv6, then invalid values', () => {
    const values = [
        '2001:db8::1/128',
        'garbage',
        '10.0.0.10/32',
        '10.0.0.2/32',
        '::1/128',
        '10.0.0.2/24',
    ];
    expect([...values].sort((a, b) => (ipSortKey(a) < ipSortKey(b) ? -1 : 1))).toEqual([
        '10.0.0.2/24',
        '10.0.0.2/32',
        '10.0.0.10/32',
        '::1/128',
        '2001:db8::1/128',
        'garbage',
    ]);
});

test('groupUploadedLists keeps re-uploads of the same file name separate', () => {
    const groups = groupUploadedLists([
        row({ _key: 'a', source: 'iocs.csv', timestamp: '2026-01-01T00:00:00.000Z' }),
        row({ _key: 'b', source: 'iocs.csv', timestamp: '2026-01-01T00:00:00.000Z' }),
        row({ _key: 'c', source: 'iocs.csv', timestamp: '2026-02-01T00:00:00.000Z' }),
        row({ _key: 'd' }),
    ]);
    expect(groups.map((g) => [g.source, g.keys])).toEqual([
        ['iocs.csv', ['c']],
        ['iocs.csv', ['a', 'b']],
    ]);
    expect(new Set(groups.map((g) => g.id)).size).toBe(2);
});

test('runWithConcurrency processes every item with bounded parallelism', async () => {
    let inFlight = 0;
    let maxInFlight = 0;
    const done: number[] = [];
    await runWithConcurrency([1, 2, 3, 4, 5, 6, 7], 3, async (item) => {
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
        await new Promise((resolve) => {
            setTimeout(resolve, 5);
        });
        done.push(item);
        inFlight -= 1;
    });
    expect(done.sort()).toEqual([1, 2, 3, 4, 5, 6, 7]);
    expect(maxInFlight).toBe(3);
});

test('runWithConcurrency handles an empty list', async () => {
    await expect(runWithConcurrency([], 4, async () => undefined)).resolves.toBeUndefined();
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
