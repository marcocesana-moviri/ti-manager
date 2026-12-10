// Pure helpers shared (verbatim) by @splunk/manual-allow and @splunk/manual-deny.
// Keep the two copies identical until they move to a shared workspace package.

export type DurationUnit = 'm' | 'h' | 'd' | 'never';

export interface IpListRow {
    _key: string;
    ip: string;
    user: string;
    reason: string;
    timestamp: string;
    expirydate: string;
    source?: string;
    target?: string;
}

export interface BulkUploadLine {
    ip: string;
    user: string;
    reason: string;
}

/** Rows created by one Bulk Upload (same file name and same upload timestamp). */
export interface FileListGroup {
    id: string;
    source: string;
    count: number;
    user: string;
    timestamp: string;
    keys: string[];
}

export interface IpListKpis {
    totalActive: number;
    permanentCount: number;
    averageDuration: string;
}

// Same header tokens the backend skips (configs.CSV_HEADERS)
const CSV_HEADER_TOKENS = new Set(['ip', 'ip_address', 'cidr']);
const OCTET = '(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])';
const IPV4_REGEX = new RegExp(`^${OCTET}\\.${OCTET}\\.${OCTET}\\.${OCTET}$`);
const IPV4_CIDR_REGEX = new RegExp(
    `^${OCTET}\\.${OCTET}\\.${OCTET}\\.${OCTET}\\/([0-9]|[1-2][0-9]|3[0-2])$`,
);
const IPV6_PREFIX_REGEX = /^([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$/;
const HEXTET_REGEX = /^[0-9a-f]{1,4}$/;
const HOUR_MS = 60 * 60 * 1000;

/** Parses an IPv6 address (with optional `::` and embedded IPv4 tail) into 8 hextets. */
const parseIpv6 = (address: string): number[] | null => {
    const text = address.toLowerCase();
    const halves = text.split('::');
    if (halves.length > 2) return null;

    const toHextets = (part: string, allowIpv4Tail: boolean): number[] | null => {
        if (part === '') return [];
        const groups = part.split(':');
        const result: number[] = [];
        for (let i = 0; i < groups.length; i += 1) {
            const group = groups[i];
            if (allowIpv4Tail && i === groups.length - 1 && group.includes('.')) {
                if (!IPV4_REGEX.test(group)) return null;
                const [a, b, c, d] = group.split('.').map(Number);
                result.push((a << 8) | b, (c << 8) | d);
            } else if (HEXTET_REGEX.test(group)) {
                result.push(parseInt(group, 16));
            } else {
                return null;
            }
        }
        return result;
    };

    if (halves.length === 1) {
        const all = toHextets(halves[0], true);
        return all && all.length === 8 ? all : null;
    }
    const head = toHextets(halves[0], false);
    const tail = toHextets(halves[1], true);
    if (!head || !tail || head.length + tail.length > 7) return null;
    return [...head, ...new Array(8 - head.length - tail.length).fill(0), ...tail];
};

/**
 * RFC 5952 text form (lowercase, no leading zeros, longest run of 2+ zero groups as `::`,
 * leftmost on ties): identical to Python's `str(ipaddress.IPv6Network(...))` used by the add-on.
 */
const formatIpv6 = (hextets: number[]): string => {
    let bestStart = -1;
    let bestLen = 0;
    for (let i = 0; i < 8;) {
        if (hextets[i] !== 0) {
            i += 1;
        } else {
            let j = i;
            while (j < 8 && hextets[j] === 0) j += 1;
            if (j - i > bestLen) {
                bestStart = i;
                bestLen = j - i;
            }
            i = j;
        }
    }
    const hex = hextets.map((h) => h.toString(16));
    if (bestLen < 2) return hex.join(':');
    const head = hex.slice(0, bestStart).join(':');
    const tail = hex.slice(bestStart + bestLen).join(':');
    return `${head}::${tail}`;
};

/**
 * Canonical CIDR for an IPv4/IPv6 address or network, or null if invalid.
 * A bare address gets /32 (IPv4) or /128 (IPv6). IPv4 text is kept as typed; IPv6 is
 * rewritten in canonical form so duplicates are detected the same way the backend sees them.
 */
export const normalizeCidr = (raw: string): string | null => {
    const value = raw.trim();
    if (!value) return null;
    const [address, prefix, ...rest] = value.split('/');
    if (rest.length > 0) return null;

    if (!address.includes(':')) {
        const cidr = prefix === undefined ? `${address}/32` : value;
        return IPV4_CIDR_REGEX.test(cidr) ? cidr : null;
    }

    const hextets = parseIpv6(address);
    if (!hextets) return null;
    const bits = prefix === undefined ? '128' : prefix;
    if (!IPV6_PREFIX_REGEX.test(bits)) return null;
    return `${formatIpv6(hextets)}/${bits}`;
};

/** True for a valid IPv4 or IPv6 CIDR (prefix length required). */
export const isValidCIDR = (cidr: string): boolean =>
    cidr.includes('/') && normalizeCidr(cidr) !== null;

/** Normalizes valid input; invalid input is returned with a default prefix so it can be reported. */
export const toCidr = (ip: string): string =>
    normalizeCidr(ip) ?? (ip.includes('/') ? ip : `${ip}/32`);

export const parseAndNormalizeIps = (input: string): string[] => {
    const rawIps = input
        .split(/[\s,;]+/)
        .map((ip) => ip.trim())
        .filter((ip) => ip.length > 0)
        .map(toCidr);
    return Array.from(new Set(rawIps));
};

/**
 * Parses a bulk-upload file (one `IP[,User[,Reason...]]` per line).
 * Skips a UTF-8 BOM, blank lines, `#` comments and header rows (ip / ip_address / cidr),
 * matching how the backend reads lookup CSVs.
 */
export const parseBulkUploadLines = (text: string): BulkUploadLine[] => {
    const rows: BulkUploadLine[] = [];
    text.replace(/^\uFEFF/, '')
        .split(/\r?\n/)
        .forEach((rawLine) => {
            const line = rawLine.trim();
            if (!line || line.startsWith('#')) return;

            const [rawIp = '', rawUser = '', ...reasonParts] = line.split(',');
            const ip = rawIp.trim();
            if (!ip || CSV_HEADER_TOKENS.has(ip.toLowerCase())) return;

            rows.push({
                ip: toCidr(ip),
                user: rawUser.trim(),
                reason: reasonParts.join(',').trim(),
            });
        });
    return rows;
};

export const normalizeKey = (cidr: string): string => cidr.replace(/\//g, '_');

export const formatTimestamp = (isoString?: string): string => {
    if (!isoString) return '-';
    const date = new Date(isoString);
    return Number.isNaN(date.getTime()) ? '-' : date.toLocaleString();
};

export const calculateExpiryDate = (val: string, unit: DurationUnit, now = new Date()): string => {
    if (unit === 'never') return '';
    const num = parseInt(val, 10) || 0;
    if (num <= 0) return '';
    const expiry = new Date(now.getTime());
    if (unit === 'm') expiry.setMinutes(expiry.getMinutes() + num);
    if (unit === 'h') expiry.setHours(expiry.getHours() + num);
    if (unit === 'd') expiry.setDate(expiry.getDate() + num);
    return expiry.toISOString();
};

/**
 * String key that orders addresses numerically when compared lexicographically:
 * all IPv4 before all IPv6, then by address, then by prefix length. Invalid values sort last.
 */
export const ipSortKey = (cidr: string): string => {
    const [address = '', prefix = ''] = cidr.split('/');
    const paddedPrefix = prefix.padStart(3, '0');
    if (IPV4_REGEX.test(address)) {
        const hex = address
            .split('.')
            .map((octet) => Number(octet).toString(16).padStart(2, '0'))
            .join('');
        return `4${hex}${paddedPrefix}`;
    }
    const hextets = address.includes(':') ? parseIpv6(address) : null;
    if (hextets) {
        return `6${hextets.map((h) => h.toString(16).padStart(4, '0')).join('')}${paddedPrefix}`;
    }
    return `9${cidr}`;
};

/** Groups Bulk Upload rows by file name + upload timestamp, newest upload first. */
export const groupUploadedLists = (rows: IpListRow[]): FileListGroup[] => {
    const groups = new Map<string, FileListGroup>();
    rows.forEach((row) => {
        if (!row.source) return;
        // Every row of one upload shares the same timestamp, so re-uploading a file with the
        // same name produces a separate group that can be removed independently.
        const id = `${row.source}|${row.timestamp}`;
        let group = groups.get(id);
        if (!group) {
            group = {
                id,
                source: row.source,
                count: 0,
                user: row.user,
                timestamp: row.timestamp,
                keys: [],
            };
            groups.set(id, group);
        }
        group.count += 1;
        group.keys.push(row._key);
    });
    return Array.from(groups.values()).sort(
        (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime(),
    );
};

/** Runs `worker` over `items` with at most `limit` calls in flight; resolves when all are done. */
export const runWithConcurrency = async <T>(
    items: T[],
    limit: number,
    worker: (item: T) => Promise<void>,
): Promise<void> => {
    let next = 0;
    const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
        while (next < items.length) {
            const item = items[next];
            next += 1;
            await worker(item);
        }
    });
    await Promise.all(runners);
};

export const isExpired = (row: Pick<IpListRow, 'expirydate'>, nowMs: number): boolean =>
    !!row.expirydate && new Date(row.expirydate).getTime() <= nowMs;

export const formatAverageDuration = (avgMs: number): string => {
    const avgHours = avgMs / HOUR_MS;
    if (avgHours < 1) return `${(avgHours * 60).toFixed(0)} Mins`;
    if (avgHours > 24) return `${(avgHours / 24).toFixed(1)} Days`;
    return `${avgHours.toFixed(1)} Hours`;
};

/** Single pass over the rows: active count, permanent count and average timed duration. */
export const computeKpis = (rows: IpListRow[], nowMs: number): IpListKpis => {
    let totalActive = 0;
    let permanentCount = 0;
    let totalMs = 0;
    let timedCount = 0;

    rows.forEach((row) => {
        if (isExpired(row, nowMs)) return;
        totalActive += 1;
        if (!row.expirydate) {
            permanentCount += 1;
        } else if (row.timestamp) {
            const start = new Date(row.timestamp).getTime();
            const end = new Date(row.expirydate).getTime();
            if (!Number.isNaN(start) && !Number.isNaN(end) && end > start) {
                totalMs += end - start;
                timedCount += 1;
            }
        }
    });

    return {
        totalActive,
        permanentCount,
        averageDuration: timedCount > 0 ? formatAverageDuration(totalMs / timedCount) : 'N/A',
    };
};
