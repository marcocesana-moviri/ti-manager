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

export interface IpListKpis {
    totalActive: number;
    permanentCount: number;
    averageDuration: string;
}

// Same header tokens the backend skips (configs.CSV_HEADERS)
const CSV_HEADER_TOKENS = new Set(['ip', 'ip_address', 'cidr']);
const OCTET = '(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])';
const CIDR_REGEX = new RegExp(
    `^${OCTET}\\.${OCTET}\\.${OCTET}\\.${OCTET}\\/([0-9]|[1-2][0-9]|3[0-2])$`,
);
const HOUR_MS = 60 * 60 * 1000;

export const isValidCIDR = (cidr: string): boolean => CIDR_REGEX.test(cidr);

export const toCidr = (ip: string): string => (ip.includes('/') ? ip : `${ip}/32`);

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

export const ipToNumber = (cidr: string): number => {
    const [ip] = cidr.split('/');
    if (!ip) return 0;
    return ip.split('.').reduce((acc, octet) => (acc << 8) + parseInt(octet, 10), 0) >>> 0;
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
