import React from 'react';
import { render, screen } from '@testing-library/react';

import ManualDeny from '../ManualDeny';

const jsonResponse = (body: unknown) =>
    Promise.resolve({
        ok: true,
        json: () => Promise.resolve(body),
        text: () => Promise.resolve(''),
    });

const ROWS = [
    {
        _key: '1.2.3.4_32',
        ip: '1.2.3.4/32',
        user: 'alice',
        reason: 'scanner',
        timestamp: '2026-01-01T00:00:00.000Z',
        expirydate: '',
        target: 'F5',
    },
];

beforeEach(() => {
    globalThis.fetch = jest.fn((url: string) =>
        url.includes('current-context')
            ? jsonResponse({ entry: [{ content: { username: 'alice' } }] })
            : jsonResponse(ROWS),
    ) as unknown as typeof fetch;
});

test('loads the denylist with stable KV Store pagination and renders rows', async () => {
    render(<ManualDeny />);

    expect(await screen.findByTestId('greeting')).toHaveTextContent(
        'Threat Intelligence IP Denylist',
    );
    expect(screen.getByText('1.2.3.4/32')).toBeInTheDocument();

    const kvCall = (globalThis.fetch as jest.Mock).mock.calls
        .map(([url]) => url as string)
        .find((url) => url.includes('/storage/collections/data/manual_denylist'));
    expect(kvCall).toContain('sort=_key');
});
