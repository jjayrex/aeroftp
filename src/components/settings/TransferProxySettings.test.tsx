// @vitest-environment jsdom
// SPDX-License-Identifier: GPL-3.0-or-later
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { TransferProxySettings, useTransferProxy } from './TransferProxySettings';

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn() }));
vi.mock('../../i18n', () => ({ useTranslation: () => (key: string) => key }));
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let host: HTMLDivElement;
let root: Root;
let model: ReturnType<typeof useTransferProxy>;
const endpoint = { kind: 'http', host: 'proxy.example', port: 3128, username: 'test' };

function Panel({ open = true }: { open?: boolean }) {
    model = useTransferProxy(open);
    return open ? <TransferProxySettings model={model} saving={false} /> : null;
}

beforeEach(() => {
    vi.mocked(invoke).mockReset().mockResolvedValue(null);
    host = document.createElement('div');
    document.body.append(host);
    root = createRoot(host);
});
afterEach(async () => {
    await act(async () => root.unmount());
    host.remove();
});

it('tests the current draft without saving and sends only the proxy record on save', async () => {
    await act(async () => root.render(<Panel />));
    expect(model.dirty).toBe(false);
    await act(async () => model.update({ kind: 'socks5' }));
    expect(model.draft.port).toBe('1080');
    expect(model.valid).toBe(false);
    await act(async () => model.update({ host: 'proxy.example', username: 'test' }));
    expect(model.valid).toBe(false);
    await act(async () => model.update({ password: 'fixture' }));
    expect(model.valid).toBe(true);
    const target = host.querySelectorAll('input')[4];
    await act(async () => {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(target, 'files.example');
        target.dispatchEvent(new Event('input', { bubbles: true }));
    });
    vi.mocked(invoke).mockResolvedValueOnce(14);
    await act(async () => host.querySelector('button')!.click());
    const proxy = { endpoint: { ...endpoint, kind: 'socks5', port: 1080 }, password: 'fixture' };
    expect(invoke).toHaveBeenLastCalledWith('test_transfer_proxy', { proxy, host: 'files.example', port: 443 });
    expect(host.querySelector('[role=status]')?.textContent).toContain('14 ms');
    expect(model.dirty).toBe(true);
    await act(async () => model.save());
    expect(invoke).toHaveBeenLastCalledWith('save_transfer_proxy', { proxy });
    expect(model.draft.password).toBe('');
    expect(model.dirty).toBe(false);
    expect(localStorage.length).toBe(0);
});

it('never carries a password to another endpoint, clears on close and disables explicitly', async () => {
    vi.mocked(invoke).mockResolvedValueOnce(endpoint);
    await act(async () => root.render(<Panel />));
    expect(model.canReuse).toBe(true);
    expect(model.draft.password).toBe('');
    await act(async () => model.update({ password: 'fixture' }));
    await act(async () => model.update({ port: '8080' }));
    expect(model.draft.password).toBe('');
    expect(model.canReuse).toBe(false);
    expect(model.valid).toBe(false);
    await act(async () => model.update({ password: 'new' }));
    await act(async () => root.render(<Panel open={false} />));
    expect(model.draft.password).toBe('');
    expect(invoke).toHaveBeenCalledTimes(1);
    vi.mocked(invoke).mockResolvedValueOnce(endpoint);
    await act(async () => root.render(<Panel />));
    await act(async () => model.update({ kind: 'off' }));
    await act(async () => model.save());
    expect(invoke).toHaveBeenLastCalledWith('save_transfer_proxy', { proxy: null });
});

it('does not silently replace an unreadable saved configuration', async () => {
    vi.mocked(invoke).mockRejectedValueOnce('locked');
    await act(async () => root.render(<Panel />));
    expect(host.querySelector('[role=alert]')?.textContent).toBe('locked');
    expect(host.querySelector('select')).toBeNull();
    await act(async () => model.save());
    expect(invoke).toHaveBeenCalledTimes(1);
});
