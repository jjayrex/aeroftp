// @vitest-environment jsdom
// SPDX-License-Identifier: GPL-3.0-or-later
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { ProtocolFields } from '../ProtocolSelector';
import { ProfileTransferProxySettings, TransferProxySettings, useTransferProxy } from './TransferProxySettings';

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn() }));
vi.mock('../../i18n', () => ({ useTranslation: () => (key: string) => key }));
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let host: HTMLDivElement;
let root: Root;
let model: ReturnType<typeof useTransferProxy>;
const endpoint = { kind: 'http', host: 'proxy.example', port: 3128, username: 'test' };

function Panel({ open = true, profileId }: { open?: boolean; profileId?: string }) {
    model = useTransferProxy(open, profileId);
    if (!open) return null;
    return profileId === undefined
        ? <TransferProxySettings model={model} saving={false} />
        : <ProfileTransferProxySettings model={model} saving={false} />;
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
    expect(host.querySelector('fieldset')?.classList.contains('border-0')).toBe(true);
    expect(host.querySelector('select')?.closest('label')?.textContent).toContain('settings.transferProxy');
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

it.each(['socks4', 'socks4a'] as const)('saves and tests %s with an optional ID and no password', async kind => {
    await act(async () => root.render(<Panel />));
    const option = host.querySelector(`option[value="${kind}"]`);
    expect(option?.textContent).toContain(kind === 'socks4' ? 'settings.proxyLocalDns' : 'settings.proxyRemoteDns');
    await act(async () => model.update({ kind, host: 'gateway.example' }));
    expect(model.draft.port).toBe('1080');
    expect(model.valid).toBe(true);
    expect(host.textContent).toContain('settings.proxyUserId');
    expect(host.querySelector('input[type="password"]')).toBeNull();
    await act(async () => model.update({ username: 'operator' }));
    expect(model.valid).toBe(true);
    const proxy = { endpoint: { kind, host: 'gateway.example', port: 1080, username: 'operator' }, password: '' };
    const target = host.querySelectorAll('input')[3];
    await act(async () => {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(target, 'files.example');
        target.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await act(async () => host.querySelector('button')!.click());
    expect(invoke).toHaveBeenLastCalledWith('test_transfer_proxy', { proxy, host: 'files.example', port: 443 });
    await act(async () => model.save());
    expect(invoke).toHaveBeenLastCalledWith('save_transfer_proxy', { proxy });
    expect(model.canReuse).toBe(false);
});

it('keeps SOCKS4a distinct in the profile badge and discards a password when switching versions', async () => {
    vi.mocked(invoke).mockResolvedValueOnce({ ...endpoint, kind: 'socks4a', port: 1080 });
    await act(async () => root.render(<Panel profileId="a" />));
    expect(host.querySelector('button[aria-expanded]')?.textContent).toContain('SOCKS4a');
    expect(model.valid).toBe(true);
    expect(model.canReuse).toBe(false);
    await act(async () => model.update({ kind: 'socks5' }));
    expect(model.valid).toBe(false);
    await act(async () => model.update({ password: 'fixture' }));
    expect(model.valid).toBe(true);
    await act(async () => model.update({ kind: 'socks4' }));
    expect(model.profileEdit('a')).toEqual({
        profileId: 'a', sourceId: 'a', proxy: { endpoint: { ...endpoint, kind: 'socks4', port: 1080 }, password: '' },
    });
    await act(async () => model.update({ kind: 'http' }));
    expect(model.draft.port).toBe('8080');
    expect(model.valid).toBe(false);
});

it('starts new profiles on the global setting without reading or changing the global record', async () => {
    await act(async () => root.render(<Panel profileId="" />));
    expect(host.querySelector('button[aria-expanded]')?.textContent).toContain('settings.useGlobalProxy');
    expect(host.querySelector('option')?.textContent).toBe('settings.useGlobalProxy');
    expect(model.profileEdit('new')).toBeUndefined();
    await act(async () => model.update({ kind: 'http', host: 'proxy.example' }));
    expect(model.profileEdit('new')).toEqual({
        profileId: 'new', proxy: { endpoint: { ...endpoint, username: '', port: 8080 }, password: '' },
    });
    await act(async () => model.save());
    expect(invoke).not.toHaveBeenCalled();
});

it('preserves a saved proxy on copy, clears explicitly and isolates drafts by profile', async () => {
    vi.mocked(invoke).mockResolvedValueOnce(endpoint);
    await act(async () => root.render(<Panel profileId="a" />));
    expect(invoke).toHaveBeenCalledWith('get_transfer_proxy', { profileId: 'a' });
    expect(model.canReuse).toBe(true);
    expect(model.profileEdit('a')).toBeUndefined();
    expect(model.profileEdit('b')).toEqual({
        profileId: 'b', sourceId: 'a', proxy: { endpoint, password: '' },
    });
    await act(async () => model.update({ kind: 'off' }));
    expect(model.profileEdit('a')).toEqual({ profileId: 'a', sourceId: 'a', proxy: null });
    await act(async () => model.update({ kind: 'socks5', username: 'test', host: 'p' }));
    await act(async () => model.update({ password: 'fixture' }));
    await act(async () => root.render(<Panel profileId="b" />));
    expect(model.draft.password).toBe('');
    expect(model.draft.kind).toBe('off');
    expect(model.profileEdit('b')).toBeUndefined();
    expect(invoke).toHaveBeenLastCalledWith('get_transfer_proxy', { profileId: 'b' });
});

it('blocks copying a profile whose proxy cannot be read', async () => {
    vi.mocked(invoke).mockRejectedValueOnce('locked');
    await act(async () => root.render(<Panel profileId="a" />));
    expect(model.valid).toBe(false);
    expect(() => model.profileEdit('b')).toThrow('locked');
});

it('tests an existing override using only the profile ID and the non-secret endpoint', async () => {
    vi.mocked(invoke).mockResolvedValueOnce(endpoint).mockResolvedValueOnce(7);
    await act(async () => root.render(<Panel profileId="a" />));
    const toggle = host.querySelector<HTMLButtonElement>('button[aria-expanded]')!;
    expect(toggle.textContent).toContain('HTTP CONNECT');
    await act(async () => toggle.click());
    const target = host.querySelectorAll('input')[4];
    await act(async () => {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(target, 'ftp.example');
        target.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await act(async () => host.querySelector<HTMLButtonElement>('fieldset button')!.click());
    expect(invoke).toHaveBeenLastCalledWith('test_transfer_proxy', {
        proxy: { endpoint, password: '' }, profileId: 'a', host: 'ftp.example', port: 443,
    });
    expect(host.querySelector('[role=status]')?.textContent).toContain('7 ms');
    expect(model.dirty).toBe(false);
    expect(model.profileEdit('a')).toBeUndefined();
});

it.each(['sftp', 'scp'] as const)('places the proxy below SSH authentication with independent toggles on %s', async protocol => {
    await act(async () => root.render(
        <ProtocolFields protocol={protocol} options={{}} onChange={vi.fn()} onEndpointReset={vi.fn()}
            sshProxySettings={<Panel profileId="a" />} />
    ));
    const [ssh, proxy] = host.querySelectorAll<HTMLButtonElement>('button[aria-expanded]');
    expect(ssh.textContent).toContain('protocol.sshAuth');
    expect(proxy.textContent).toContain('settings.transferProxy');
    expect(host.textContent!.indexOf('protocol.connectionTimeout')).toBeGreaterThan(host.textContent!.indexOf('settings.transferProxy'));
    expect(ssh.querySelector('svg')?.classList.contains('-rotate-90')).toBe(true);
    const arrow = proxy.querySelector('svg:last-child')!;
    expect(arrow.classList.contains('ml-auto')).toBe(true);
    expect(arrow.classList.contains('rotate-180')).toBe(false);
    expect(host.querySelector('fieldset')?.closest('[hidden]')).not.toBeNull();
    await act(async () => proxy.click());
    expect(proxy.getAttribute('aria-expanded')).toBe('true');
    expect(arrow.classList.contains('rotate-180')).toBe(true);
    expect(host.querySelector('fieldset')?.closest('[hidden]')).toBeNull();
    expect(ssh.getAttribute('aria-expanded')).toBe('false');
    await act(async () => model.update({ kind: 'socks5', host: 'proxy.example' }));
    await act(async () => ssh.click());
    await act(async () => proxy.click());
    expect(ssh.getAttribute('aria-expanded')).toBe('true');
    expect(proxy.getAttribute('aria-expanded')).toBe('false');
    expect(arrow.classList.contains('rotate-180')).toBe(false);
    expect(proxy.textContent).toContain('SOCKS5');
    expect(model.draft.host).toBe('proxy.example');
});

it('ignores a late response from a different profile', async () => {
    let finish!: (value: typeof endpoint) => void;
    vi.mocked(invoke).mockReturnValueOnce(new Promise(resolve => { finish = resolve; }));
    await act(async () => root.render(<Panel profileId="a" />));
    expect(model.valid).toBe(false);
    await act(async () => root.render(<Panel profileId="b" />));
    await act(async () => finish(endpoint));
    expect(model.valid).toBe(true);
    expect(model.draft.kind).toBe('off');
    expect(model.profileEdit('b')).toBeUndefined();
});
