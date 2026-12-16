// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { useTranslation } from '../../i18n';

type Endpoint = {
    kind: 'socks5' | 'http';
    host: string;
    port: number;
    username: string;
};
type Draft = Omit<Endpoint, 'kind' | 'port'> & {
    kind: Endpoint['kind'] | 'off';
    port: string;
    password: string;
};
const empty: Draft = { kind: 'off', host: '', port: '', username: '', password: '' };
const validPort = (port: string) => /^\d+$/.test(port) && Number(port) > 0 && Number(port) <= 65535;

// Keep the proxy draft separate from AppSettings, which is also published
// through window events. Only the dedicated vault commands receive this data.
export function useTransferProxy(open: boolean) {
    const [saved, setSaved] = useState<Endpoint | null>();
    const [draft, setDraft] = useState<Draft>(empty);
    const [error, setError] = useState('');
    const [dirty, setDirty] = useState(false);

    useEffect(() => {
        let disposed = false;
        setSaved(undefined);
        setError('');
        setDraft(empty);
        setDirty(false);
        if (open) {
            invoke<Endpoint | null>('get_transfer_proxy').then(endpoint => {
                if (disposed) return;
                setSaved(endpoint);
                if (endpoint) setDraft({ ...endpoint, port: String(endpoint.port), password: '' });
            }).catch(reason => { if (!disposed) setError(String(reason)); });
        }
        return () => { disposed = true; };
    }, [open]);

    const update = (patch: Partial<Draft>) => {
        setDraft(previous => {
            if (patch.kind === 'off') return empty;
            const next = { ...previous, ...patch };
            if (patch.kind && (!previous.port || previous.port === (previous.kind === 'http' ? '8080' : '1080'))) {
                next.port = patch.kind === 'http' ? '8080' : '1080';
            }
            // Never carry even an unsaved password over to another endpoint.
            if (patch.password === undefined) next.password = '';
            return next;
        });
        setDirty(true);
    };

    const { kind, host, port, username, password } = draft;
    const canReuse = !!username && saved?.kind === kind && saved.host === host.trim()
        && saved.port === Number(port) && saved.username === username;
    const valid = kind === 'off' || (!!host.trim() && validPort(port)
        && (username ? !!password || canReuse : !password));
    const proxy = kind === 'off' ? null : {
        endpoint: { kind, host: host.trim(), port: Number(port), username }, password,
    };
    const save = async () => {
        if (!dirty) return;
        await invoke('save_transfer_proxy', { proxy });
        setSaved(proxy?.endpoint ?? null);
        setDraft(previous => ({ ...previous, password: '' }));
        setDirty(false);
    };
    return { draft, proxy, saved, error, dirty, valid, canReuse, update, save };
}

type Model = ReturnType<typeof useTransferProxy>;
const field = 'mt-1 w-full rounded-lg border border-gray-300 bg-white px-3 py-2 text-sm text-gray-900 dark:border-gray-600 dark:bg-gray-700 dark:text-gray-100';

export function TransferProxySettings({ model, saving }: { model: Model; saving: boolean }) {
    const t = useTranslation();
    const { draft, proxy, saved, error, valid, canReuse, update } = model;
    const [target, setTarget] = useState('');
    const [port, setPort] = useState('443');
    const [testing, setTesting] = useState(false);
    const [result, setResult] = useState<number | string>();
    useEffect(() => setResult(undefined), [draft, target, port]);

    const test = async () => {
        setTesting(true);
        setResult(undefined);
        try {
            setResult(await invoke<number>('test_transfer_proxy', { proxy, host: target.trim(), port: Number(port) }));
        } catch (reason) {
            setResult(String(reason));
        } finally {
            setTesting(false);
        }
    };

    return <fieldset data-agent="deny" disabled={saving || testing}
        className="space-y-3 rounded-lg border border-gray-200 p-4 text-sm dark:border-gray-700">
        <legend className="px-1 font-medium">{t('settings.transferProxy')}</legend>
        {error ? <p role="alert" className="text-red-500">{error}</p> : saved === undefined ?
            <p>{t('common.loading')}</p> : <>
            <label className="block">{t('connection.protocol')}
                <select className={field} value={draft.kind} onChange={event => update({ kind: event.target.value as Draft['kind'] })}>
                    <option value="off">{t('settings.disabled')}</option>
                    <option value="socks5">SOCKS5</option>
                    <option value="http">HTTP CONNECT</option>
                </select>
            </label>
            <p className="text-xs text-gray-500 dark:text-gray-400">{t('settings.transferProxyDesc')}</p>
            {proxy && <>
                <div className="grid grid-cols-[1fr_6rem] gap-3">
                    <label>{t('settings.host')}
                        <input className={field} value={draft.host} autoComplete="off" spellCheck={false} required
                            onChange={event => update({ host: event.target.value })} />
                    </label>
                    <label>{t('settings.port')}
                        <input className={field} type="number" min={1} max={65535} value={draft.port} required
                            onChange={event => update({ port: event.target.value })} />
                    </label>
                </div>
                <div className="grid grid-cols-2 gap-3">
                    <label>{t('settings.username')} ({t('common.optional')})
                        <input className={field} value={draft.username} autoComplete="off" spellCheck={false}
                            onChange={event => update({ username: event.target.value })} />
                    </label>
                    <label>{t('settings.password')}
                        <input type="password" autoComplete="new-password" className={field} disabled={!draft.username}
                            value={draft.password} placeholder={canReuse ? t('common.saved') : ''}
                            required={!!draft.username && !canReuse} onChange={event => update({ password: event.target.value })} />
                    </label>
                </div>
                <div className="grid grid-cols-[1fr_6rem_auto] items-end gap-3 border-t border-gray-200 pt-3 dark:border-gray-700">
                    <label>{t('transfer.crossProfile.destination')}
                        <input value={target} className={field} autoComplete="off" spellCheck={false}
                            onChange={event => setTarget(event.target.value)} />
                    </label>
                    <label>{t('settings.port')}
                        <input type="number" min={1} max={65535} value={port} className={field}
                            onChange={event => setPort(event.target.value)} />
                    </label>
                    <button type="button" className="rounded-lg border border-blue-500 px-4 py-2 text-blue-600 hover:bg-blue-500/10 disabled:opacity-50 dark:text-blue-400"
                        disabled={!valid || !target.trim() || !validPort(port)} onClick={test}>
                        {testing ? t('settings.checking') : t('ai.settings.test')}
                    </button>
                </div>
                <div role="status" className="text-xs">
                    {typeof result === 'number' ? <span className="text-emerald-600 dark:text-emerald-400">{t('connection.connected')} · {result} ms</span>
                        : result && <span className="text-red-500">{result}</span>}
                </div>
            </>}
        </>}
    </fieldset>;
}
