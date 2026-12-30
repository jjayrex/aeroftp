// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { Network } from 'lucide-react';
import type { ProfileProxyEdit } from '../../utils/userPartitions';
import { useTranslation } from '../../i18n';
import { ProfileSectionToggle } from '../common/ProfileSectionToggle';

type Endpoint = NonNullable<ProfileProxyEdit['proxy']>['endpoint'];
type Draft = Omit<Endpoint, 'kind' | 'port'> & {
    kind: Endpoint['kind'] | 'off';
    port: string;
    password: string;
};
const empty: Draft = { kind: 'off', host: '', port: '', username: '', password: '' };
const proxyNames = { socks4: 'SOCKS4', socks4a: 'SOCKS4a', socks5: 'SOCKS5', http: 'HTTP CONNECT' };
const usesUserId = (kind: Draft['kind']) => kind === 'socks4' || kind === 'socks4a';
const validPort = (port: string) => /^\d+$/.test(port) && Number(port) > 0 && Number(port) <= 65535;

// Keep the proxy draft separate from AppSettings, which is also published
// through window events. Only the dedicated vault commands receive this data.
// An empty profile ID is a new, unsaved profile. Only an omitted ID
// addresses the global setting.
export function useTransferProxy(open: boolean, profileId?: string) {
    const isProfile = profileId !== undefined;
    const [loadedId, setLoadedId] = useState<string>();
    const [saved, setSaved] = useState<Endpoint | null>();
    const [draft, setDraft] = useState<Draft>(empty);
    const [error, setError] = useState('');
    const [dirty, setDirty] = useState(false);

    useEffect(() => {
        let disposed = false;
        setLoadedId(profileId);
        setSaved(undefined);
        setError('');
        setDraft(empty);
        setDirty(false);
        if (open && profileId === '') {
            setSaved(null);
        } else if (open) {
            const load = profileId
                ? invoke<Endpoint | null>('get_transfer_proxy', { profileId })
                : invoke<Endpoint | null>('get_transfer_proxy');
            load.then(endpoint => {
                if (disposed) return;
                setSaved(endpoint);
                if (endpoint) setDraft({ ...endpoint, port: String(endpoint.port), password: '' });
            }).catch(reason => { if (!disposed) setError(String(reason)); });
        }
        return () => { disposed = true; };
    }, [open, profileId]);

    const update = (patch: Partial<Draft>) => {
        setDraft(previous => {
            if (patch.kind === 'off') return empty;
            const next = { ...previous, ...patch };
            if (patch.kind && (!previous.port || previous.port === (previous.kind === 'http' ? '8080' : '1080'))) {
                next.port = patch.kind === 'http' ? '8080' : '1080';
            }
            // Never carry even an unsaved password over to another endpoint.
            if (patch.password === undefined || usesUserId(next.kind)) next.password = '';
            return next;
        });
        setDirty(true);
    };

    const { kind, host, port, username, password } = draft;
    const userIdOnly = usesUserId(kind);
    const canReuse = !userIdOnly && !!username && saved?.kind === kind && saved.host === host.trim()
        && saved.port === Number(port) && saved.username === username;
    const ready = loadedId === profileId && saved !== undefined;
    const validAuth = userIdOnly || (username ? !!password || canReuse : !password);
    const valid = !open || (!isProfile && !dirty) || (ready && (kind === 'off' || (!!host.trim() && validPort(port)
        && validAuth)));
    const proxy = kind === 'off' ? null : {
        endpoint: { kind, host: host.trim(), port: Number(port), username }, password,
    };
    const profileEdit = (target: string): ProfileProxyEdit | undefined => {
        if (!isProfile || !open) return;
        if (!valid) throw new Error(error || 'Invalid profile proxy settings.');
        // Save as new and mode conversion must copy even an unchanged override.
        if (!dirty && (!proxy || profileId === target)) return;
        return { profileId: target, sourceId: profileId || undefined, proxy };
    };
    const save = async () => {
        if (isProfile || !dirty || !valid) return;
        await invoke('save_transfer_proxy', { proxy });
        setSaved(proxy?.endpoint ?? null);
        setDraft(previous => ({ ...previous, password: '' }));
        setDirty(false);
    };
    return { draft, proxy, saved, error, dirty, valid, canReuse, userIdOnly, update, save, profileId, profileEdit };
}

type Model = ReturnType<typeof useTransferProxy>;

type Props = { model: Model; saving: boolean };

export function ProfileTransferProxySettings({ model, saving }: Props) {
    const t = useTranslation();
    const [open, setOpen] = useState(false);
    const label = model.saved === undefined ? t('common.loading')
        : model.draft.kind === 'off' ? t('settings.useGlobalProxy')
        : proxyNames[model.draft.kind];
    return <div data-agent="deny" className="min-w-0">
        <ProfileSectionToggle
            icon={Network}
            label={t('settings.transferProxy')}
            open={open}
            onToggle={() => setOpen(!open)}
            badge={model.valid && model.proxy ? label : undefined}
            hint={(
                <span className={model.error || (model.saved !== undefined && !model.valid)
                    ? 'truncate text-xs text-red-500' : 'truncate text-xs font-normal text-gray-500 dark:text-gray-400'}>
                    {model.error || label}
                </span>
            )}
        >
            <TransferProxySettings model={model} saving={saving} />
        </ProfileSectionToggle>
    </div>;
}

export function TransferProxySettings({ model, saving }: Props) {
    const t = useTranslation();
    const { draft, proxy, saved, error, valid, canReuse, userIdOnly, update, profileId } = model;
    const field = profileId === undefined
        ? 'mt-1 w-full rounded-lg border border-gray-300 bg-white px-3 py-2 text-sm font-normal text-gray-900 dark:border-gray-600 dark:bg-gray-700 dark:text-gray-100'
        : 'mt-1.5 w-full px-4 py-2.5 bg-gray-50 dark:bg-gray-700 border border-gray-300 dark:border-gray-600 rounded-lg text-sm font-normal';
    const [target, setTarget] = useState('');
    const [port, setPort] = useState('443');
    const [testing, setTesting] = useState(false);
    const [result, setResult] = useState<number | string>();
    useEffect(() => setResult(undefined), [draft, target, port]);

    const test = async () => {
        setTesting(true);
        setResult(undefined);
        try {
            setResult(await invoke<number>('test_transfer_proxy', { proxy, host: target.trim(), port: Number(port), ...(profileId ? { profileId } : {}) }));
        } catch (reason) {
            setResult(String(reason));
        } finally {
            setTesting(false);
        }
    };

    return <fieldset data-agent="deny" disabled={saving || testing} aria-label={t('settings.transferProxy')}
        className="min-w-0 space-y-3 border-0 p-0 text-sm [&_label]:font-medium">
        {error ? <p role="alert" className="text-red-500">{error}</p> : saved === undefined ?
            <p>{t('common.loading')}</p> : <>
            <label className="block">{profileId === undefined ? t('settings.transferProxy') : t('connection.protocol')}
                <select className={field} value={draft.kind} onChange={event => update({ kind: event.target.value as Draft['kind'] })}>
                    <option value="off">{profileId === undefined ? t('settings.disabled') : t('settings.useGlobalProxy')}</option>
                    <option value="socks4">{proxyNames.socks4} · {t('settings.proxyLocalDns')}</option>
                    <option value="socks4a">{proxyNames.socks4a} · {t('settings.proxyRemoteDns')}</option>
                    <option value="socks5">{proxyNames.socks5} · {t('settings.proxyRemoteDns')}</option>
                    <option value="http">{proxyNames.http}</option>
                </select>
            </label>
            <p className="text-xs text-gray-500 dark:text-gray-400">{t('settings.transferProxyDesc')}</p>
            {proxy && <>
                <div className="grid grid-cols-[minmax(0,1fr)_6rem] gap-3">
                    <label>{t('settings.host')}
                        <input className={field} value={draft.host} autoComplete="off" spellCheck={false} required
                            onChange={event => update({ host: event.target.value })} />
                    </label>
                    <label>{t('settings.port')}
                        <input className={field} type="number" min={1} max={65535} value={draft.port} required
                            onChange={event => update({ port: event.target.value })} />
                    </label>
                </div>
                <div className={userIdOnly ? 'grid min-w-0' : 'grid min-w-0 grid-cols-2 gap-3'}>
                    <label>{userIdOnly ? t('settings.proxyUserId') : t('settings.username')} ({t('common.optional')})
                        <input className={field} value={draft.username} autoComplete="off" spellCheck={false}
                            onChange={event => update({ username: event.target.value })} />
                    </label>
                    {!userIdOnly && <label>{t('settings.password')}
                        <input type="password" autoComplete="new-password" className={field} disabled={!draft.username}
                            value={draft.password} placeholder={canReuse ? t('common.saved') : ''}
                            required={!!draft.username && !canReuse} onChange={event => update({ password: event.target.value })} />
                    </label>}
                </div>
                <div className="grid grid-cols-[minmax(0,1fr)_5rem_auto] items-end gap-3 border-t border-gray-200 pt-3 dark:border-gray-700">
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
