<script>
  import { onMount } from 'svelte'
  import { EventsOn, OnFileDrop, OnFileDropOff, BrowserOpenURL } from '../../wailsjs/runtime/runtime.js'
  import { app, Go, run, boardState, fmtBytes, fmtUsage, fmtAgo, shortPort, refreshStatus, askUnlock, go, changed, copyVia, isUnlocking, contentStamp, overWifi } from '../lib/store.svelte.js'
  import { resource } from '../lib/resource.svelte.js'
  import { unlockVault, lockVault, lockAllVaults, renameVault, forgetVault, changeVaultPassword, newKeyfile, expandVault, openVaultPath, openVaultFile, moveVaultToServer, deleteVault, openServerVault, openElsewhere, serverVaultBusy, serverVaultMenu, otherBoards, chooseBoard } from '../lib/vaults.js'
  import { remote, loadServerVaults } from '../lib/serverVaults.svelte.js'
  import * as actions from '../lib/actions.js'
  import { siteUrl, changeUrl } from '../lib/site.js'
  import { sealedRow, openSealedFile, dropFiles, web } from '../lib/files.js'
  import Icon from '../lib/ui/Icon.svelte'
  import Brand from '../lib/ui/Brand.svelte'
  import { brandFor } from '../lib/brands.js'
  import Menu from '../lib/ui/Menu.svelte'
  import Spinner from '../lib/ui/Spinner.svelte'
  import Busy from '../lib/ui/Busy.svelte'
  import PageHead from '../lib/ui/PageHead.svelte'
  import Locked from '../lib/ui/Locked.svelte'
  import VeraCryptUpdate from '../lib/ui/VeraCryptUpdate.svelte'
  import Live from '../lib/ui/Live.svelte'
  import Empty from '../lib/ui/Empty.svelte'
  import Home from './Home.svelte'
  import Offline from '../lib/ui/Offline.svelte'
  import PasswordCheck from './PasswordCheck.svelte'
  import { tr } from '../lib/i18n.js'

  let phase = $derived(boardState())
  let unlocked = $derived(phase === 'unlocked')
  let reachable = $derived(phase === 'locked' || phase === 'unlocked')
  let query = $state('')
  let index = $state(-1)
  let copied = $state('')
  let now = $state(Date.now())
  let fetched = $state(Date.now())
  let searchBox

  const titles = { home: 'Home', vaults: 'Vaults', codes: 'Passwords & 2FA', keys: 'Static keys', ssh: 'SSH keys', rsa: 'Keys & certs', passkeys: 'Passkeys' }
  const inTab = { home: ['vaults', 'accounts', 'codes', 'keys', 'ssh', 'files'], vaults: ['vaults', 'files', 'keyfiles'], codes: ['accounts', 'codes'], keys: ['keys'], ssh: ['ssh'], rsa: ['rsa'], passkeys: ['passkeys'] }
  let tab = $derived(app.tab in inTab ? app.tab : 'home')
  let vsub = $derived(['files', 'keyfiles'].includes(app.vaultTab) ? app.vaultTab : 'vaults')
  const wants = (id) => (tab === 'vaults' ? id === vsub : inTab[tab].includes(id))
  let deviceState = $derived(app.devices.map((d) => `${d.id}:${d.unlocked}`).join(','))
  const vaults = resource('vaults', () => Go.ListVaults(), { stamp: () => [app.status.serial, phase, deviceState, contentStamp()].join(), every: 60000, ready: () => tab === 'vaults' || tab === 'home' })
  const accounts = resource('accounts', () => Go.ListAccounts(), { stamp: contentStamp, ready: () => unlocked && !!app.status.accounts && wants('accounts') })
  const slots = resource('slots', () => Go.ListTOTPSlots(), { stamp: contentStamp, ready: () => unlocked && !!app.status.slots && wants('codes') })
  const keys = resource('keys', () => Go.ListStaticKeys(), { stamp: contentStamp, ready: () => unlocked && wants('keys') })
  const ssh = resource('ssh', () => Go.ListSSHKeys(), { stamp: () => phase + contentStamp(), ready: () => reachable && actions.canSSH() && wants('ssh') })
  const rsa = resource('rsa', () => Go.ListRSAKeys(), { stamp: contentStamp, ready: () => unlocked && !!app.status.rsaKeys && wants('rsa') })
  const vmKeys = resource('vmkeys', () => Go.VMKeyfiles(), { stamp: contentStamp, ready: () => unlocked && wants('keyfiles') })
  const files = resource('keyfiles', () => Go.ListDataObjects(), { stamp: contentStamp, ready: () => unlocked && wants('keyfiles') })
  const sealed = resource('files', () => Go.ListSealedFiles(), { watch: () => '', every: 60000, ready: () => tab === 'home' || (tab === 'vaults' && vsub === 'files') })
  const passkeys = resource('passkeys', async () => {
    const devices = (await Go.ListPasskeyDevices()) ?? []
    const device = devices.find((d) => d.port === app.devices.find((x) => x.active)?.port) ?? devices[0]
    if (!device) return []
    if (device.error) throw device.error
    return ((await Go.ListPasskeys(device.port)) ?? []).map((c) => ({ ...c, port: device.port }))
  }, { stamp: contentStamp, ready: () => reachable && wants('passkeys') })

  $effect(() => { slots.data; accounts.data; fetched = Date.now() })
  const withUsage = (text, u) => [text, fmtUsage(u)].filter(Boolean).join(' · ')
  $effect(() => { query; tab; index = query ? 0 : -1 })
  // Passwords stay folded shut until asked for, so that a shared screen does
  // not show them; leaving the page folds them again.
  let unfolded = $state({ accounts: false, codes: false })
  $effect(() => { tab; query = ''; unfolded = { accounts: false, codes: false }; accOpen = new Set() })
  $effect(() => {
    const path = app.openRequest
    if (!path) return
    app.openRequest = null
    openVaultPath(path)
  })

  // A server vault that is not open here is shown from the server's own list.
  let known = $derived((vaults.data ?? []).filter((v) => !v.server || v.mounted || app.busy[v.id]))
  let localRows = $derived(known.filter((v) => v.own))
  let showOthers = $state(false)
  let otherRows = $derived(otherBoards(known.filter((v) => !v.own), (v) => v.mounted).flatMap((b) => [{
    note: true, id: 'ob' + b.board, icon: 'chip', title: b.board, press: null,
    sub: [`${b.count} vault${b.count === 1 ? '' : 's'}`, b.open.length ? `${b.open.length} open` : '', b.device ? '' : 'not connected'].filter(Boolean).join(' · '),
    button: b.device ? { label: 'Choose', run: () => chooseBoard(b.device) } : { label: showOthers ? 'Hide' : 'Show', run: () => (showOthers = !showOthers) },
    menu: b.open.map((v) => ({ icon: 'lock', label: `Lock ${v.name}`, run: () => lockVault(v) })),
  }, ...(showOthers && !b.device ? known.filter((v) => !v.own && v.board === b.board).map(vaultRow) : [])]))
  let remoteRows = $derived.by(() => {
    if (!unlocked) return []
    const menu = [{ icon: 'server', label: 'Show on Servers page', run: () => go('servers') }]
    const retry = { label: 'Retry', run: loadServerVaults }
    if (!remote.listed) return [{ note: true, id: 'sl', icon: 'server', title: 'Servers', sub: 'Looking for vaults on your servers…', busy: true, press: null, menu }]
    if (remote.error && !remote.servers.length) return [{ note: true, id: 'se', icon: 'server', title: 'Servers', sub: `Could not read your servers: ${tr(remote.error)}`, tone: 'text-warn', press: null, button: retry, menu }]
    return remote.servers.flatMap((s) => {
      if (s.items) return [...s.items.filter((c) => !localRows.some((l) => l.server === s.id && l.serverItem === c.id)).map((c) => serverVaultRow(s, c)), ...(s.folders ?? []).map((f) => folderRow(s, f))]
      if (s.loading) return [{ note: true, id: 'sl' + s.id, icon: 'server', title: s.name, sub: 'Fetching vaults from the server…', busy: true, press: null, menu }]
      return [{ note: true, id: 'se' + s.id, icon: 'server', title: s.name, sub: `Could not get the vaults from this server: ${tr(s.error)}`, tone: 'text-warn', press: null, button: retry, menu }]
    })
  })
  function serverVaultRow(s, c) {
    const busy = serverVaultBusy(s, c)
    const elsewhere = openElsewhere(c)
    const run = () => openServerVault(s, c)
    return {
      id: 'sv' + s.id + c.id, icon: 'disk', title: c.name, busy,
      sub: busy ? 'Working on the server…' : `On ${s.name} · ${fmtBytes(c.size)}${elsewhere ? ` · open on ${c.owner.pc || 'another computer'}` : ''}${c.error ? ` · ${tr(c.error)}` : ''}`,
      tone: elsewhere || c.error ? 'text-warn' : '',
      button: { label: elsewhere ? 'Take over' : 'Unlock', run, primary: !elsewhere, disabled: !app.status.connected || isUnlocking() },
      press: app.status.connected && !busy ? run : null,
      menu: [...serverVaultMenu(s, c), { icon: 'server', label: 'Show on Servers page', run: () => showServer(s) }],
    }
  }
  const showServer = (s, folder) => { go('servers'); app.serverRequest = { server: s.id, folder } }
  function folderRow(s, f) {
    const run = () => showServer(s, f)
    return { id: 'sf' + s.id + f.id, icon: 'folder', title: f.name, sub: f.error || `Shared folder vault on ${s.name}`, tone: f.error ? 'text-warn' : '', press: run,
      button: { label: 'Browse', run }, menu: [{ icon: 'server', label: 'Show on Servers page', run: () => showServer(s) }] }
  }

  onMount(() => {
    const off = EventsOn('vaults:changed', () => vaults.reload())
    const offFiles = EventsOn('files:changed', () => sealed.reload())
    const timer = setInterval(() => {
      now = Date.now()
      if (!slots.loading && (slots.data ?? []).some((s) => s.kind === 'totp' && s.remaining - Math.floor((now - fetched) / 1000) <= 0)) slots.reload()
      if (!accounts.loading && (accounts.data ?? []).some((a) => a.hasTotp && a.remaining - Math.floor((now - fetched) / 1000) <= 0)) accounts.reload()
    }, 1000)
    return () => { off(); offFiles(); clearInterval(timer) }
  })
  $effect(() => {
    if (web || tab !== 'vaults' || vsub !== 'files') return
    OnFileDrop((x, y, paths) => dropFiles(paths), true)
    return OnFileDropOff
  })

  async function copy(id, fn) {
    if (!(await copyVia(fn))) return
    copied = id
    setTimeout(() => { if (copied === id) copied = '' }, 1500)
  }

  function vaultRow(v) {
    const at = v.server && remote.servers.find((s) => s.id === v.server)
    const there = at?.items?.find((c) => c.id === v.serverItem)
    const id = 'v' + v.id
    const keyfile = (files.data ?? []).find((o) => o.fid === v.keyfileFid)
    const opened = app.status.usage && keyfile?.usage?.lastUsed ? ` · opened ${fmtAgo(keyfile.usage.lastUsed)}` : ''
    return {
      live: v.server && v.mounted && !app.busy[v.id] ? { server: v.server, id: v.serverItem } : null,
      id, icon: v.mounted ? 'unlock' : 'disk', title: v.name, busy: app.busy[v.id],
      sub: v.server && !app.busy[v.id] ? (v.mounted ? `Live on ${at?.name ?? 'the server'}` : 'On a server') + (there ? ` · ${fmtBytes(there.size)}` : '') : app.busy[v.id] ? (v.mounted ? 'Locking…' : overWifi() ? 'Fetching the keyfile over Wi-Fi and opening…' : 'Fetching the keyfile and opening…') : !v.exists ? 'File missing' : v.mounted ? `Open · ${fmtBytes(v.size)}` : `${fmtBytes(v.size)}${v.hasPassword ? ' · password' : ''}${opened}`,
      tone: !v.exists ? 'text-warn' : v.mounted ? 'text-ok' : '',
      button: v.mounted ? { label: 'Lock', run: () => lockVault(v) } : { label: 'Unlock', run: () => unlockVault(v), primary: true, disabled: !v.exists || !app.status.connected || isUnlocking() },
      press: v.mounted ? () => Go.OpenPath(v.mountPoint) : v.exists && app.status.connected ? () => unlockVault(v) : null,
      menu: v.server ? [
        ...(there ? serverVaultMenu(at, { ...there, mounted: v.mounted, mountPoint: v.mountPoint, vaultId: v.id }) : v.mounted ? [{ icon: 'folder', label: 'Open folder', run: () => Go.OpenPath(v.mountPoint) }] : []),
        { icon: 'server', label: 'Show on Servers page', run: () => showServer({ id: v.server }) },
      ] : [
        ...(v.mounted ? [{ icon: 'folder', label: 'Open folder', run: () => Go.OpenPath(v.mountPoint) }] : []),
        ...(v.exists ? [{ icon: 'file', label: 'Show file', run: () => run(() => Go.RevealVault(v.id)) }] : []),
        { icon: 'edit', label: 'Rename', run: () => renameVault(v) },
        ...(v.exists ? [{ icon: 'password', label: v.hasPassword ? 'Change password' : 'Add password', run: () => changeVaultPassword(v) }, { icon: 'key', label: 'New keyfile', run: () => newKeyfile(v) }, { icon: 'disk', label: 'Expand vault', run: () => expandVault(v) }] : []),
        ...(v.exists && unlocked ? [{ icon: 'upload', label: 'Put on a server', run: () => moveVaultToServer(v) }] : []),
        ...(!v.mounted ? [{ icon: 'x', label: 'Remove from list', run: () => forgetVault(v) }] : []),
        ...(v.exists ? [{ icon: 'trash', label: 'Delete', danger: true, run: () => deleteVault(v) }] : []),
      ],
    }
  }
  function slotRow(s) {
    const id = 's' + s.id
    const totp = s.kind === 'totp'
    const left = totp ? Math.max(0, s.remaining - Math.floor((now - fetched) / 1000)) : 0
    const press = () => copy(id, () => Go.CopySlot(s.id))
    return {
      id, icon: totp ? 'clock' : 'password', title: s.label, press, copyable: true,
      sub: totp ? (left > 0 ? `${left} s` : 'Updating…') : `Password · ${s.length} characters`,
      code: totp ? s.code : null, stale: totp && left <= 0, progress: totp ? left / s.period : null,
      menu: [{ icon: 'copy', label: 'Copy', run: press }, { icon: 'edit', label: 'Edit', run: () => (app.sheet = { type: 'slot', slot: s }) }, { icon: 'trash', label: 'Delete', danger: true, run: () => actions.removeSlot(s) }],
    }
  }
  let accGroup = $state(localStorage.getItem('accGroup')?.replace('folder', 'tag') || 'site')
  let accOpen = $state(new Set())
  let accLimit = $state(100)
  $effect(() => { localStorage.setItem('accGroup', accGroup) })
  $effect(() => { query; accGroup; accLimit = 100 })
  const SECOND = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac'])
  function siteOf(a) {
    const raw = (a.urls ?? [])[0]
    if (!raw) return ''
    let host = ''
    try { host = new URL(raw.includes('://') ? raw : 'https://' + raw).hostname.toLowerCase().replace(/^www\./, '') } catch { return '' }
    const parts = host.split('.')
    if (parts.length <= 2 || /^[\d.]+$/.test(host)) return host
    const take = parts[parts.length - 1].length === 2 && SECOND.has(parts[parts.length - 2]) ? 3 : 2
    return parts.slice(-take).join('.')
  }
  function toggleGroup(key) {
    const next = new Set(accOpen)
    if (next.has(key)) next.delete(key)
    else next.add(key)
    accOpen = next
  }
  function layoutAccounts(rows, q) {
    if (accGroup === 'none') {
      const visible = rows.slice(0, accLimit)
      return { groups: [{ key: 'all', plain: true, rows: visible }], visible, more: rows.length - visible.length }
    }
    const map = new Map()
    for (const r of rows) {
      const key = (accGroup === 'site' ? r.site : r.tag) || ''
      if (!map.has(key)) map.set(key, [])
      map.get(key).push(r)
    }
    const entries = [...map.entries()]
    entries.sort((x, y) => !x[0] - !y[0] || x[0].localeCompare(y[0]))
    const groups = []
    const visible = []
    let hidden = 0
    for (const [key, list] of entries) {
      const open = !!q || accOpen.has(key)
      let take = open ? list : []
      const room = Math.max(0, accLimit - visible.length)
      if (take.length > room) { hidden += take.length - room; take = take.slice(0, room) }
      visible.push(...take)
      groups.push({ key, name: key || (accGroup === 'site' ? 'No website' : 'No tag'), count: list.length, open, rows: take, brand: accGroup === 'site' && key ? brandFor([key], '') : null })
    }
    return { groups, visible, more: hidden }
  }

  function accountRow(a) {
    const id = 'a' + a.id
    const left = a.hasTotp ? Math.max(0, a.remaining - Math.floor((now - fetched) / 1000)) : 0
    const field = a.hasPassword ? 'password' : a.hasTotp ? 'code' : a.username ? 'username' : 'email'
    const press = () => copy(id, () => Go.CopyAccountField(a.id, field))
    const site = siteUrl(a.urls[0])
    const change = a.hasPassword ? changeUrl(a.id, a.urls) : ''
    const who = a.username || a.email
    return {
      id, icon: 'password', title: a.title, press, copyable: true, compact: true, site: siteOf(a), tag: a.folder || '', brand: brandFor(a.urls, a.title),
      sub: [a.folder && accGroup !== 'tag' ? `#${a.folder}` : '', who, a.hasTotp && left > 0 ? `${left} s` : '', a.hasTotp && left <= 0 ? 'Updating…' : ''].filter(Boolean).join(' · ') || (a.hasPassword ? 'Password' : ''),
      code: a.hasTotp ? a.code : null, stale: a.hasTotp && left <= 0, progress: a.hasTotp ? left / a.period : null,
      menu: [
        ...(a.hasPassword ? [{ icon: 'copy', label: 'Copy password', run: () => copy(id, () => Go.CopyAccountField(a.id, 'password')) }] : []),
        ...(a.username ? [{ icon: 'copy', label: 'Copy username', run: () => copy(id, () => Go.CopyAccountField(a.id, 'username')) }] : []),
        ...(a.email ? [{ icon: 'copy', label: 'Copy email', run: () => copy(id, () => Go.CopyAccountField(a.id, 'email')) }] : []),
        ...(a.hasTotp ? [{ icon: 'copy', label: 'Copy code', run: () => copy(id, () => Go.CopyAccountField(a.id, 'code')) }] : []),
        ...(site ? [{ icon: 'external', label: 'Open site', run: () => BrowserOpenURL(site) }] : []),
        ...(change ? [{ icon: 'refresh', label: 'Change password on the site…', run: () => BrowserOpenURL(change) }] : []),
        { icon: 'edit', label: 'Edit', run: () => (app.sheet = { type: 'account', account: a }) },
        { icon: 'trash', label: 'Delete', danger: true, run: () => actions.removeAccount(a) },
      ],
    }
  }
  function keyRow(k) {
    const id = 'k' + k.id
    const press = () => copy(id, () => Go.CopyStaticKey(k.id))
    return {
      id, icon: 'code', title: k.label, sub: withUsage(`${k.size} characters`, k.usage), value: k.value, press, copyable: true,
      menu: [{ icon: 'copy', label: 'Copy', run: press }, { icon: 'edit', label: 'Rename', run: () => actions.renameObject(k, 'Rename key') }, { icon: 'trash', label: 'Delete', danger: true, run: () => actions.removeKey(k) }],
    }
  }
  function sshRow(k) {
    const id = 'h' + k.deviceId + k.id
    const press = () => copy(id, () => Go.CopyText(k.authorized))
    return {
      id, public: true, icon: 'terminal', title: k.label, sub: withUsage(`${k.type}${k.hardware ? ' · RSA accelerator' : ''} · ${k.fingerprint}`, k.usage), press, copyable: true,
      menu: [{ icon: 'copy', label: 'Copy public key', run: press },
        { icon: 'download', label: 'Export public key (.pub)', run: () => run(() => Go.ExportSSHPublicKey(k.deviceId, k.id), 'Exported') },
        { icon: 'terminal', label: 'Add to a server…', run: () => add({ type: 'ssh-server', key: { label: k.label, line: k.authorized } }) },
        ...(unlocked ? [
          { icon: 'edit', label: 'Sign Git commits with this key…', run: () => add({ type: 'git-sign', key: k }) },
          { icon: 'shield', label: 'Sign an SSH certificate (CA)…', run: () => add({ type: 'ssh-cert', key: k }) },
          ...(k.kind === 'key' && app.status.rsaExport ? [{ icon: 'download', label: 'Export private key (OpenSSH)…', danger: true, run: () => actions.exportRSAPrivate(k, 'openssh') }] : []),
          { icon: 'edit', label: 'Rename', run: () => actions.renameSSH(k) },
          ...(k.kind === 'key' ? [{ icon: 'x', label: 'Stop using for SSH', run: () => actions.useForSSH(k, false) }] : []),
          { icon: 'trash', label: 'Delete', danger: true, run: () => actions.removeSSH(k) }] : [])],
    }
  }
  function rsaRow(k) {
    const id = 'rsa-' + k.id
    const press = () => copy(id, () => Go.CopyText(k.pem))
    const all = rsa.data ?? []
    const c = k.cert
    const certs = !!app.status.certificates
    const certText = c ? ` · cert ${c.commonName || tr('attached')}${c.isCA ? ' (CA)' : ''}${c.expired ? ' · EXPIRED' : c.daysLeft < 30 ? ` · ${c.daysLeft} days left` : ''}` : ''
    const pgp = k.alg !== 'ed25519'
    return {
      id, public: true, icon: 'shield', title: k.label, press, copyable: true,
      sub: withUsage(`${k.algName || 'RSA-' + k.bits} · ${k.private ? (k.origin === 'generated' ? 'made on the espvault' : 'private key') : 'public key only'}${certText}${k.ssh ? ' · SSH' : ''}`, k.private ? k.usage : null) + ` · ${k.fingerprint}`,
      menu: [
        { icon: 'copy', label: 'Copy public key (PEM)', run: press },
        { icon: 'copy', label: 'Copy public key (OpenSSH)', run: () => copy(id, () => Go.CopyText(k.openssh)) },
        ...(k.openssh ? [{ icon: 'terminal', label: 'Add to a server…', run: () => add({ type: 'ssh-server', key: { label: k.label, line: k.openssh, id: k.id, makeSSH: k.private && !k.ssh && !!app.status.sshKeyTypes?.length } }) }] : []),
        { icon: 'download', label: 'Export public key (.pem)', run: () => run(() => Go.ExportRSAPublicKey(k.id, 'pem'), 'Exported') },
        { icon: 'download', label: 'Export public key (.pub)', run: () => run(() => Go.ExportRSAPublicKey(k.id, 'openssh'), 'Exported') },
        ...(k.private ? [
          { icon: 'edit', label: 'Sign a file…', run: () => run(() => Go.SignFileWithRSAKey(k.id), 'Signed; the signature is saved as .sig') },
          ...(pgp ? [
            { icon: 'edit', label: 'Sign a PGP message…', run: () => add({ type: 'pgp-sign', key: k }) },
            { icon: 'copy', label: 'Copy PGP public key', run: () => copy(id, async () => Go.CopyText((await Go.PGPPublicKey(k.id)).armored)) },
            { icon: 'download', label: 'Export PGP public key (.asc)', run: () => run(() => Go.ExportPGPPublicKey(k.id), 'Exported') },
          ] : []),
        ] : []),
        { icon: 'check', label: 'Verify a file…', run: () => run(() => Go.VerifyFileWithRSAKey(k.id)) },
        ...(certs && c ? [
          { icon: 'shield', label: 'View certificate', run: () => add({ type: 'cert-view', key: k }) },
          ...(k.private && app.status.rsaExport ? [{ icon: 'download', label: 'Export key + certificate (.p12)…', danger: true, run: () => add({ type: 'p12', key: k }) }] : []),
          ...(k.private && c.isCA ? [{ icon: 'edit', label: 'Sign a certificate request (CSR)…', run: () => add({ type: 'cert-new', key: k, mode: 'sign-csr', keys: all }) }] : []),
        ] : []),
        ...(certs && k.private ? [
          { icon: 'plus', label: 'Make certificate request (CSR)…', run: () => add({ type: 'cert-new', key: k, mode: 'csr', keys: all }) },
          { icon: 'plus', label: 'Make self-signed certificate…', run: () => add({ type: 'cert-new', key: k, mode: 'self', keys: all }) },
          { icon: 'plus', label: 'Make CA certificate…', run: () => add({ type: 'cert-new', key: k, mode: 'ca', keys: all }) },
        ] : []),
        ...(certs && all.some((o) => o.id !== k.id && o.private && o.cert?.isCA) ? [
          { icon: 'plus', label: 'Get certificate from a CA here…', run: () => add({ type: 'cert-new', key: k, mode: 'issue', keys: all }) },
        ] : []),
        ...(certs ? [{ icon: 'upload', label: c ? 'Replace certificate…' : 'Import certificate…', run: () => add({ type: 'cert-import', key: k }) }] : []),
        ...(certs && c ? [{ icon: 'trash', label: 'Remove certificate', danger: true, run: () => actions.removeCertificate(k) }] : []),
        ...(k.private && app.status.rsaExport ? [
          { icon: 'download', label: 'Export private key (.pem)…', danger: true, run: () => actions.exportRSAPrivate(k, 'pem') },
          { icon: 'download', label: 'Export private key (OpenSSH)…', danger: true, run: () => actions.exportRSAPrivate(k, 'openssh') },
        ] : []),
        ...(k.private && app.status.sshKeyTypes?.length ? [k.ssh
          ? { icon: 'x', label: 'Stop using for SSH', run: () => actions.useForSSH(k, false) }
          : { icon: 'terminal', label: 'Use for SSH', run: () => actions.useForSSH(k, true) }] : []),
        { icon: 'edit', label: 'Rename', run: () => actions.renameRSA(k) },
        { icon: 'trash', label: 'Delete', danger: true, run: () => actions.removeRSA(k) },
      ],
    }
  }
  function passkeyRow(c) {
    const name = c.displayName && c.displayName !== c.userName ? `${c.displayName} (${c.userName || tr('account')})` : c.userName || c.displayName || tr('account')
    const protect = c.protect === 3 ? 'PIN only' : c.protect === 2 ? 'PIN to find' : ''
    const usage = c.uses ? `used ${c.uses}×${c.lastUsed ? ' · ' + fmtAgo(c.lastUsed) : ''}` : app.status.usage ? 'never used' : ''
    const site = /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(c.rpId) ? 'https://' + c.rpId : ''
    return {
      id: 'p' + c.id, icon: 'key', title: c.rpId, sub: [name, protect, usage].filter(Boolean).join(' · '), press: null,
      menu: [
        ...(site ? [{ icon: 'external', label: 'Open site', run: () => BrowserOpenURL(site) }] : []),
        { icon: 'copy', label: 'Copy site name', run: () => run(() => Go.CopyText(c.rpId), 'Copied') },
        ...(app.status.passkeyRename ? [{ icon: 'edit', label: 'Rename', run: () => actions.renamePasskey(c.port, c) }] : []),
        { icon: 'trash', label: 'Delete', danger: true, run: () => actions.removePasskey(c.port, c) },
      ],
    }
  }
  function fileRow(o) {
    const vmOwner = (vmKeys.data ?? []).find((k) => k.fid === o.fid)
    const usedBy = (vaults.data ?? []).filter((v) => v.keyfileFid === o.fid).map((v) => v.name)
    for (const s of remote.servers) for (const c of s.items ?? []) if (c.keyfileFid === o.fid && !usedBy.includes(c.name)) usedBy.push(c.name)
    if (vmOwner) usedBy.push(`virtual machine ${vmOwner.machine}`)
    return {
      button: vmOwner ? { label: 'Go to VMs', run: () => go('machines') } : undefined,
      id: 'f' + o.fid, icon: 'file', title: o.label, sub: withUsage(`${o.size} bytes${vmOwner ? ` · used by virtual machine ${vmOwner.machine}` : usedBy.length ? ` · opens ${usedBy.join(', ')}` : ''}`, o.usage), press: null,
      menu: [{ icon: 'edit', label: 'Rename', run: () => actions.renameObject(o, 'Rename keyfile') }, { icon: 'download', label: 'Export', run: () => actions.exportKeyfile(o) }, { icon: 'trash', label: 'Delete', danger: true, run: () => actions.removeKeyfile(o, usedBy) }],
    }
  }

  function add(sheet) {
    if (unlocked) typeof sheet === 'function' ? sheet() : (app.sheet = sheet)
    else if (phase === 'locked') askUnlock('Unlock first to add something.')
    else go('security')
  }
  let sections = $derived.by(() => {
    const q = query.trim().toLowerCase()
    const match = (row) => !q || `${row.title} ${row.sub ?? ''}`.toLowerCase().includes(q)
    const all = [
      { id: 'vaults', label: 'Vaults', source: vaults, open: true, make: () => [...localRows.map(vaultRow), ...remoteRows, ...(tab === 'vaults' ? otherRows : [])] },
      { id: 'accounts', label: 'Passwords', source: accounts, open: unlocked && !!app.status.accounts, make: () => (accounts.data ?? []).map(accountRow) },
      { id: 'codes', label: 'BOOT codes and passwords', source: slots, open: unlocked && !!app.status.slots, make: () => (slots.data ?? []).map(slotRow) },
      { id: 'keys', label: 'Static keys', source: keys, open: unlocked, make: () => (keys.data ?? []).map(keyRow) },
      { id: 'ssh', label: 'SSH keys', source: ssh, open: reachable && actions.canSSH(), make: () => (ssh.data ?? []).map(sshRow) },
      { id: 'rsa', label: 'Keys & certificates', source: rsa, open: unlocked && !!app.status.rsaKeys, make: () => (rsa.data ?? []).map(rsaRow) },
      { id: 'passkeys', label: 'Passkeys', source: passkeys, open: reachable, make: () => (passkeys.data ?? []).map(passkeyRow) },
      { id: 'files', label: 'Encrypted files', source: sealed, open: true, make: () => (sealed.data ?? []).map(sealedRow) },
      { id: 'keyfiles', label: 'Keyfiles', source: files, open: unlocked, make: () => (files.data ?? []).filter((o) => !['TOTP', 'APIKEY', 'SERVER', 'FILE', 'SEND'].includes(o.app)).map(fileRow) },
    ]
    return all
      .filter((s) => s.open && wants(s.id))
      .map((s) => {
        let rows = s.make().filter(match)
        // Home finds things, but never shows a code or a key.
        if (tab === 'home') rows = rows.map((r) => ({ ...r, code: null, value: undefined, progress: null }))
        const fold = tab === 'codes' && rows.length > 0
        if (fold && !q && !unfolded[s.id]) return { ...s, rows: [], fold, folded: true, total: rows.length }
        if (s.id === 'accounts' && tab === 'codes') {
          const layout = layoutAccounts(rows, q)
          return { ...s, fold, rows: layout.visible, groups: layout.groups, more: layout.more, total: rows.length }
        }
        return { ...s, fold, rows, total: fold ? rows.length : undefined }
      })
  })
  let flat = $derived(sections.flatMap((s) => s.rows))
  let overview = $derived(tab === 'home' && (!query.trim() || !unlocked))
  let openVaults = $derived((vaults.data ?? []).some((v) => v.mounted))
  let offline = $derived((phase === 'none' || phase === 'searching') && !(tab === 'vaults' && (openVaults || (vsub === 'files' && sealed.data?.length))))
  let loading = $derived(sections.some((s) => s.source.pending))
  let failed = $derived(sections.find((s) => s.source.error))
  // What the firmware on the board is too old for: trying again does not help.
  let old = $derived(!unlocked || !app.status.connected ? '' : tab === 'codes' && !app.status.accounts ? 'Update the firmware of this espvault to keep accounts on it.' : tab === 'rsa' && !app.status.rsaKeys ? 'Update the firmware of this espvault to keep keys and certificates on it.' : '')
  // A section is only called empty when it could be read.
  let shown = $derived(sections.filter((s) => s.rows.length || (unlocked && tab !== 'home' && !s.source.pending && !s.source.error)))
  let gated = $derived(!overview && !unlocked && !flat.length)
  let count = $derived(sections.reduce((n, s) => n + (s.total ?? s.rows.filter((r) => !r.note).length), 0))
  let nothing = $derived(!loading && !flat.length)

  function key(e) {
    if (e.key === 'ArrowDown') { e.preventDefault(); index = Math.min(flat.length - 1, index + 1) }
    else if (e.key === 'ArrowUp') { e.preventDefault(); index = Math.max(0, index - 1) }
    else if (e.key === 'Enter') { e.preventDefault(); flat[index]?.press?.() }
    else if (e.key === 'Escape') { if (query) query = ''; else run(() => Go.HideWindow()) }
  }
  $effect(() => { if (index >= 0) document.querySelector('[data-selected]')?.scrollIntoView({ block: 'nearest' }) })

  const lockedText = {
    vaults: 'Unlock it to open your vaults and see the ones on your servers.', keyfiles: 'It holds your keyfiles.', files: 'Unlock it to encrypt and open files.', codes: 'It holds your passwords and codes.', keys: 'It holds your static keys.',
    ssh: 'Unlock it to use your SSH keys.', rsa: 'It holds your keys and certificates.', passkeys: 'Unlock it to manage your passkeys.',
  }
  const empty = {
    home: ['grid', 'Nothing here yet', 'Add an account, key or vault.'],
    codes: ['clock', 'No BOOT codes yet', 'A code or password the board types for you when you press BOOT.', 'Add a code', { type: 'slot', kind: 'totp' }],
    accounts: ['password', 'No accounts yet', 'Add one, or import an export from your password manager.', 'Add account', { type: 'account' }],
    keys: ['code', 'No static keys yet', 'Keep API keys and tokens on your espvault.', 'New key', { type: 'key' }],
    vaults: ['disk', 'No vaults yet', 'An encrypted drive that only opens with your espvault.', 'New vault', { type: 'vault' }],
    files: ['file', 'No encrypted files yet', 'Encrypt a file or folder without a vault. Drop it here, or right-click it on your computer and choose “Encrypt with espcrypt”.', 'Encrypt files', { type: 'files', mode: 'encrypt', paths: [], busy: false }],
    ssh: ['terminal', 'No SSH keys yet', 'The key is made on the espvault and never leaves it.', 'New SSH key', { type: 'ssh' }],
    rsa: ['shield', 'No keys yet', 'Import a .pem or other key file, or generate an RSA, Ed25519 or ECDSA key on the espvault.', 'Generate', { type: 'rsa-generate' }],
    passkeys: ['key', 'No passkeys yet', 'Create one on a website and choose security key.'],
    keyfiles: ['file', 'No keyfiles yet', 'A small secret file that opens a VeraCrypt vault.', 'Generate', { type: 'keyfile' }],
  }
</script>

{#snippet line(row)}
          {@const on = flat[index]?.id === row.id}
          <div class={on ? 'item-on' : row.press ? 'item-press' : ''} data-selected={on ? '' : undefined}>
          <div class="flex items-center gap-2 pr-3.5">
            <button type="button" class="item min-w-0 flex-1 pr-1 {row.compact ? '!min-h-[46px]' : ''} {row.press ? '' : 'cursor-default'}" title={row.copyable ? 'Click to copy' : ''} onclick={() => row.press?.()}>
              <span class="mark {row.brand || row.note || ['disk', 'server', 'folder'].includes(row.icon) ? 'mark-dim' : ''}">{#if row.busy}<Spinner class="h-3.5 w-3.5" />{:else if row.brand && copied !== row.id}<Brand slug={row.brand} class="h-4 w-4" />{:else}<Icon name={copied === row.id ? 'check' : row.icon} class="h-4 w-4 {copied === row.id ? 'text-ok' : ''}" />{/if}</span>
              <span class="min-w-0 {row.value !== undefined ? 'min-w-40 max-w-[55%] shrink-0' : 'flex-1'}">
                <span class="title block">{row.title}</span>
                {#if copied === row.id}<span class="sub block text-ok">{row.public ? 'Copied' : 'Copied, clears in 30 s'}</span>
                {:else}<span class="sub block {row.tone ?? ''}">{row.sub}</span>{/if}
              </span>
              {#if row.value !== undefined}<span class="secret min-w-0 flex-1 text-right break-all">{row.value}</span>{/if}
              {#if row.code !== undefined && row.code !== null}
                <span class="secret shrink-0 {row.stale ? '!text-faint' : row.progress < 0.2 ? '!text-warn' : ''}">{row.code.length === 6 ? `${row.code.slice(0, 3)} ${row.code.slice(3)}` : row.code}</span>
              {/if}
            </button>
            {#if row.button}<button type="button" class="btn min-w-[84px] {row.button.primary ? 'btn-primary' : ''}" disabled={row.busy || row.button.disabled} onclick={row.button.run}>{row.button.label}</button>{/if}
            {#if row.menu?.length}<Menu items={row.menu} />{:else}<span class="w-8 shrink-0"></span>{/if}
          </div>
          {#if row.live}<Live kind="vault" {...row.live} class="-mt-1 pr-3.5 pb-2.5 pl-[58px] box-content" />{/if}
          </div>
{/snippet}

{#if offline}
  <Offline searching={phase === 'searching'} />
{:else if tab === 'codes' && app.screen === 'check' && unlocked && app.status.accounts}
  <PasswordCheck back={() => (app.screen = '')} />
{:else}
<PageHead title={tab === 'vaults' && vsub !== 'vaults' ? (vsub === 'files' ? 'Files' : 'Keyfiles') : titles[tab]} sub={loading && reachable ? 'Reading…' : tab === 'home' ? 'Your espvault at a glance' : gated || (!unlocked && tab !== 'vaults' && tab !== 'ssh') ? (phase === 'locked' ? 'Locked' : 'No espvault') : failed && !count ? 'Could not be read' : old && !count ? 'Needs newer firmware' : `${count} item${count === 1 ? '' : 's'}`}>
  {#if tab === 'home'}<button type="button" class="btn btn-primary" onclick={() => add({ type: 'add' })}><Icon name="plus" /> Add</button>
  {:else if tab === 'vaults'}
    <div class="seg" role="group" aria-label="Show">
      {#each [['vaults', 'Vaults'], ['files', 'Files'], ['keyfiles', 'Keyfiles']] as [id, label]}<button type="button" aria-pressed={vsub === id} onclick={() => { app.vaultTab = id; query = ''; index = -1 }}>{label}</button>{/each}
    </div>
    {#if vsub === 'keyfiles'}
      <button type="button" class="btn" onclick={() => add(actions.newKeyfileFromFile)}><Icon name="upload" /> Import file</button>
      <button type="button" class="btn btn-primary" onclick={() => add({ type: 'keyfile' })}><Icon name="plus" /> Generate</button>
    {:else if vsub === 'files'}
      <button type="button" class="btn" disabled={!app.status.connected} onclick={openSealedFile}><Icon name="folder" /> Open file</button>
      <button type="button" class="btn btn-primary" onclick={() => add({ type: 'files', mode: 'encrypt', paths: [], busy: false })}><Icon name="lock" /> Encrypt files</button>
    {:else}
      <button type="button" class="btn" disabled={!app.status.connected || app.busy.open} onclick={openVaultFile}><Icon name="folder" /> Open file</button>
      <button type="button" class="btn btn-primary" onclick={() => add({ type: 'vault' })}><Icon name="plus" /> New vault</button>
    {/if}
  {:else if gated}
  {:else if tab === 'codes' && app.status.accounts}
    {#if unlocked && accounts.data?.length}<button type="button" class="btn" title="Find weak, reused, old and leaked passwords" onclick={() => (app.screen = 'check')}><Icon name="shield" /> Check</button>{/if}
    <button type="button" class="btn" onclick={() => add({ type: 'password-import' })}><Icon name="download" /> Import</button>
    <button type="button" class="btn btn-primary" onclick={() => add({ type: 'account' })}><Icon name="plus" /> Account</button>
  {:else if tab === 'keys'}<button type="button" class="btn btn-primary" onclick={() => add({ type: 'key' })}><Icon name="plus" /> New key</button>
  {:else if tab === 'ssh'}
    <button type="button" class="btn" onclick={() => go('agent')}><Icon name="terminal" /> Agent{app.status.agent?.running ? ' on' : ' off'}</button>
    {#if unlocked && app.status.sshKeyTypes?.length}<button type="button" class="btn" onclick={() => add({ type: 'ssh-import' })}><Icon name="upload" /> Import</button>{/if}
    <button type="button" class="btn btn-primary" onclick={() => add({ type: 'ssh' })}><Icon name="plus" /> New SSH key</button>
  {:else if tab === 'rsa' && app.status.rsaKeys}
    <button type="button" class="btn" onclick={() => add({ type: 'pgp-verify' })}><Icon name="check" /> Verify message</button>
    {#if app.status.certificates}<button type="button" class="btn" onclick={() => add({ type: 'cert-verify' })}><Icon name="shield" /> Check cert</button>{/if}
    <button type="button" class="btn" onclick={() => add({ type: 'rsa-import' })}><Icon name="upload" /> Import</button>
    <button type="button" class="btn btn-primary" onclick={() => add({ type: 'rsa-generate' })}><Icon name="plus" /> Generate</button>
  {/if}
</PageHead>
{#if !gated && (tab !== 'home' || unlocked)}<div class="relative shrink-0 px-6 pb-4">
  <Icon name="search" class="pointer-events-none absolute top-[10px] left-9 h-4 w-4 text-faint" />
  <input bind:this={searchBox} bind:value={query} onkeydown={key} data-search class="input !pl-9" placeholder={tab === 'home' ? 'Search everything' : 'Search, then ↵ to copy or open'} autocomplete="off" spellcheck="false" />
</div>{/if}

<div class="min-h-0 flex-1 overflow-y-auto pb-8" style={tab === 'vaults' && vsub === 'files' ? '--wails-drop-target:drop' : ''}>
  {#if overview}
    <Home {sections} />
  {:else if !unlocked}
    <Locked small={!gated} class={gated ? '' : 'mb-4'} text={lockedText[tab === 'vaults' ? vsub : tab] ?? ''} />
  {/if}

  {#if tab === 'vaults' && vsub === 'vaults'}<VeraCryptUpdate />{/if}
  {#if old}
    <div class="note note-warn mb-4 flex items-center gap-3"><span class="min-w-0 flex-1">{old}{app.status.firmwareVersion ? ` It runs version ${app.status.firmwareVersion} now.` : ''}{' Everything on it stays.'}</span><button type="button" class="btn btn-primary" onclick={() => go('esp32')}>Update firmware</button></div>
  {/if}

  {#if failed}
    <div class="note note-warn mb-4 flex items-center gap-2"><span class="min-w-0 flex-1 break-words">{failed.source.error}</span><button type="button" class="btn h-7" onclick={changed}>Retry</button></div>
  {/if}

  {#each overview ? [] : shown as section (section.id)}
    {@const tools = section.id === 'accounts' && tab === 'codes' && ((accounts.data ?? []).length > 10 || (accounts.data ?? []).some((a) => a.folder)) && !section.folded}
    {@const lockAll = section.id === 'vaults' && section.rows.filter((r) => r.button?.label === 'Lock').length > 1}
    {@const closeAll = section.id === 'files' && section.rows.filter((r) => r.opened).length > 1}
    {#if shown.length > 1 || tools || lockAll || closeAll || (tab === 'codes' && (section.id === 'codes' || section.fold))}
      <div class="flex items-center gap-2 px-6 pb-2 {section === shown[0] ? 'min-h-8' : 'pt-6'}">
        {#if section.fold}
          <button type="button" class="flex min-w-0 flex-1 items-center gap-2 text-left" aria-expanded={!section.folded} onclick={() => (unfolded[section.id] = !unfolded[section.id])}>
            <Icon name="chevron" class="h-3.5 w-3.5 text-mute transition-transform {section.folded ? '' : 'rotate-90'}" />
            <h2 class="label">{section.label}</h2>
            <span class="text-[12px] text-mute tabular-nums">{section.total}</span>
          </button>
        {:else}<h2 class="label flex-1">{shown.length === 1 && lockAll ? `${section.rows.filter((r) => r.button?.label === 'Lock').length} open` : shown.length === 1 && closeAll ? `${section.rows.filter((r) => r.opened).length} open` : section.label}</h2>{/if}
        {#if tools}
          <div class="seg" role="group" aria-label="Group accounts">
            {#each [['site', 'Site'], ['tag', 'Tag'], ['none', 'None']] as [id, label]}<button type="button" aria-pressed={accGroup === id} onclick={() => (accGroup = id)}>{label}</button>{/each}
          </div>
          {#if accGroup !== 'none'}<button type="button" class="btn btn-quiet" onclick={() => (accOpen = accOpen.size ? new Set() : new Set(section.groups.map((g) => g.key)))}>{accOpen.size ? 'Collapse all' : 'Expand all'}</button>{/if}
        {/if}
        {#if lockAll}<button type="button" class="btn" onclick={lockAllVaults}><Icon name="lock" /> Lock all</button>{/if}
        {#if closeAll}<button type="button" class="btn" onclick={() => run(() => Go.CloseAllSealedFiles(), 'All files are closed')}><Icon name="lock" /> Close all</button>{/if}
      </div>
    {/if}
    {#if section.folded}
    {:else if section.groups && section.groups.length}
      <div class="group">
        {#each section.groups as g (g.key)}
          {#if !g.plain}
            <button type="button" class="flex h-10 w-full items-center gap-2.5 bg-[#ffffff05] px-3.5 text-left transition-colors hover:bg-[#ffffff0d]" aria-expanded={g.open} onclick={() => toggleGroup(g.key)}>
              <Icon name="chevron" class="h-3.5 w-3.5 text-mute transition-transform {g.open ? 'rotate-90' : ''}" />
              {#if g.brand}<Brand slug={g.brand} class="h-3.5 w-3.5" />{/if}
              <span class="title flex-1">{g.name}</span>
              <span class="text-[12px] text-mute tabular-nums">{g.count}</span>
            </button>
          {/if}
          {#each g.rows as row (row.id)}
            {@render line(row)}
          {/each}
        {/each}
      </div>
      {#if section.more > 0}<div class="px-6 pt-3"><button type="button" class="btn w-full" onclick={() => (accLimit += 100)}>Show {Math.min(100, section.more)} more of {section.more}</button></div>{/if}
    {:else if section.rows.length}
      <div class="group">
        {#each section.rows as row (row.id)}
          {@render line(row)}
        {/each}
      </div>
    {:else}
      {#if query}{#if !flat.length && section === shown[0]}<Empty icon="search" title="Nothing found" text={`Nothing matches “${query}”.`} />{/if}
      {:else if tab === 'codes' && section.id === 'codes'}<p class="hint mx-6 card px-4 py-4">{empty.codes[2]} <button type="button" class="font-medium text-accent hover:underline" onclick={() => add(empty.codes[4])}>{empty.codes[3]}</button></p>
      {:else}{@const [icon, title, text, label, sheet] = empty[section.id]}
        <Empty {icon} {title} {text}>{#if label}<button type="button" class="btn btn-primary" onclick={() => add(sheet)}><Icon name="plus" /> {label}</button>{/if}</Empty>
      {/if}
    {/if}
  {/each}

  {#if !overview && loading && unlocked}<Busy rows={3} text="Reading from your espvault…" />{/if}
  {#if !overview && nothing && tab === 'home' && unlocked}<Empty icon={query ? 'search' : 'grid'} title={query ? 'Nothing found' : empty.home[1]} text={query ? `Nothing matches “${query}”.` : empty.home[2]} />{/if}
  
</div>
{/if}
