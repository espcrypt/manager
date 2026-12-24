<script module>
  // Kept while the board is unlocked: only numbers of accounts, no passwords.
  let kept = $state({ serial: '', leaks: null, at: 0 })
</script>

<script>
  import { onMount } from 'svelte'
  import { EventsOn } from '../../wailsjs/runtime/runtime.js'
  import { app, Go, run, contentStamp, fmtAgo } from '../lib/store.svelte.js'
  import { resource } from '../lib/resource.svelte.js'
  import Screen from '../lib/ui/Screen.svelte'
  import Row from '../lib/ui/Row.svelte'
  import Busy from '../lib/ui/Busy.svelte'
  import Empty from '../lib/ui/Empty.svelte'
  import Spinner from '../lib/ui/Spinner.svelte'
  import { tr } from '../lib/i18n.js'
  let { back } = $props()

  const report = resource('pwcheck', () => Go.CheckPasswords(), { stamp: contentStamp, ready: () => true })
  let comparing = $state(false)
  let progress = $state(null)
  onMount(() => EventsOn('pwcheck:progress', (p) => { progress = p }))

  let known = $derived(kept.serial === app.status.serial ? kept.leaks : null)
  let rows = $derived(report.data?.rows ?? [])
  // A result says nothing any more once the account was changed.
  let leaks = $derived(new Map((known ?? []).map((l) => [`${l.id}.${l.updated}`, l.count])))
  const times = (n) => `Seen ${n.toLocaleString(document.documentElement.lang)} time${n === 1 ? '' : 's'} in stolen data`
  const sharedWith = (same) => `Same password as ${same.slice(0, 3).join(', ')}${same.length > 3 ? ` and ${same.length - 3} more` : ''}`
  let groups = $derived([
    { id: 'leaked', label: 'Leaked', hint: 'Change these first: attackers try them everywhere.', rows: rows.filter((r) => leaks.has(`${r.id}.${r.updated}`)).map((r) => ({ r, sub: times(leaks.get(`${r.id}.${r.updated}`)) })) },
    { id: 'reused', label: 'Reused', hint: 'When one site is hacked, the others are open too.', rows: rows.filter((r) => r.same.length).map((r) => ({ r, sub: sharedWith(r.same) })) },
    { id: 'weak', label: 'Weak', hint: 'Easy to guess.', rows: rows.filter((r) => r.weak).map((r) => ({ r, sub: ((s) => s.charAt(0).toUpperCase() + s.slice(1))(tr(r.weak)) })) },
    { id: 'old', label: 'Old', hint: 'The account was not changed for more than a year.', rows: rows.filter((r) => r.old).map((r) => ({ r, sub: `Last changed ${fmtAgo(r.updated)}` })) },
  ].filter((g) => g.rows.length))
  let bad = $derived(new Set(groups.flatMap((g) => g.rows.map((x) => x.r.id))).size)

  async function compare() {
    comparing = true
    progress = null
    const serial = app.status.serial
    const found = await run(() => Go.CheckLeakedPasswords())
    // run gives true for an empty answer.
    if (found) kept = { serial, leaks: Array.isArray(found) ? found : [], at: Date.now() / 1000 }
    comparing = false
  }
  const edit = (r) => (app.sheet = { type: 'account', account: { id: r.id, title: r.title } })
  let leakText = $derived(comparing ? (progress?.total ? `Comparing ${progress.done} of ${progress.total}…` : 'Comparing…')
    : known ? `${leaks.size && groups[0]?.id === 'leaked' ? `${groups[0].rows.length} found` : 'None found'} · checked ${fmtAgo(kept.at)}`
    : 'Compares with Have I Been Pwned. Only the first 5 of the 40 characters of a hash leave your computer, never a password')
</script>

<Screen title="Password check" {back} busy={report.loading && !!report.data}>
  {#if report.error && !report.data}
    <div class="note note-warn flex items-center gap-2"><span class="min-w-0 flex-1 break-words">{tr(report.error)}</span><button type="button" class="btn h-7" onclick={() => report.reload()}>Retry</button></div>
  {:else if !report.data}
    <Busy text="Reading from your espvault…" rows={3} />
  {:else}
    <div class="group">
      <Row icon="shield" title={bad ? `${bad} of ${report.data.checked} need attention` : `${report.data.checked} password${report.data.checked === 1 ? '' : 's'} checked`} sub={bad ? 'Click one to change it' : 'None is weak, reused or old'} />
      <div class="item">
        <span class="min-w-0 flex-1">
          <span class="title block">Leaked passwords</span>
          <span class="block text-[12px] leading-[1.4] text-mute" role="status">{leakText}</span>
        </span>
        <button type="button" class="btn {known ? '' : 'btn-primary'}" disabled={comparing || !report.data.checked} onclick={compare}>{#if comparing}<Spinner class="h-3 w-3" />{/if}{known ? 'Check again' : 'Check'}</button>
      </div>
    </div>
    {#each groups as g (g.id)}
      <h2 class="head">{g.label} · {g.rows.length}</h2>
      <p class="hint px-6 pb-2">{g.hint}</p>
      <div class="group">
        {#each g.rows as { r, sub } (r.id)}
          <Row icon="password" title={r.username ? `${r.title} · ${r.username}` : r.title} {sub} tone={g.id === 'leaked' ? 'text-warn' : ''} onclick={() => edit(r)} />
        {/each}
      </div>
    {/each}
    {#if !groups.length && report.data.checked}<Empty icon="check" title="All good" text={known ? 'No weak, reused, old or leaked passwords.' : 'No weak, reused or old passwords. Check for leaked ones above.'} />{/if}
  {/if}
</Screen>
