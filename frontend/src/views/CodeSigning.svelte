<script>
  import { onMount, untrack } from 'svelte'
  import { app, Go, run, go, boardState, askUnlock } from '../lib/store.svelte.js'
  import Icon from '../lib/ui/Icon.svelte'
  import Spinner from '../lib/ui/Spinner.svelte'
  import PageHead from '../lib/ui/PageHead.svelte'

  let phase = $derived(boardState())
  let keys = $state(null)
  let keyId = $state(0)
  let stamp = $state(true)
  let tsa = $state('')
  let description = $state('')
  let busy = $state(false)
  let results = $state([])
  let check = $state(null)
  let error = $state('')

  let usable = $derived((keys ?? []).filter((k) => !k.problem))
  let chosen = $derived(usable.find((k) => k.id === keyId))

  async function load() {
    error = ''
    try {
      keys = await Go.CodeSigningKeys()
      if (!usable.some((k) => k.id === keyId)) keyId = usable[0]?.id ?? 0
    } catch (e) { keys = []; error = String(e?.message ?? e) }
  }
  $effect(() => { if (phase === 'unlocked') { void app.reload; untrack(load) } })
  onMount(() => { Go.TimestampURL().then((u) => { if (!tsa) tsa = u }).catch(() => {}) })

  async function sign() {
    if (!chosen || busy) return
    busy = true
    check = null
    const r = await run(() => Go.SignPrograms(chosen.id, stamp ? tsa : '', description))
    if (r) results = r
    busy = false
  }
  async function checkOne() {
    const r = await run(() => Go.CheckProgram())
    if (r?.name) check = r
  }
</script>

<PageHead title="Code signing" sub="Sign Windows programs with a certificate on your espvault">
  <button type="button" class="btn" onclick={checkOne}><Icon name="check" /> Check a program</button>
</PageHead>

<div class="min-h-0 flex-1 space-y-3 overflow-y-auto px-4 pb-4">
  {#if phase !== 'unlocked'}
    <div class="note flex items-center gap-2"><span class="min-w-0 flex-1">{phase === 'locked' ? 'Unlock' : 'Connect'} your espvault to sign.</span>{#if phase === 'locked'}<button type="button" class="btn h-7" onclick={askUnlock}>Unlock</button>{/if}</div>
  {:else if !app.status.certificates}
    <div class="note note-warn flex items-center gap-2"><span class="min-w-0 flex-1">This espvault's firmware has no certificates yet. Update its firmware first.</span><button type="button" class="btn h-7" onclick={() => go('esp32')}>Firmware</button></div>
  {:else if keys === null}
    <p class="text-mute flex items-center gap-2 text-sm"><Spinner class="h-3.5 w-3.5" /> Reading keys…</p>
  {:else}
    <section class="space-y-2.5 rounded-lg bg-surface p-3">
      {#if usable.length}
        <label class="field"><span>Sign with</span>
          <select class="input" bind:value={keyId} disabled={busy}>
            {#each usable as k (k.id)}<option value={k.id}>{k.label} · {k.subject} · {k.algName}{k.selfSigned ? ' · self-signed' : ''}</option>{/each}
          </select>
        </label>
        {#if chosen}<p class="hint">Certificate “{chosen.subject}”, issued by {chosen.selfSigned ? 'itself' : chosen.issuer}, valid until {chosen.until}.</p>{/if}
        <label class="field"><span>Description (shown in the signature details, optional)</span><input class="input" bind:value={description} placeholder="e.g. My tool" disabled={busy} /></label>
        <label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={stamp} disabled={busy} /> Add a timestamp, so the signature stays valid after the certificate expires</label>
        {#if stamp}<label class="field"><span>Timestamp service</span><input class="input font-mono text-[12px]" bind:value={tsa} disabled={busy} /></label>{/if}
        <div class="flex items-center gap-2">
          <button type="button" class="btn btn-primary" disabled={busy || !chosen || (stamp && !tsa.trim())} onclick={sign}>{#if busy}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name="edit" />{/if} Choose programs and sign</button>
          <span class="hint">.exe, .dll, .sys, .efi · signed in place, each signature made on the espvault</span>
        </div>
      {:else}
        <p>No key can sign programs yet. A code-signing key needs a certificate “for code signing”:</p>
        <ol class="ml-4 list-decimal space-y-1 text-sm">
          <li>On <button type="button" class="text-accent hover:underline" onclick={() => go('rsa')}>Keys & certificates</button>, generate an RSA or ECDSA P-256 key.</li>
          <li>In its menu: “Make self-signed certificate” with Used for: Code signing (for your own computers), or “Make certificate request (CSR)” and send it to a CA that issues code-signing certificates (trusted by every Windows computer).</li>
        </ol>
      {/if}
      {#if keys.some((k) => k.problem)}
        <details class="text-sm"><summary class="text-mute cursor-pointer">Keys with a certificate that cannot sign programs</summary>
          <ul class="mt-1 space-y-0.5">{#each keys.filter((k) => k.problem) as k (k.id)}<li><b>{k.label}</b>: {k.problem}</li>{/each}</ul>
        </details>
      {/if}
      {#if error}<p class="note note-warn">{error}</p>{/if}
    </section>

    {#if results.length}
      <section>
        <h2 class="pb-1.5 text-[11.5px] font-semibold text-mute">Signed</h2>
        <div class="space-y-1">
          {#each results as r (r.path)}
            <div class="flex items-center gap-2 rounded-lg bg-surface px-3 py-2 text-sm" title={r.path}>
              <Icon name={r.ok ? 'check' : 'warning'} class="h-4 w-4 shrink-0 {r.ok ? 'text-ok' : 'text-bad'}" />
              <span class="min-w-0 flex-1 truncate"><b>{r.name}</b> · {r.message}{r.ok && r.timestamped ? ' · timestamped' : ''}</span>
            </div>
          {/each}
        </div>
      </section>
    {/if}

    {#if check}
      <p class="note {check.ok ? '' : 'note-warn'}"><b>{check.name}</b>: {check.message}</p>
    {/if}

    <p class="hint">Windows trusts the signature when it trusts the certificate: a code-signing certificate from a public CA, or your own CA certificate added to “Trusted Root Certification Authorities” (and the certificate to “Trusted Publishers”) on your computers. The private key never leaves the espvault.</p>
  {/if}
</div>
