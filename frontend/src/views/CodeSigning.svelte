<script>
  import { onMount, untrack } from 'svelte'
  import { app, Go, run, go, boardState } from '../lib/store.svelte.js'
  import Icon from '../lib/ui/Icon.svelte'
  import Spinner from '../lib/ui/Spinner.svelte'
  import Busy from '../lib/ui/Busy.svelte'
  import Locked from '../lib/ui/Locked.svelte'
  import PageHead from '../lib/ui/PageHead.svelte'
  import { tr } from '../lib/i18n.js'

  let phase = $derived(boardState())
  let keys = $state(null)
  let keyId = $state(0)
  let stamp = $state(true)
  let tsa = $state('')
  let description = $state('')
  let busy = $state(false)
  let results = $state([])
  let check = $state(null)
  let kind = $state('programs')
  let chips = $state([])
  let chipKey = $state(0)
  let error = $state('')

  let usable = $derived((keys ?? []).filter((k) => !k.problem))
  let chosen = $derived(usable.find((k) => k.id === keyId))

  async function load() {
    error = ''
    try {
      const firmware = (await Go.FirmwareSigningKeys()) ?? []
      keys = await Go.CodeSigningKeys()
      chips = firmware
      if (!chips.some((k) => k.id === chipKey)) chipKey = chips[0]?.id ?? 0
      if (!usable.some((k) => k.id === keyId)) keyId = usable[0]?.id ?? 0
    } catch (e) { keys = []; error = tr(String(e?.message ?? e)) }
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
  async function signFirmware() {
    if (!chipKey || busy) return
    busy = true
    check = null
    const r = await run(() => Go.SignFirmware(chipKey))
    if (r) results = r
    busy = false
  }
  async function checkOne() {
    const r = await run(() => Go.CheckProgram())
    if (r?.name) check = r
  }
</script>

<PageHead title="Code signing" sub="Sign programs and ESP32 firmware with a key on your espvault">
  <button type="button" class="btn" onclick={checkOne}><Icon name="check" /> Check a file</button>
</PageHead>

<div class="page min-h-0 flex-1 space-y-4 overflow-y-auto px-6 pb-8">
  {#if phase !== 'unlocked'}
    <Locked text="It holds the keys that sign your programs." />
  {:else if !app.status.certificates}
    <div class="note note-warn flex items-center gap-2"><span class="min-w-0 flex-1">This espvault's firmware has no certificates yet. Update its firmware first.</span><button type="button" class="btn h-7" onclick={() => go('esp32')}>Firmware</button></div>
  {:else if keys === null}
    <Busy text="Reading your keys…" rows={2} />
  {:else}
    <div class="seg w-fit" role="group" aria-label="What to sign">
      {#each [['programs', 'Windows programs'], ['firmware', 'ESP32 firmware']] as [id, label]}<button type="button" aria-pressed={kind === id} disabled={busy} onclick={() => { kind = id; results = []; check = null }}>{label}</button>{/each}
    </div>
    {#if kind === 'firmware'}
    <section class="space-y-2.5 card p-4">
      {#if !app.status.pss}
        <div class="note note-warn flex items-center gap-2"><span class="min-w-0 flex-1">This espvault's firmware cannot sign ESP32 firmware yet. Update it first.</span><button type="button" class="btn h-7" onclick={() => go('esp32')}>Firmware</button></div>
      {/if}
      {#if chips.length}
        <label class="field"><span>Sign with</span>
          <select class="input" bind:value={chipKey} disabled={busy}>
            {#each chips as k (k.id)}<option value={k.id}>{k.label} · RSA 3072</option>{/each}
          </select>
        </label>
        <p class="hint">Key digest in the chip: <span class="font-mono break-all select-text">{chips.find((k) => k.id === chipKey)?.digest}</span></p>
        <div class="flex flex-wrap items-center gap-2">
          <button type="button" class="btn btn-primary" disabled={busy || !chipKey || !app.status.pss} onclick={signFirmware}>{#if busy}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name="edit" />{/if} Choose firmware and sign</button>
          <span class="hint">.bin · signed in place, an older signature is replaced</span>
        </div>
      {:else}
        <p>No key can sign ESP32 firmware yet. It needs an RSA key of 3072 bits with its private part.</p>
        <button type="button" class="btn" onclick={() => go('rsa')}>Keys & certificates</button>
      {/if}
      {#if error}<p class="note note-warn">{error}</p>{/if}
    </section>
    {:else}
    <section class="space-y-2.5 card p-4">
      {#if usable.length}
        <label class="field"><span>Sign with</span>
          <select class="input" bind:value={keyId} disabled={busy}>
            {#each usable as k (k.id)}<option value={k.id}>{k.label} · {k.subject} · {k.algName}{k.selfSigned ? ' · self-signed' : ''}</option>{/each}
          </select>
        </label>
        {#if chosen}<p class="hint">{chosen.selfSigned ? `Certificate “${chosen.subject}”, issued by itself, valid until ${chosen.until}.` : `Certificate “${chosen.subject}”, issued by ${chosen.issuer}, valid until ${chosen.until}.`}</p>{/if}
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
          <li>Go to <button type="button" class="text-accent hover:underline" onclick={() => go('rsa')}>Keys & certificates</button> and generate an RSA or ECDSA P-256 key.</li>
          <li>In its menu: “Make self-signed certificate” with Used for: Code signing (for your own computers), or “Make certificate request (CSR)” and send it to a CA that issues code-signing certificates (trusted by every Windows computer).</li>
        </ol>
      {/if}
      {#if keys.some((k) => k.problem)}
        <details class="text-sm"><summary class="text-mute cursor-pointer">Keys with a certificate that cannot sign programs</summary>
          <ul class="mt-1 space-y-0.5">{#each keys.filter((k) => k.problem) as k (k.id)}<li><b>{k.label}</b>: {tr(k.problem)}</li>{/each}</ul>
        </details>
      {/if}
      {#if error}<p class="note note-warn">{error}</p>{/if}
    </section>
    {/if}

    {#if results.length}
      <section>
        <h2 class="pb-1.5 text-[11.5px] font-semibold text-mute">Signed</h2>
        <div class="space-y-1">
          {#each results as r (r.path)}
            <div class="flex items-center gap-2 card px-3 py-2 text-sm" title={r.path}>
              <Icon name={r.ok ? 'check' : 'warning'} class="h-4 w-4 shrink-0 {r.ok ? 'text-ok' : 'text-bad'}" />
              <span class="min-w-0 flex-1 truncate"><b>{r.name}</b> · {tr(r.message)}{r.ok && r.timestamped ? ' · timestamped' : ''}</span>
            </div>
          {/each}
        </div>
      </section>
    {/if}

    {#if check}
      <p class="note {check.ok ? '' : 'note-warn'}"><b>{check.name}</b>: {tr(check.message)}</p>
    {/if}

    <p class="hint">{#if kind === 'firmware'}For secure boot on the ESP32-S3, C3 and C6, the same as espsecure.py makes. A chip with secure boot only starts firmware that is signed with a key it knows. The private key never leaves the espvault.{:else}Windows trusts the signature when it trusts the certificate: a code-signing certificate from a public CA, or your own CA certificate added to “Trusted Root Certification Authorities” (and the certificate to “Trusted Publishers”) on your computers. The private key never leaves the espvault.{/if}</p>
  {/if}
</div>
