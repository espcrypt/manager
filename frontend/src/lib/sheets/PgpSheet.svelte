<script>
  import { app, Go, run } from '../store.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import Spinner from '../ui/Spinner.svelte'
  import Icon from '../ui/Icon.svelte'
  import { tr } from '../i18n.js'

  // 'pgp-sign' (with app.sheet.key) or 'pgp-verify'
  const sign = app.sheet.type === 'pgp-sign'
  const key = app.sheet.key
  let text = $state('')
  let output = $state('')
  let result = $state(null)
  let busy = $state(false)
  const close = () => { if (!busy) app.sheet = null }

  async function submit() {
    if (busy || !text.trim()) return
    busy = true
    output = ''
    result = null
    if (sign) {
      output = (await run(() => Go.SignPGPMessage(key.id, text))) ?? ''
    } else {
      try { result = await Go.VerifyPGPMessage(text) } catch (e) { result = { valid: false, error: tr(String(e?.message ?? e)) } }
    }
    busy = false
  }
</script>

<Sheet title={sign ? `Sign a message · ${key.label}` : 'Verify a PGP message'} onclose={close} onsubmit={submit}>
  {#if sign}
    <label class="field"><span>Message</span>
      <textarea class="input !h-32 text-[12px]" bind:value={text} spellcheck="false" placeholder="The text to sign" disabled={busy}></textarea>
    </label>
    <p class="hint">Signed on your espvault with “{key.label}” (OpenPGP, SHA-256). Others check it with its PGP public key (menu: Export PGP public key) in gpg, Kleopatra or this app.</p>
    {#if output}
      <label class="field"><span>Signed message</span>
        <textarea class="input !h-40 font-mono text-[10.5px]" readonly value={output}></textarea>
      </label>
      <button type="button" class="btn" onclick={() => run(() => Go.CopyText(output), 'Copied')}><Icon name="copy" /> Copy signed message</button>
    {/if}
  {:else}
    <label class="field"><span>Signed message</span>
      <textarea class="input !h-40 font-mono text-[10.5px]" bind:value={text} spellcheck="false" placeholder="-----BEGIN PGP SIGNED MESSAGE-----" disabled={busy}></textarea>
    </label>
    <p class="hint">Checked against the RSA and ECDSA keys on this espvault.</p>
    {#if result}
      {#if result.error}<p class="note note-warn">{tr(result.error)}</p>
      {:else if result.valid}<p class="note text-ok">Valid signature by “{result.key}”{result.signed ? `, signed ${result.signed}` : ''}.<br /><span class="font-mono text-[10px]">{result.fingerprint}</span></p>
      {:else}<p class="note note-warn">NOT valid: the message was changed, or the signature does not belong to “{result.key}”.</p>{/if}
    {/if}
  {/if}
  {#snippet footer()}
    <button type="button" class="btn" onclick={close} disabled={busy}>Close</button>
    <button type="submit" class="btn btn-primary" disabled={busy || !text.trim()}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}{sign ? 'Sign' : 'Verify'}</button>
  {/snippet}
</Sheet>
