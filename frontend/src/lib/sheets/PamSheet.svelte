<script>
  import { onMount } from 'svelte'
  import { app, Go, run } from '../store.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import Spinner from '../ui/Spinner.svelte'
  import Icon from '../ui/Icon.svelte'

  // Sign in to sudo (and the Linux login screen) with the espvault: pam-u2f.
  let st = $state(null)
  let busy = $state(false)
  let error = $state('')
  const close = () => { if (!busy) app.sheet = null }
  const load = async () => { st = await Go.PamStatus().catch(() => null) }
  onMount(load)

  async function register() {
    busy = true
    error = ''
    try {
      await Go.PamRegister()
    } catch (e) {
      error = String(e?.message ?? e)
    }
    busy = false
    await load()
  }
  const copy = (text) => run(() => Go.CopyText(text), 'Copied')
</script>

<Sheet title="Sign in to sudo with the espvault" onclose={close}>
  {#if !st}
    <p class="hint">Looking…</p>
  {:else if !st.supported}
    <p class="note">{st.note}</p>
  {:else}
    <p class="hint">With pam-u2f, <span class="font-mono">sudo</span>{st.os === 'linux' ? ' and the login screen' : ''} accept a BOOT press on the espvault (plugged in over USB) instead of your password. Your password keeps working when the board is not there.</p>

    <div class="flex items-start gap-2">
      <Icon name={st.tool ? 'check' : 'download'} class="mt-0.5 h-4 w-4 shrink-0 {st.tool ? 'text-ok' : 'text-mute'}" />
      <div class="min-w-0 flex-1 space-y-1">
        <p class="text-[12.5px] text-ink">1. Install pam-u2f</p>
        {#if st.tool}<p class="hint">Installed ({st.toolPath}).</p>
        {:else}<button type="button" class="btn w-full justify-start font-mono text-[11px]" onclick={() => copy(st.install)}><Icon name="copy" />{st.install}</button>
          <p class="hint">Run it in a terminal, then <button type="button" class="underline" onclick={load}>check again</button>.</p>{/if}
      </div>
    </div>

    <div class="flex items-start gap-2">
      <Icon name={st.registered ? 'check' : 'key'} class="mt-0.5 h-4 w-4 shrink-0 {st.registered ? 'text-ok' : 'text-mute'}" />
      <div class="min-w-0 flex-1 space-y-1">
        <p class="text-[12.5px] text-ink">2. Add this espvault</p>
        <p class="hint">{st.registered ? `${st.user} has ${st.registered} key${st.registered === 1 ? '' : 's'} in ${st.keysFile}. Add another to have a spare.` : `Saved in ${st.keysFile}, for ${st.user}.`} Press BOOT when the board blinks.</p>
        <button type="button" class="btn" disabled={!st.tool || busy} onclick={register}>{#if busy}<Spinner class="h-3.5 w-3.5" />Press BOOT…{:else}<Icon name="plus" />{st.registered ? 'Add another key' : 'Add the espvault'}{/if}</button>
        {#if error}<p class="note note-warn break-words">{error}</p>
          <p class="hint">With a passkey PIN on the board, run this in a terminal instead (it asks the PIN):</p>
          <button type="button" class="btn w-full justify-start font-mono text-[11px]" onclick={() => copy(st.terminal)}><Icon name="copy" />{st.terminal}</button>{/if}
      </div>
    </div>

    <div class="flex items-start gap-2">
      <Icon name="shield" class="mt-0.5 h-4 w-4 shrink-0 text-mute" />
      <div class="min-w-0 flex-1 space-y-1">
        <p class="text-[12.5px] text-ink">3. Turn it on (as root)</p>
        <p class="hint">Add this line to <span class="font-mono">{st.pamFile}</span>:</p>
        <button type="button" class="btn w-full justify-start font-mono text-[11px]" onclick={() => copy(st.pamLine)}><Icon name="copy" />{st.pamLine}</button>
        <p class="hint">{st.note}</p>
        {#if st.loginFile}<p class="hint">For the login screen: the same line in {st.loginFile}.</p>{/if}
        <p class="note note-warn">Keep a root terminal open while you try <span class="font-mono">sudo -k; sudo true</span>, so a typo in the PAM file cannot lock you out. The app never changes files in /etc itself.</p>
      </div>
    </div>
  {/if}
  {#snippet footer()}
    <button type="button" class="btn" onclick={close} disabled={busy}>Close</button>
  {/snippet}
</Sheet>
