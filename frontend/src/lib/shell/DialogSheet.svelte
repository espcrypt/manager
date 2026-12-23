<script>
  import { app } from '../store.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import Spinner from '../ui/Spinner.svelte'
  import { ConfirmOnBoard } from '../../../wailsjs/go/main/App.js'
  import Password from '../ui/Password.svelte'

  // 'idle' → 'waiting' (board asked) → done; 'screen' = board cannot, use the button.
  let boardState = $state('idle')
  let boardError = $state('')

  function close(result) {
    if (app.dialog && app.dialog.input !== undefined) result = result ? app.dialog.input : null
    app.dialog?.resolve(result)
    app.dialog = null
    boardState = 'idle'
    boardError = ''
  }

  async function submit() {
    if (app.dialog?.board !== 'confirm' || boardState === 'screen') return close(true)
    if (boardState === 'waiting') return
    boardState = 'waiting'
    boardError = ''
    try {
      const r = await ConfirmOnBoard()
      if (!app.dialog) return
      if (r === 'confirmed') return close(true)
      boardState = 'screen'
    } catch (e) {
      boardState = 'idle'
      boardError = String(e?.message ?? e).includes('not confirmed') ? 'Not confirmed on the board in time. Try again.' : String(e?.message ?? e)
    }
  }
</script>

{#if app.dialog}
  <Sheet title={app.dialog.title} z="z-50" onclose={() => { if (boardState !== 'waiting') close(false) }} onsubmit={submit}>
    {#if app.dialog.message}<p class="leading-relaxed whitespace-pre-line">{app.dialog.message}</p>{/if}
    {#if app.dialog.choices}<select class="input" bind:value={app.dialog.input}>{#each app.dialog.choices as [value, label]}<option {value}>{label}</option>{/each}</select>
    {:else if app.dialog.input !== undefined}{#if app.dialog.secret}<Password bind:value={app.dialog.input} autocomplete="off" />{:else}<input class="input" bind:value={app.dialog.input} />{/if}{/if}
    {#if app.dialog.board && app.status.skipConfirm}
      <p class="text-mute text-sm">The BOOT confirmation is off for this espvault (Device → Passphrase & safety).</p>
    {:else if app.dialog.board === 'confirm'}
      {#if boardState === 'waiting'}
        <div class="flex items-center gap-2 rounded-lg border border-line px-3 py-2.5">
          <Spinner class="h-4 w-4" />
          <span>On the espvault: <b>press BOOT</b> once, then <b>hold BOOT</b> for 2 seconds.</span>
        </div>
      {:else if boardState === 'screen'}
        <p class="text-mute text-sm">This board cannot confirm on its own yet (update its firmware), so confirm here.</p>
      {:else}
        <p class="text-mute text-sm">You confirm this on the espvault itself: press BOOT, then hold BOOT for 2 seconds.</p>
      {/if}
    {:else if app.dialog.board === 'after'}
      <p class="text-mute text-sm">After this, the espvault asks you to press BOOT and then hold BOOT for 2 seconds.</p>
    {/if}
    {#if boardError}<p class="text-bad text-sm">{boardError}</p>{/if}
    {#snippet footer()}
      <button type="button" class="btn" disabled={boardState === 'waiting'} onclick={() => close(false)}>Cancel</button>
      <button type="submit" class="btn {app.dialog?.danger ? 'btn-danger' : 'btn-primary'}" disabled={boardState === 'waiting'}>
        {#if boardState === 'waiting'}Waiting for the board…{:else if app.dialog?.board === 'confirm' && boardState !== 'screen' && !app.status.skipConfirm}Confirm on the board{:else}{app.dialog?.confirmText}{/if}
      </button>
    {/snippet}
  </Sheet>
{/if}
