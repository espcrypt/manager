<script>
  import { app, boardState, askUnlock, go } from '../store.svelte.js'
  import UnlockFields from '../shell/UnlockFields.svelte'
  import Icon from './Icon.svelte'
  import Busy from './Busy.svelte'
  import Offline from './Offline.svelte'

  // What a page shows while the espvault is not unlocked. small: a line above
  // things that can be shown already.
  let { text = '', small = false, class: extra = '' } = $props()
  let phase = $derived(boardState())
</script>

{#if small}
  <div class="note flex items-center gap-2.5 {extra}">
    <Icon name={phase === 'locked' ? 'lock' : 'usb'} class="h-4 w-4 shrink-0 text-accent" />
    <span class="min-w-0 flex-1">{phase === 'locked' ? 'Your espvault is locked.' : 'Your espvault is not connected.'} {text}</span>
    {#if phase === 'locked'}<button type="button" class="btn btn-primary h-7" onclick={() => askUnlock()}>Unlock</button>{/if}
  </div>
{:else if phase === 'locked'}
  <div class="grid min-h-full place-items-center px-6 pb-16 {extra}">
    <div class="card w-full max-w-sm px-7 py-8 text-center">
      <span class="mx-auto grid h-14 w-14 place-items-center rounded-2xl bg-accent/10 text-accent"><Icon name="lock" class="h-6 w-6" /></span>
      <p class="mt-4 text-[16px] font-semibold text-ink">Your espvault is locked</p>
      {#if text}<p class="mt-1 text-[13px] leading-relaxed text-mute">{text}</p>{/if}
      <div class="mt-5 space-y-2.5"><UnlockFields /></div>
    </div>
  </div>
{:else if phase === 'none' || phase === 'searching'}
  <div class="flex min-h-full flex-col pb-10"><Offline searching={phase === 'searching'} /></div>
{:else if phase === 'setup' || phase === 'storage'}
  <div class="card mx-auto max-w-sm p-6 text-center {extra}">
    <p class="text-[13.5px] text-ink">{phase === 'storage' ? 'Prepare the storage first' : 'Choose a passphrase first'}</p>
    <button type="button" class="btn btn-primary mt-3" onclick={() => { app.setupDone = false; go('security') }}>Continue</button>
  </div>
{:else}
  <Busy text="Reading your espvault…" rows={3} />
{/if}
