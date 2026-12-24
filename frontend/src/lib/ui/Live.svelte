<script>
  import { onMount } from 'svelte'
  import { live, liveKey, watchLive, speedLevel, delayLevel, fmtSpeed, BARS } from '../live.svelte.js'
  import { fmtBytes } from '../store.svelte.js'
  import { tr } from '../i18n.js'

  let { kind, server, id, class: cls = '' } = $props()
  onMount(watchLive)

  let t = $derived(live[liveKey(kind, server, id)])
  const speedTone = ['var(--color-faint)', 'var(--color-slow)', 'var(--color-mid)', 'var(--color-fast)']
  const speedWord = [tr('idle'), tr('slow'), tr('normal'), tr('fast')]
  const delayTone = ['var(--color-faint)', 'var(--color-bad)', 'var(--color-slow)', 'var(--color-fast)', 'var(--color-fast)']
  const delayWord = [tr('measuring'), 'slow connection', 'fair connection', 'good connection', 'excellent connection']
  let signal = $derived(t?.on ? delayLevel(t.ms) : 0)
  // Small traffic stays visible next to a big peak: the height is a square root.
  let top = $derived(Math.max(1024 ** 2, ...(t?.bars ?? []).flat()))
  const tall = (n) => (n < 1024 ? 0 : Math.max(1.5, Math.sqrt(n / top) * 10))
  let bars = $derived([...Array(Math.max(0, BARS - (t?.bars.length ?? 0))).fill([0, 0]), ...(t?.bars ?? [])])
</script>

{#snippet speed(name, n, total, path)}
  {@const level = speedLevel(n)}
  {@const [value, unit] = fmtSpeed(n)}
  <span class="live-chip w-[92px]" style="--tone: {speedTone[level]}" title="{name}: {speedWord[level]} · {fmtBytes(total)} since it was opened">
    <svg viewBox="0 0 16 16" class="h-4 w-4 shrink-0 {level ? 'live-' + path : ''}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d={path === 'down' ? 'M8 3v9M4.5 8.7L8 12.2l3.5-3.5' : 'M8 13V4M4.5 7.3L8 3.8l3.5 3.5'} />
    </svg>
    <span class="font-semibold tabular-nums live-tone">{value}</span><span class="-ml-0.5 text-[11px] text-mute">{unit}</span>
    <span class="sr-only">{name}, {speedWord[level]}</span>
  </span>
{/snippet}

{#if t}
  <div class="flex h-7 items-center gap-1 text-[12.5px] {cls}">
    <span class="live-chip w-[78px]" style="--tone: {t.on ? delayTone[signal] : 'var(--color-slow)'}" title={t.on ? `Delay to the server: ${delayWord[signal]}` : 'Connecting to the server again'}>
      <svg viewBox="0 0 16 16" class="h-4 w-4 shrink-0 {t.on ? '' : 'animate-pulse'}" fill="currentColor" aria-hidden="true">
        {#each [0, 1, 2, 3] as i}<rect x={1.5 + i * 3.5} y={10.5 - i * 2.7} width="2.4" height={3.5 + i * 2.7} rx="1" opacity={i < signal ? 1 : 0.28} />{/each}
      </svg>
      {#if t.on}<span class="font-semibold tabular-nums live-tone">{t.ms ? (t.ms < 10 ? t.ms.toFixed(1) : Math.round(t.ms)) : '–'}</span><span class="-ml-0.5 text-[11px] text-mute">ms</span>
      {:else}<span class="live-tone font-semibold">Offline</span>{/if}
      <span class="sr-only">{delayWord[signal]}</span>
    </span>
    {#if t.on}
      {@render speed('Download', t.down, t.read, 'down')}
      {@render speed('Upload', t.up, t.written, 'up')}
    {:else}<span class="truncate text-mute">Connecting again…</span>{/if}
    <svg viewBox="0 0 {BARS * 5} 24" preserveAspectRatio="none" class="ml-auto h-7 max-w-[340px] min-w-0 flex-1" role="img" aria-label="Speed of the last {BARS} seconds">
      <title>Last {BARS} seconds: download above, upload below</title>
      <rect x="0" y="11.75" width={BARS * 5} height="0.5" fill="#ffffff24" />
      {#each bars as [down, up], i}
        {#if down >= 1024}<rect x={i * 5} y={11.5 - tall(down)} width="3.4" height={tall(down)} rx="0.8" fill={speedTone[speedLevel(down)]} />{/if}
        {#if up >= 1024}<rect x={i * 5} y="12.5" width="3.4" height={tall(up)} rx="0.8" fill={speedTone[speedLevel(up)]} opacity="0.65" />{/if}
      {/each}
    </svg>
  </div>
{/if}
