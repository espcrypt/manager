<script>
  let { value = $bindable(64), disabled = false } = $props()
  const lengths = [
    [32, 'Short', '256 bits, as strong as the AES-256 encryption of the vault itself. Takes the least room on your espvault.'],
    [64, 'Standard', '512 bits, the best choice for almost everyone. Exactly as much as VeraCrypt can use of a keyfile.'],
    [256, 'Long', '2048 bits. VeraCrypt mixes it down to 512 bits, so it is not harder to guess than Standard. It only takes more room on your espvault.'],
  ]
</script>

<div class="field"><span>Keyfile length</span>
  <div class="seg">{#each lengths as [bytes, label] (bytes)}<button type="button" {disabled} aria-pressed={value === bytes} onclick={() => (value = bytes)}>{label} · {bytes} bytes</button>{/each}</div>
  <p class="hint mt-1.5">{lengths.find((x) => x[0] === value)?.[2]}</p>
</div>
