<script>
  let { to = $bindable(), disabled = false } = $props()
</script>

<div class="grid grid-cols-[1fr_90px] gap-2">
  <label class="field"><span>Internal address, in your own network</span><input class="input" bind:value={to.host} placeholder="nas.local or 192.168.1.20" autocapitalize="off" autocomplete="off" spellcheck="false" {disabled} /></label>
  <label class="field"><span>Port</span><input class="input" type="number" min="1" max="65535" bind:value={to.port} {disabled} /></label>
  <label class="field"><span>External address, from anywhere else</span><input class="input" bind:value={to.outside} placeholder="Public IP address, domain name or VPN address" autocapitalize="off" autocomplete="off" spellcheck="false" {disabled} /></label>
  <label class="field"><span>Port</span><input class="input" type="number" min="1" max="65535" bind:value={to.outsidePort} {disabled} /></label>
</div>
<p class="hint">One is enough. With both, espcrypt checks which one reaches your server each time it connects, and changes over by itself when you go to another network.</p>
