<script lang="ts">
  type Result = 'success' | 'denied' | 'error';
  type EventRow = {
    id: string; time: string; event: string; result: Result; httpStatus: number;
    code: string | null; appId: string | null; audience: string | null;
  };
  type Page = { items: EventRow[]; nextBeforeId: string | null };
  type Stats = { counts: Record<string, Record<Result, number>> };
  const eventNames = ['provider.verify', 'token.issue', 'token.verify', 'forwardauth.denied', 'token.introspect'];
  const outcomeNames: Result[] = ['success', 'denied', 'error'];
  const utc = (date: Date) => date.toISOString().slice(0, 19);
  let from = $state(utc(new Date(Date.now() - 3_600_000)));
  let to = $state(utc(new Date()));
  let event = $state('');
  let result = $state('');
  let appId = $state('');
  let audience = $state('');
  let code = $state('');
  let busy = $state(false);
  let error = $state('');
  let rows = $state<EventRow[]>([]);
  let next = $state<string | null>(null);
  let stats = $state<Stats['counts']>({});
  let lastQuery = new URLSearchParams();

  async function read<T>(endpoint: string, params: URLSearchParams): Promise<T> {
    const response = await fetch(`./api/v1/${endpoint}?${params}`, { cache: 'no-store' });
    if (!response.ok) throw new Error(`Request failed with HTTP ${response.status}`);
    return await response.json() as T;
  }

  async function search() {
    busy = true;
    error = '';
    const query = new URLSearchParams({ from: from + 'Z', to: to + 'Z' });
    for (const [key, value] of Object.entries({ event, result, appId, audience, code })) {
      if (value.trim()) query.set(key, value.trim());
    }
    try {
      const [page, summary] = await Promise.all([read<Page>('events', query), read<Stats>('stats', query)]);
      rows = page.items;
      next = page.nextBeforeId;
      stats = summary.counts;
      lastQuery = query;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Request failed';
    } finally {
      busy = false;
    }
  }

  async function loadMore() {
    if (!next) return;
    busy = true;
    error = '';
    const query = new URLSearchParams(lastQuery);
    query.set('beforeId', next);
    try {
      const page = await read<Page>('events', query);
      rows = [...rows, ...page.items];
      next = page.nextBeforeId;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Request failed';
    } finally {
      busy = false;
    }
  }
</script>

<main class="mx-auto max-w-7xl space-y-8 p-6">
  <header class="flex flex-wrap items-baseline justify-between gap-4 border-b border-slate-300 pb-4 dark:border-slate-700">
    <h1 class="text-2xl font-semibold">Attestation Gateway audit</h1>
    <a class="underline" href="https://github.com/michibiki-io/attestation-gateway">GitHub</a>
  </header>
  <form class="grid gap-3 md:grid-cols-4" onsubmit={(e) => { e.preventDefault(); void search(); }}>
    <label>From (UTC)<input class="block w-full rounded border p-1" type="datetime-local" step="1" bind:value={from} required /></label>
    <label>To (UTC)<input class="block w-full rounded border p-1" type="datetime-local" step="1" bind:value={to} required /></label>
    <label>Event<select class="block w-full rounded border p-1" bind:value={event}>
      <option value="">All</option>{#each eventNames as name (name)}<option value={name}>{name}</option>{/each}
    </select></label>
    <label>Result<select class="block w-full rounded border p-1" bind:value={result}>
      <option value="">All</option>{#each outcomeNames as name (name)}<option value={name}>{name}</option>{/each}
    </select></label>
    <label>Application<input class="block w-full rounded border p-1" type="text" bind:value={appId} /></label>
    <label>Audience<input class="block w-full rounded border p-1" type="text" bind:value={audience} /></label>
    <label>Code<input class="block w-full rounded border p-1" type="text" bind:value={code} /></label>
    <button class="self-end rounded bg-blue-700 p-2 text-white" disabled={busy}>Search</button>
  </form>
  {#if error}<p role="alert">{error}</p>{/if}
  {#if busy}<p role="status">Loading audit data…</p>{/if}
  {#if Object.keys(stats).length}
    <section class="overflow-auto">
      <h2 class="mb-2 text-xl font-semibold">Requests by result</h2>
      <table class="w-full text-left">
        <thead><tr><th>Event</th><th>Success</th><th>Denied</th><th>Error</th></tr></thead>
        <tbody>
          {#each Object.entries(stats) as [name, count] (name)}
            <tr><th scope="row">{name}</th><td>{count.success}</td><td>{count.denied}</td><td>{count.error}</td></tr>
          {/each}
        </tbody>
      </table>
    </section>
    <section class="overflow-auto">
      <h2 class="mb-2 text-xl font-semibold">Audit events</h2>
      <table class="w-full text-left">
        <thead><tr><th>Time (UTC)</th><th>Event</th><th>Result</th><th>HTTP</th><th>Code</th><th>Application</th><th>Audience</th></tr></thead>
        <tbody>
          {#each rows as row (row.id)}
            <tr><td>{row.time}</td><td>{row.event}</td><td>{row.result}</td><td>{row.httpStatus}</td><td>{row.code ?? '—'}</td><td>{row.appId ?? '—'}</td><td>{row.audience ?? '—'}</td></tr>
          {:else}
            <tr><td colspan="7">No events in the selected period.</td></tr>
          {/each}
        </tbody>
      </table>
      {#if next}<button class="my-4 rounded border p-2" onclick={loadMore} disabled={busy}>Load older events</button>{/if}
    </section>
  {/if}
</main>
