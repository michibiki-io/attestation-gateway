export type AttestationOptions = {
  exchangeURL: string;
  appId: string;
  getProof: () => Promise<string>;
};

type ExchangeResult = {
  token: string;
  expireTimeMillis: number;
  singleUse: boolean;
};

export function createAttestationClient(options: AttestationOptions) {
  const cache = new Map<string, ExchangeResult>();
  const pending = new Map<string, Promise<ExchangeResult>>();
  const { exchangeURL, appId, getProof } = options;

  async function exchange(audience: string, singleUse: boolean): Promise<ExchangeResult> {
    const response = await fetch(exchangeURL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ appId, audience, proof: await getProof() }),
      cache: 'no-store',
      credentials: 'omit',
      redirect: 'error'
    });
    if (!response.ok) throw new Error(`Attestation exchange failed (${response.status})`);
    const result: ExchangeResult = await response.json();
    if (typeof result.token !== 'string' || result.token.length === 0 ||
        !Number.isSafeInteger(result.expireTimeMillis) ||
        result.expireTimeMillis <= Date.now() || result.singleUse !== singleUse) {
      throw new Error('Unexpected attestation token response');
    }
    return result;
  }

  return {
    async getToken(audience: string): Promise<string> {
      const cached = cache.get(audience);
      if (cached && Date.now() < cached.expireTimeMillis - 30_000) return cached.token;
      const active = pending.get(audience);
      if (active) return (await active).token;
      const request = exchange(audience, false);
      pending.set(audience, request);
      try {
        const result = await request;
        cache.set(audience, result);
        return result.token;
      } finally {
        pending.delete(audience);
      }
    },
    async getSingleUseToken(audience: string): Promise<string> {
      return (await exchange(audience, true)).token;
    },
    onResponse(audience: string, status: number) {
      if (status === 401) cache.delete(audience);
    }
  };
}
