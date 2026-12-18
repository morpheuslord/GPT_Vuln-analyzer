import type { HttpSender } from '../../src/GvaClient';

/**
 * A sender on global fetch with an optional bearer token. Only the tests use it (nock intercepts
 * fetch); inside n8n the node sends through httpRequestWithAuthentication instead.
 */
export function fetchSender(token?: string, fetchImpl: typeof fetch = fetch): HttpSender {
	return async ({ method, url, body }) => {
		const headers: Record<string, string> = { Accept: 'application/json' };
		if (token) headers.Authorization = `Bearer ${token}`;
		if (body !== undefined) headers['Content-Type'] = 'application/json';
		const response = await fetchImpl(url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
		const text = await response.text();
		let parsed: unknown = text;
		try {
			parsed = text ? JSON.parse(text) : undefined;
		} catch {
			// keep the raw text; the client reports it as non-JSON
		}
		return { status: response.status, body: parsed };
	};
}
