/** The API answered with an error, or could not be reached (status 0). */
export class GvaApiError extends Error {
	readonly status: number;
	readonly code?: string;

	constructor(message: string, status: number, code?: string) {
		super(message);
		this.name = 'GvaApiError';
		this.status = status;
		this.code = code;
	}
}

/** A run did not reach a finished state before the polling deadline. */
export class GvaTimeoutError extends Error {
	constructor(runId: string, timeoutMs: number) {
		super(`Run ${runId} did not finish within ${Math.round(timeoutMs / 1000)}s`);
		this.name = 'GvaTimeoutError';
	}
}
