import type { ErrorBody } from "./contract";

/**
 * Something the API refused or that never reached it. `code` is the server's stable
 * `ErrorBody.code` when it sent one; `detail` is safe to show to the user. The request
 * body is never copied in, so an MFA code or token can never leak through an error.
 */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly detail: string;
  readonly route: string;

  constructor(status: number, code: string, detail: string, route: string) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.detail = detail;
    this.route = route;
  }

  /** Build the error from a non-2xx response, preferring the server's `ErrorBody`. */
  static async fromResponse(response: Response, route: string): Promise<ApiError> {
    let body: unknown = null;
    try {
      body = await response.json();
    } catch {
      body = null;
    }
    if (ApiError.isErrorBody(body)) {
      return new ApiError(response.status, body.code, body.detail, route);
    }
    const reason = response.statusText || "Request failed";
    return new ApiError(response.status, `http_${response.status}`, `${reason} (HTTP ${response.status}).`, route);
  }

  static network(route: string): ApiError {
    return new ApiError(0, "network", "Could not reach the GVA server. Check that gva serve is running.", route);
  }

  static timeout(route: string): ApiError {
    return new ApiError(0, "timeout", "The GVA server took too long to answer. Try again.", route);
  }

  static unreadable(status: number, route: string): ApiError {
    return new ApiError(status, "unreadable", "The server sent a response the UI could not read.", route);
  }

  private static isErrorBody(value: unknown): value is ErrorBody {
    if (typeof value !== "object" || value === null) return false;
    const candidate = value as Record<string, unknown>;
    return typeof candidate.code === "string" && typeof candidate.detail === "string";
  }

  isAuth(): boolean {
    return this.status === 401;
  }

  isNotFound(): boolean {
    return this.status === 404;
  }

  isNotFinished(): boolean {
    return this.status === 409;
  }

  /** Client mistakes are not worth retrying; network trouble and 5xx are. */
  isRetryable(): boolean {
    return this.status === 0 || this.status >= 500;
  }
}
