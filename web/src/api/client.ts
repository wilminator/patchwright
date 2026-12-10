// A small typed wrapper around fetch for the Patchwright REST API
// (docs/api.md). Every call goes to /api/v1, sends the session cookie, and
// turns `{"error": {"code", "message"}}` responses into an ApiError.

export const API_BASE = "/api/v1";

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

type Query = Record<string, string | number | boolean | undefined | null>;

/** Builds "?a=1&b=2", skipping empty values so filters can be passed as-is. */
export function qs(params: Query): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "" || v === false) continue;
    sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

// Requests that must not trigger the "go to login" redirect on 401: the
// login page itself checks /auth/me to see if you're already signed in.
const NO_REDIRECT = ["/auth/me", "/auth/login", "/auth/providers"];

function redirectToLogin() {
  const here = window.location.pathname + window.location.search;
  if (window.location.pathname === "/login") return;
  window.location.assign(`/login?return_to=${encodeURIComponent(here)}`);
}

export async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  // CSRF protection: the server rejects cookie-authenticated state changes
  // without this header, and browsers can't add it cross-site without CORS.
  if (method !== "GET") headers["X-Requested-With"] = "patchwright";

  let payload: BodyInit | undefined;
  if (body instanceof FormData) {
    payload = body; // the browser sets the multipart boundary itself
  } else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }

  const res = await fetch(API_BASE + path, {
    method,
    headers,
    body: payload,
    credentials: "include",
  });

  if (res.status === 401 && !NO_REDIRECT.some((p) => path.startsWith(p))) {
    redirectToLogin();
  }

  if (!res.ok) {
    let code = "internal";
    let message = `${res.status} ${res.statusText}`;
    try {
      const data = await res.json();
      if (data?.error) {
        code = data.error.code ?? code;
        message = data.error.message ?? message;
      }
    } catch {
      // Non-JSON error body (e.g. a proxy page); keep the status text.
    }
    throw new ApiError(res.status, code, message);
  }

  if (res.status === 204) return undefined as T;
  const text = await res.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, body?: unknown) => request<T>("POST", path, body ?? {}),
  patch: <T>(path: string, body: unknown) => request<T>("PATCH", path, body),
  put: <T>(path: string, body: unknown) => request<T>("PUT", path, body),
  del: <T = void>(path: string, body?: unknown) => request<T>("DELETE", path, body),
};

/** Human-readable text for any thrown error. */
export function errorText(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error) return err.message;
  return String(err);
}
