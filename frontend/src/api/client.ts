export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

let csrf = "";
export const setCsrf = (value: string) => { csrf = value; };

export async function api<T>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method: init.method ?? (init.body === undefined ? "GET" : "POST"),
      credentials: "same-origin",
      headers: { ...(init.body === undefined ? {} : { "Content-Type": "application/json" }), "X-CSRF-Token": csrf },
      body: init.body === undefined ? undefined : JSON.stringify(init.body),
    });
  } catch {
    throw new ApiError(0, "offline", "The AegisAI server cannot be reached. Check that it is running.");
  }
  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as { error?: { code: string; message: string; details?: { field: string; problem: string }[] } } | null;
    const detail = body?.error?.details?.[0];
    throw new ApiError(response.status, body?.error?.code ?? "http", (body?.error?.message ?? `The server answered ${response.status}.`) + (detail ? ` ${detail.field}: ${detail.problem}.` : ""));
  }
  return (await response.json()) as T;
}

export const post = <T,>(path: string, body: unknown = {}) => api<T>(path, { body });

export const patch = <T,>(path: string, body: unknown = {}) => api<T>(path, { method: "PATCH", body });

export const query = (params: Record<string, string | number | boolean | undefined>) => {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) if (value !== undefined && value !== "") search.set(key, String(value));
  return search.size ? `?${search}` : "";
};
