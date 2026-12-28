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

/** The worker does some things later. Wait for its real outcome before telling anyone that it happened. */
export async function finished(jobId: string, what: string, tries = 60) {
  for (let i = 0; i < tries; i++) {
    const job = await api<{ status: string; error: string }>(`/jobs/${jobId}`);
    if (job.status === "done") return;
    if (job.error) throw new ApiError(503, "job_failed", job.error);
    await new Promise((done) => setTimeout(done, 250));
  }
  throw new ApiError(503, "job_waiting", `${what} is still waiting. Check that the worker is running.`);
}

export const patch = <T,>(path: string, body: unknown = {}) => api<T>(path, { method: "PATCH", body });

export const query = (params: Record<string, string | number | boolean | undefined>) => {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) if (value !== undefined && value !== "") search.set(key, String(value));
  return search.size ? `?${search}` : "";
};
