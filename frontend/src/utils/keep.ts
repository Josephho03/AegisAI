/** Small preferences kept in this browser. Storage can be blocked, for example in a private window; then nothing is kept and nothing breaks. */
export const kept = (key: string): string | null => { try { return localStorage.getItem(key); } catch { return null; } };
export const keep = (key: string, value: string) => { try { localStorage.setItem(key, value); } catch { /* not kept */ } };
