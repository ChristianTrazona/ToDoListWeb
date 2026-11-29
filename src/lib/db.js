// Minimal Supabase client for the Worker. Talks to PostgREST over HTTPS, so it
// works inside a Cloudflare Worker without a TCP driver or the heavy
// @supabase/supabase-js bundle. Uses the service role key, so RLS is bypassed
// and every call is server-side only.
//
// Usage:
//   const db = createDb(env);
//   const user = await db.one('users', 'id,full_name,...', { email: `eq.${email}` });
//   await db.insert('users', { ... });
//   await db.update('users', { ... }, { id: `eq.${id}` });
//   await db.delete('users', { id: `eq.${id}` });

export function createDb(env) {
  const base = `${String(env.SUPABASE_URL || "").replace(/\/+$/, "")}/rest/v1`;
  const key = env.SUPABASE_SERVICE_ROLE_KEY;

  async function request(method, table, { query = {}, body, prefer, head = false } = {}) {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) {
      if (v === undefined || v === null) continue;
      params.set(k, String(v));
    }
    const url = `${base}/${table}${params.toString() ? "?" + params.toString() : ""}`;
    const headers = {
      apikey: key,
      Authorization: `Bearer ${key}`,
      "Content-Type": "application/json",
    };
    if (prefer) headers.Prefer = prefer;
    const res = await fetch(url, {
      method: head ? "HEAD" : method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = text;
      }
    }
    const range = res.headers.get("content-range");
    const total = range ? Number(range.split("/")[1]) : null;
    if (!res.ok) {
      throw new Error(`Supabase ${method} ${table}: ${res.status} ${String(text).slice(0, 300)}`);
    }
    return { data, total };
  }

  return {
    // Return all matching rows (array).
    async all(table, columns = "*", { filters = {}, order, limit } = {}) {
      const query = { select: columns, ...filters };
      if (order) query.order = order;
      if (limit !== undefined) query.limit = limit;
      const { data } = await request("GET", table, { query });
      return Array.isArray(data) ? data : data ? [data] : [];
    },
    // Return the first matching row or null.
    async one(table, columns = "*", { filters = {}, order } = {}) {
      const rows = await this.all(table, columns, { filters, order, limit: 1 });
      return rows[0] ?? null;
    },
    async insert(table, row) {
      const { data } = await request("POST", table, {
        body: row,
        prefer: "return=representation",
      });
      return Array.isArray(data) ? data[0] ?? null : data;
    },
    async update(table, patch, filters = {}) {
      await request("PATCH", table, {
        query: filters,
        body: patch,
        prefer: "return=minimal",
      });
    },
    async remove(table, filters = {}) {
      await request("DELETE", table, { query: filters, prefer: "return=minimal" });
    },
    async upsert(table, row, { onConflict } = {}) {
      const prefer = "resolution=merge-duplicates,return=representation";
      const query = onConflict ? { on_conflict: onConflict } : {};
      const { data } = await request("POST", table, { query, body: row, prefer });
      return Array.isArray(data) ? data[0] ?? null : data;
    },
    async count(table, filters = {}) {
      const { total } = await request("HEAD", table, {
        query: { select: "*", ...filters },
        prefer: "count=exact",
        head: true,
      });
      return total ?? 0;
    },
    // Helper to build an eq filter value. Values are left unencoded here;
    // URLSearchParams in request() handles encoding, so pre-encoding would
    // double-encode characters such as '@' in email addresses.
    eq(value) {
      return `eq.${value}`;
    },
  };
}
