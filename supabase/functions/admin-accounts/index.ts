// admin-accounts — Supabase Edge Function (Deno / TypeScript)
//
// Admin-only operations that the browser panel cannot do with the publishable key:
//   POST { action: "delete",   user_id }            -> delete the auth user (its profiles row goes with it)
//   POST { action: "password", user_id, password }  -> set a new password on an existing account
//
// Every call must carry a real user JWT, and that user's profiles.role must be 'admin'.
// The service role key lives only in this function's environment (Supabase secrets).

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") ?? "";
const ANON_KEY =
  Deno.env.get("SUPABASE_ANON_KEY") ??
  Deno.env.get("SUPABASE_PUBLISHABLE_KEY") ??
  "";
const SERVICE_KEY =
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ??
  Deno.env.get("SERVICE_ROLE_KEY") ??
  Deno.env.get("SB_SERVICE_ROLE_KEY") ??
  "";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...CORS, "Content-Type": "application/json" },
  });
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);

  if (!SUPABASE_URL || !SERVICE_KEY) {
    return json(
      { error: "server_misconfigured", message: "service role key is not set for this function" },
      500,
    );
  }

  const authz = req.headers.get("Authorization") ?? "";
  const token = authz.toLowerCase().startsWith("bearer ") ? authz.slice(7).trim() : "";
  if (!token) return json({ error: "no_token", message: "مفيش توكن." }, 401);

  // 1) Who is calling? GoTrue validates the JWT signature and expiry.
  const who = await fetch(`${SUPABASE_URL}/auth/v1/user`, {
    headers: { apikey: ANON_KEY, Authorization: `Bearer ${token}` },
  });
  if (!who.ok) return json({ error: "bad_token", message: "الجلسة مش صالحة." }, 401);
  const caller = await who.json().catch(() => null);
  const callerId: string | undefined = caller?.id;
  if (!callerId) return json({ error: "bad_token", message: "الجلسة مش صالحة." }, 401);

  // 2) Is the caller an admin? Read profiles with the service role.
  const prof = await fetch(
    `${SUPABASE_URL}/rest/v1/profiles?select=id,role&id=eq.${encodeURIComponent(callerId)}`,
    { headers: { apikey: SERVICE_KEY, Authorization: `Bearer ${SERVICE_KEY}` } },
  );
  const rows = await prof.json().catch(() => null);
  const role = Array.isArray(rows) && rows[0] ? rows[0].role : null;
  if (role !== "admin") return json({ error: "not_admin", message: "الحساب ده مش مدير." }, 403);

  const body = await req.json().catch(() => ({}));
  const action = String(body?.action ?? "");
  const userId = String(body?.user_id ?? "");
  if (!userId) return json({ error: "missing_user_id", message: "مفيش معرّف حساب." }, 400);

  const adminHeaders = {
    apikey: SERVICE_KEY,
    Authorization: `Bearer ${SERVICE_KEY}`,
    "Content-Type": "application/json",
  };
  const userUrl = `${SUPABASE_URL}/auth/v1/admin/users/${encodeURIComponent(userId)}`;

  if (action === "password") {
    const password = String(body?.password ?? "");
    if (password.length < 8) {
      return json({ error: "weak_password", message: "كلمة المرور 8 حروف على الأقل." }, 400);
    }
    const r = await fetch(userUrl, {
      method: "PUT",
      headers: adminHeaders,
      body: JSON.stringify({ password }),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      return json(
        { error: "update_failed", message: d?.msg || d?.message || "مش قادر أغيّر كلمة المرور." },
        502,
      );
    }
    return json({ ok: true, action: "password", user_id: userId });
  }

  if (action === "delete") {
    if (userId === callerId) {
      return json({ error: "self_delete", message: "مش هينفع تحذف حسابك وأنت داخل بيه." }, 400);
    }
    let r = await fetch(userUrl, { method: "DELETE", headers: adminHeaders });
    if (!r.ok) {
      // profiles may point at auth.users without ON DELETE CASCADE:
      // clear the profile row, then delete the auth user once more.
      const first = await r.json().catch(() => ({}));
      const del = await fetch(
        `${SUPABASE_URL}/rest/v1/profiles?id=eq.${encodeURIComponent(userId)}`,
        { method: "DELETE", headers: adminHeaders },
      );
      if (!del.ok) {
        return json({ error: "delete_failed", message: first?.msg || "مش قادر أحذف الحساب." }, 502);
      }
      r = await fetch(userUrl, { method: "DELETE", headers: adminHeaders });
      if (!r.ok) {
        const e = await r.json().catch(() => ({}));
        return json({ error: "delete_failed", message: e?.msg || "مش قادر أحذف الحساب." }, 502);
      }
    }
    return json({ ok: true, action: "delete", user_id: userId });
  }

  return json({ error: "unknown_action", message: "أكشن غير معروف." }, 400);
});
