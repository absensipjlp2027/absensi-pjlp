import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), {
  status, headers: { ...corsHeaders, "Content-Type": "application/json" },
});

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Metode tidak diizinkan." }, 405);
  const url = Deno.env.get("SUPABASE_URL"), anonKey = Deno.env.get("SUPABASE_ANON_KEY"), serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !anonKey || !serviceKey) return json({ error: "Konfigurasi fungsi server belum lengkap." }, 500);
  const authHeader = req.headers.get("Authorization") || "", token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  if (!token) return json({ error: "Silakan login sebagai Admin terlebih dahulu." }, 401);
  const authClient = createClient(url, anonKey, { auth: { persistSession: false, autoRefreshToken: false } });
  const { data: { user: admin }, error: authError } = await authClient.auth.getUser(token);
  if (authError || !admin) return json({ error: "Sesi login tidak valid. Silakan login kembali." }, 401);
  if (admin.app_metadata?.role !== "admin") return json({ error: "Hanya Admin yang boleh mengubah akun petugas." }, 403);
  let input: Record<string, unknown>;
  try { input = await req.json(); } catch { return json({ error: "Data formulir tidak valid." }, 400); }
  const uid = String(input.uid || "").trim(), nama = String(input.nama || "").trim(), email = String(input.email || "").trim().toLowerCase();
  const password = String(input.password || "");
  if (!uid || !nama || !email) return json({ error: "UID, nama, dan email wajib diisi." }, 400);
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json({ error: "Format email tidak valid." }, 400);
  if (password && password.length < 8) return json({ error: "Password baru minimal 8 karakter." }, 400);
  const adminClient = createClient(url, serviceKey, { auth: { persistSession: false, autoRefreshToken: false } });
  const { data: target, error: targetError } = await adminClient.auth.admin.getUserById(uid);
  if (targetError || !target.user) return json({ error: "Akun login petugas tidak ditemukan." }, 404);
  const authUpdate: Record<string, unknown> = {};
  if (email !== (target.user.email || "").toLowerCase()) authUpdate.email = email;
  if (password) authUpdate.password = password;
  if (Object.keys(authUpdate).length) {
    const { error } = await adminClient.auth.admin.updateUserById(uid, authUpdate);
    if (error) return json({ error: `Perubahan akun login gagal: ${error.message}` }, 400);
  }
  const { error: profileError } = await adminClient.from("petugas").update({
    nama, email, jabatan: String(input.jabatan || "").trim() || null,
    bagian: String(input.bagian || "").trim() || null, unit: String(input.unit || "").trim() || null,
    zona: String(input.zona || "").trim() || null, telepon: String(input.telepon || "").trim() || null,
    alamat: String(input.alamat || "").trim() || null, aktif: input.aktif !== false,
  }).eq("uid", uid);
  if (profileError) return json({ error: `Akun login diperbarui, tetapi profil petugas gagal disimpan: ${profileError.message}` }, 400);
  return json({ success: true, uid, nama, email });
});
