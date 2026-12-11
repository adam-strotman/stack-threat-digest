export async function onRequestPost(context) {
  try {
    const body = await context.request.json();
    const email = String(body?.email || "").trim().toLowerCase();
    const frequency = body?.frequency === "weekly" ? "weekly" : "daily";
    const stack = Array.isArray(body?.stack)
      ? body.stack.map((s) => String(s).trim()).filter(Boolean).slice(0, 25)
      : [];

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || email.length > 254) {
      return Response.json({ error: "Please enter a valid email address." }, { status: 400 });
    }

    if (!context.env.SUBSCRIBERS_KV) {
      return Response.json(
        { error: "Email storage (SUBSCRIBERS_KV) is not bound in Cloudflare Pages yet." },
        { status: 503 }
      );
    }

    await context.env.SUBSCRIBERS_KV.put(
      `sub:${email}`,
      JSON.stringify({ email, frequency, stack, updatedAt: new Date().toISOString() })
    );

    return Response.json({
      ok: true,
      message: `Saved! ${email} will receive ${frequency} alerts for ${stack.length ? stack.join(", ") : "all CISA KEV updates"}.`
    });
  } catch {
    return Response.json({ error: "Invalid request payload." }, { status: 400 });
  }
}
