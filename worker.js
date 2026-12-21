const CONTENT_KEYS = [
  "hero_eyebrow",
  "hero_title",
  "hero_description",
  "intro_title",
  "intro_description",
  "about_title",
  "about_description",
  "book_title",
  "book_description",
  "contact_title",
  "contact_email",
  "instagram_url",
  "youtube_url"
];

const MAX_IMAGE_SIZE = 8 * 1024 * 1024;
const SESSION_DURATION = 7 * 24 * 60 * 60;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8"
    }
  });
}

async function sha256(value) {
  const bytes = new TextEncoder().encode(value);
  const hash = await crypto.subtle.digest("SHA-256", bytes);

  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function randomToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));

  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function safeEqual(a, b) {
  const x = new TextEncoder().encode(a);
  const y = new TextEncoder().encode(b);

  let difference = x.length ^ y.length;
  const length = Math.max(x.length, y.length);

  for (let i = 0; i < length; i++) {
    difference |= (x[i] || 0) ^ (y[i] || 0);
  }

  return difference === 0;
}

async function authenticate(request, env) {
  const authorization =
    request.headers.get("Authorization") || "";

  if (!authorization.startsWith("Bearer ")) {
    return false;
  }

  const token = authorization.slice(7);

  if (!/^[a-f0-9]{64}$/i.test(token)) {
    return false;
  }

  const tokenHash = await sha256(token);
  const now = Math.floor(Date.now() / 1000);

  const session = await env.DB.prepare(
    "SELECT email FROM admin_sessions WHERE token_hash = ? AND expires_at > ?"
  ).bind(tokenHash, now).first();

  return session || false;
}

async function handleLogin(request, env) {
  if (request.method !== "POST") {
    return json({ error: "Method not allowed" }, 405);
  }

  if (!env.ADMIN_PASSWORD) {
    return json({
      error: "Admin password is not configured"
    }, 500);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return json({ error: "Invalid request" }, 400);
  }

  if (
    typeof body.password !== "string" ||
    !safeEqual(body.password, env.ADMIN_PASSWORD)
  ) {
    return json({ error: "Incorrect password" }, 401);
  }

  const token = randomToken();
  const tokenHash = await sha256(token);
  const now = Math.floor(Date.now() / 1000);
  const expires = now + SESSION_DURATION;

  await env.DB.prepare(
    "INSERT INTO admin_sessions (token_hash, email, expires_at) VALUES (?, ?, ?)"
  ).bind(
    tokenHash,
    "hello@findalii.online",
    expires
  ).run();

  return json({
    token,
    expiresAt: expires
  });
}

async function handleContent(request, env) {
  if (request.method === "GET") {
    const result = await env.DB.prepare(
      "SELECT content_key, content_value FROM site_content"
    ).all();

    const content = {};

    for (const item of result.results || []) {
      content[item.content_key] = item.content_value;
    }

    return json({ content });
  }

  if (request.method === "POST") {
    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Invalid request" }, 400);
    }

    if (
      !body.content ||
      typeof body.content !== "object" ||
      Array.isArray(body.content)
    ) {
      return json({ error: "Invalid content" }, 400);
    }

    const updates = Object.entries(body.content)
      .filter(([key, value]) =>
        CONTENT_KEYS.includes(key) &&
        typeof value === "string" &&
        value.length <= 10000
      );

    for (const [key, value] of updates) {
      await env.DB.prepare(`
        INSERT INTO site_content
        (content_key, content_value, updated_at)
        VALUES (?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(content_key) DO UPDATE SET
          content_value = excluded.content_value,
          updated_at = CURRENT_TIMESTAMP
      `).bind(key, value).run();
    }

    return json({
      success: true,
      saved: updates.length
    });
  }

  return json({ error: "Method not allowed" }, 405);
}

async function handleMedia(request, env) {
  if (request.method !== "POST") {
    return json({ error: "Method not allowed" }, 405);
  }

  const form = await request.formData();
  const file = form.get("file");
  const altText = form.get("alt_text");

  if (!file || typeof file.arrayBuffer !== "function") {
    return json({ error: "Choose an image first" }, 400);
  }

  const allowedTypes = {
    "image/jpeg": "jpg",
    "image/png": "png",
    "image/webp": "webp",
    "image/gif": "gif"
  };

  const extension = allowedTypes[file.type];

  if (!extension) {
    return json({
      error: "Only JPG, PNG, WebP and GIF images are allowed"
    }, 415);
  }

  if (file.size > MAX_IMAGE_SIZE) {
    return json({
      error: "Image must be smaller than 8 MB"
    }, 413);
  }

  const id = crypto.randomUUID();
  const key = `uploads/${id}.${extension}`;

  await env.MEDIA.put(
    key,
    await file.arrayBuffer(),
    {
      httpMetadata: {
        contentType: file.type
      }
    }
  );

  await env.DB.prepare(`
    INSERT INTO media_assets
    (id, filename, object_key, content_type, file_size, alt_text)
    VALUES (?, ?, ?, ?, ?, ?)
  `).bind(
    id,
    file.name || `image.${extension}`,
    key,
    file.type,
    file.size,
    typeof altText === "string"
      ? altText.slice(0, 500)
      : ""
  ).run();

  return json({
    success: true,
    id,
    url: `/media/${key}`
  });
}

/* CONTACT AND COLLABORATION EMAIL */

async function handleCollaboration(request, env) {
  if (request.method !== "POST") {
    return json({ error: "Method not allowed" }, 405);
  }

  if (!env.RESEND_API_KEY) {
    return json({
      error: "Email service is not configured"
    }, 500);
  }

  const origin = request.headers.get("Origin");

  if (
    origin &&
    origin !== "https://findalii.online"
  ) {
    return json({ error: "Invalid origin" }, 403);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return json({ error: "Invalid request" }, 400);
  }

  // Hidden honeypot field for basic spam protection.
  if (body.website) {
    return json({ success: true });
  }

  const name = String(body.name || "").trim().slice(0, 120);
  const email = String(body.email || "").trim().slice(0, 254);
  const instagram = String(body.instagram || "").trim().slice(0, 120);
  const company = String(body.company || "").trim().slice(0, 150);
  const type = String(body.type || "").trim().slice(0, 100);
  const message = String(body.message || "").trim().slice(0, 5000);

  if (!name || !email || !type || !message) {
    return json({
      error: "Please complete all required fields."
    }, 400);
  }

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return json({
      error: "Please enter a valid email address."
    }, 400);
  }

  const isGeneralContact = type.startsWith("General contact:");

  const subject = isGeneralContact
    ? `Website contact: ${type.replace("General contact:", "").trim()}`
    : `Collaboration request: ${type}`;

  const emailHeading = isGeneralContact
    ? "NEW WEBSITE CONTACT MESSAGE"
    : "NEW COLLABORATION REQUEST";

  const emailText = [
    emailHeading,
    "",
    `Name: ${name}`,
    `Email: ${email}`,
    `Instagram: ${instagram || "Not provided"}`,
    `Company / Brand: ${company || "Not provided"}`,
    `Enquiry type: ${type}`,
    "",
    "MESSAGE:",
    message,
    "",
    "Sent from: https://findalii.online"
  ].join("\n");

  const emailResponse = await fetch(
    "https://api.resend.com/emails",
    {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${env.RESEND_API_KEY}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        from: "Findalii Website <website@findalii.online>",
        to: ["hello@findalii.online"],
        reply_to: email,
        subject,
        text: emailText
      })
    }
  );

  if (!emailResponse.ok) {
    const errorText = await emailResponse.text();

    console.error(
      "Resend email error:",
      emailResponse.status,
      errorText
    );

    return json({
      error: "Your message could not be sent. Please try again."
    }, 502);
  }

  return json({ success: true });
}

/* PUBLIC MEDIA FILES */

async function serveMedia(request, env, url) {
  if (
    request.method !== "GET" &&
    request.method !== "HEAD"
  ) {
    return json({ error: "Method not allowed" }, 405);
  }

  let key;

  try {
    key = decodeURIComponent(
      url.pathname.slice("/media/".length)
    );
  } catch {
    return json({ error: "Invalid image path" }, 400);
  }

  if (!key.startsWith("uploads/") || key.includes("..")) {
    return json({ error: "Invalid image path" }, 400);
  }

  const object = await env.MEDIA.get(key);

  if (!object) {
    return json({ error: "Image not found" }, 404);
  }

  const headers = new Headers();

  object.writeHttpMetadata(headers);

  headers.set(
    "Cache-Control",
    "public, max-age=31536000, immutable"
  );

  headers.set("X-Content-Type-Options", "nosniff");

  return new Response(
    request.method === "HEAD" ? null : object.body,
    { headers }
  );
}

/* MAIN WORKER */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    try {

      if (url.pathname.startsWith("/media/")) {
        return await serveMedia(request, env, url);
      }

      if (
        url.pathname === "/admin" ||
        url.pathname === "/admin/"
      ) {
        return env.ASSETS.fetch(
          new Request(
            new URL("/admin.html", url),
            request
          )
        );
      }

      if (url.pathname.startsWith("/api/")) {

        if (url.pathname === "/api/login") {
          return await handleLogin(request, env);
        }

        if (url.pathname === "/api/logout") {

          if (request.method !== "POST") {
            return json({
              error: "Method not allowed"
            }, 405);
          }

          const authorization =
            request.headers.get("Authorization") || "";

          if (authorization.startsWith("Bearer ")) {
            const token = authorization.slice(7);

            if (/^[a-f0-9]{64}$/i.test(token)) {
              await env.DB.prepare(
                "DELETE FROM admin_sessions WHERE token_hash = ?"
              ).bind(await sha256(token)).run();
            }
          }

          return json({ success: true });
        }

        if (url.pathname === "/api/collaboration") {
          return await handleCollaboration(request, env);
        }

        if (
          url.pathname === "/api/content" ||
          url.pathname === "/api/media"
        ) {

          const session = await authenticate(request, env);

          if (!session) {
            return json({
              error: "Unauthorized. Please sign in again."
            }, 401);
          }

          if (url.pathname === "/api/content") {
            return await handleContent(request, env);
          }

          return await handleMedia(request, env);
        }

        return json({
          error: "API endpoint not found"
        }, 404);
      }

      return env.ASSETS.fetch(request);

    } catch (error) {

      console.error("Worker error:", error);

      return json({
        error: "Server error. Please try again."
      }, 500);
    }
  }
};
