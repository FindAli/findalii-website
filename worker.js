
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname.startsWith("/api/")) {
      return new Response("API not configured yet.", {
        status: 503
      });
    }

    return env.ASSETS.fetch(request);
  }
};
