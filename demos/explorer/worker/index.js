export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/explorer') {
      url.pathname = '/explorer/';
      return Response.redirect(url.toString(), 302);
    }

    let assetPath = url.pathname;
    if (assetPath.startsWith('/explorer/')) {
      assetPath = assetPath.slice('/explorer'.length);
    }
    if (assetPath === '' || assetPath === '/') {
      assetPath = '/index.html';
    }

    const assetUrl = new URL(request.url);
    assetUrl.pathname = assetPath;
    assetUrl.search = '';

    let assetResp = await env.ASSETS.fetch(new Request(assetUrl.toString(), {
      method: request.method,
      headers: request.headers,
    }));

    // SPA fallback for unknown non-file paths
    if (assetResp.status === 404 && !assetPath.includes('.')) {
      const fallbackUrl = new URL(request.url);
      fallbackUrl.pathname = '/index.html';
      fallbackUrl.search = '';
      assetResp = await env.ASSETS.fetch(new Request(fallbackUrl.toString(), {
        method: request.method,
        headers: request.headers,
      }));
    }

    const headers = new Headers(assetResp.headers);
    headers.set('X-Content-Type-Options', 'nosniff');
    headers.set('Referrer-Policy', 'no-referrer');
    headers.set('X-Frame-Options', 'SAMEORIGIN');

    if (assetPath.endsWith('.wasm')) {
      headers.set('Content-Type', 'application/wasm');
      headers.set('Cache-Control', 'public, max-age=31536000, immutable');
    } else if (assetPath.startsWith('/_app/immutable/')) {
      headers.set('Cache-Control', 'public, max-age=31536000, immutable');
    } else if (assetPath.endsWith('.html')) {
      headers.set('Content-Type', 'text/html; charset=utf-8');
      headers.set('Cache-Control', 'public, max-age=0, must-revalidate');
    }

    return new Response(assetResp.body, {
      status: assetResp.status,
      statusText: assetResp.statusText,
      headers,
    });
  },
};
