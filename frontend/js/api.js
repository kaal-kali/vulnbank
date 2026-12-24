/*
 * Thin API client. Uses fetch() with credentials:"include" so the vulnerable
 * session cookie rides along automatically (as a real banking SPA would).
 * Stores the JWT in localStorage -- a realistic but deliberately insecure
 * choice (XSS-readable token storage), matching the A04/A07 vulnerabilities.
 */
window.Api = (() => {
  const BASE = "";

  function token() {
    return localStorage.getItem("vb_token") || "";
  }
  function setToken(t) {
    if (t) localStorage.setItem("vb_token", t);
    else localStorage.removeItem("vb_token");
  }
  function setUser(u) {
    localStorage.setItem("vb_user", JSON.stringify(u || null));
  }
  function user() {
    try { return JSON.parse(localStorage.getItem("vb_user") || "null"); } catch (e) { return null; }
  }

  async function request(method, path, body, opts) {
    opts = opts || {};
    const headers = Object.assign({}, opts.headers || {});
    if (body !== undefined && !opts.raw) headers["Content-Type"] = "application/json";
    if (token()) headers["Authorization"] = "Bearer " + token();
    const res = await fetch(BASE + path, {
      method,
      headers,
      credentials: "include",
      body: body === undefined ? undefined : (opts.raw ? body : JSON.stringify(body)),
    });
    const text = await res.text();
    let data;
    try { data = JSON.parse(text); } catch (e) { data = text; }
    if (!res.ok) {
      const err = new Error((data && data.error) || res.statusText);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  return {
    get: (p, opts) => request("GET", p, undefined, opts),
    post: (p, b, opts) => request("POST", p, b, opts),
    put: (p, b, opts) => request("PUT", p, b, opts),
    del: (p, opts) => request("DELETE", p, undefined, opts),
    token, setToken, setUser, user,
  };
})();
