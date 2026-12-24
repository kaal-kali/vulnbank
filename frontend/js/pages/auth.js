
function LoginPage() {
  const [email, setEmail] = useState("alice@vulnbank.test");
  const [password, setPassword] = useState("alice123");
  const [remember, setRemember] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault();
    setBusy(true); setError("");
    try {
      const res = await Api.post("/api/auth/login", { email, password, remember });
      Api.setToken(res.token);
      Api.setUser(res.user);
      navigate("/dashboard");
    } catch (err) {
      // VULN surface at the UI layer: the raw backend error (account enumeration wording) is shown as-is
      setError((err.data && err.data.error) || err.message);
    } finally { setBusy(false); }
  }

  return h("div", { className: "auth-shell" },
    h("div", { className: "auth-card" },
      h("div", { className: "brand" }, h("span", { className: "brand-mark" }, "VB"), h("span", null, "VulnBank")),
      h("p", { className: "muted" }, "OWASP Top 10:2025 Security Testing Lab"),
      h("form", { onSubmit: submit },
        h("label", null, "Email"),
        h("input", { value: email, onInput: (e) => setEmail(e.target.value), autocomplete: "username" }),
        h("label", null, "Password"),
        h("input", { type: "password", value: password, onInput: (e) => setPassword(e.target.value), autocomplete: "current-password" }),
        h("label", { className: "checkbox-row" },
          h("input", { type: "checkbox", checked: remember, onChange: (e) => setRemember(e.target.checked) }),
          h("span", null, "Remember me on this device")),
        error && h("div", { className: "alert error" }, error),
        h("button", { className: "btn primary full", disabled: busy }, busy ? "Signing in..." : "Sign in"),
      ),
      h("div", { className: "auth-links" },
        h("a", { href: "#/forgot" }, "Forgot password?"),
        h("a", { href: "#/register" }, "Create an account"),
      ),
      h("div", { className: "demo-creds" },
        h("b", null, "Demo accounts (fictional):"),
        h("ul", null,
          h("li", null, "admin@vulnbank.test / admin123 (Administrator)"),
          h("li", null, "maria@vulnbank.test / manager123 (Manager)"),
          h("li", null, "sam@vulnbank.test / support123 (Support Agent)"),
          h("li", null, "priya@vulnbank.test / premium123 (Premium User)"),
          h("li", null, "alice@vulnbank.test / alice123, bob@vulnbank.test / bob123 (Normal Users)"),
          h("li", null, "test@vulnbank.test / test (default test credentials)"),
        )),
    ),
  );
}

function RegisterPage() {
  const [form, setForm] = useState({ email: "", password: "", full_name: "" });
  const [msg, setMsg] = useState(""); const [error, setError] = useState("");
  async function submit(e) {
    e.preventDefault();
    setError(""); setMsg("");
    try {
      const res = await Api.post("/api/auth/register", form);
      setMsg(`Account created (id ${res.id}). ${res.message} You can now sign in.`);
    } catch (err) { setError((err.data && err.data.error) || err.message); }
  }
  return h("div", { className: "auth-shell" },
    h("div", { className: "auth-card" },
      h("div", { className: "brand" }, h("span", { className: "brand-mark" }, "VB"), h("span", null, "VulnBank")),
      h("h2", null, "Create account"),
      h("form", { onSubmit: submit },
        h("label", null, "Full name"),
        h("input", { value: form.full_name, onInput: (e) => setForm({ ...form, full_name: e.target.value }) }),
        h("label", null, "Email"),
        h("input", { value: form.email, onInput: (e) => setForm({ ...form, email: e.target.value }) }),
        h("label", null, "Password"),
        h("input", { type: "password", value: form.password, onInput: (e) => setForm({ ...form, password: e.target.value }) }),
        h("p", { className: "hint" }, "No password strength policy is enforced (lab)."),
        error && h("div", { className: "alert error" }, error),
        msg && h("div", { className: "alert success" }, msg),
        h("button", { className: "btn primary full" }, "Register"),
      ),
      h("a", { href: "#/login" }, "Back to sign in"),
    ),
  );
}

function ForgotPage() {
  const [email, setEmail] = useState(""); const [token, setTok] = useState("");
  const [sentToken, setSentToken] = useState(""); const [newPw, setNewPw] = useState("");
  const [msg, setMsg] = useState(""); const [error, setError] = useState("");

  async function requestToken(e) {
    e.preventDefault(); setError(""); setMsg("");
    try {
      const res = await Api.post("/api/auth/forgot", { email });
      setSentToken(res.reset_token); // VULN surface: token is shown directly instead of only via e-mail
      setMsg("Reset token generated (shown here for the lab instead of emailed).");
    } catch (err) { setError((err.data && err.data.error) || err.message); }
  }
  async function doReset(e) {
    e.preventDefault(); setError(""); setMsg("");
    try {
      await Api.post("/api/auth/reset", { email, token, new_password: newPw });
      setMsg("Password updated. You can sign in now.");
    } catch (err) { setError((err.data && err.data.error) || err.message); }
  }
  return h("div", { className: "auth-shell" },
    h("div", { className: "auth-card" },
      h("h2", null, "Forgot password"),
      h("form", { onSubmit: requestToken },
        h("label", null, "Email"),
        h("input", { value: email, onInput: (e) => setEmail(e.target.value) }),
        h("button", { className: "btn secondary full" }, "Send reset token"),
      ),
      sentToken && h("div", { className: "alert info" }, "Dev token: ", h("code", null, sentToken)),
      h("hr"),
      h("form", { onSubmit: doReset },
        h("label", null, "Reset token"),
        h("input", { value: token, onInput: (e) => setTok(e.target.value) }),
        h("label", null, "New password"),
        h("input", { type: "password", value: newPw, onInput: (e) => setNewPw(e.target.value) }),
        h("button", { className: "btn primary full" }, "Reset password"),
      ),
      error && h("div", { className: "alert error" }, error),
      msg && h("div", { className: "alert success" }, msg),
      h("a", { href: "#/login" }, "Back to sign in"),
    ),
  );
}
