
function ProfilePage() {
  const [profile, setProfile] = useState(null);
  const [sensitive, setSensitive] = useState(null);
  const [pw, setPw] = useState("");
  const [msg, setMsg] = useState(""); const [error, setError] = useState("");

  async function load() {
    setProfile(await Api.get("/api/profile"));
    try { setSensitive(await Api.get("/api/profile/sensitive")); } catch (e) {}
  }
  useEffect(() => { load(); }, []);

  async function save(e) {
    e.preventDefault(); setError(""); setMsg("");
    try {
      await Api.put("/api/users/" + profile.id, { full_name: profile.full_name, phone: profile.phone, address: profile.address });
      setMsg("Profile updated.");
    } catch (err) { setError(err.message); }
  }
  async function changePassword(e) {
    e.preventDefault(); setError(""); setMsg("");
    try { await Api.put("/api/profile/password", { new_password: pw }); setMsg("Password changed."); setPw(""); }
    catch (err) { setError(err.message); }
  }

  if (!profile) return h("div", null, "Loading...");
  return h("div", null,
    h("h1", { className: "page-title" }, "Profile Management"),
    error && h("div", { className: "alert error" }, error),
    msg && h("div", { className: "alert success" }, msg),
    h("div", { className: "panel narrow" },
      h("h3", null, "Personal details"),
      h("form", { onSubmit: save },
        h("label", null, "Full name"),
        h("input", { value: profile.full_name || "", onInput: (e) => setProfile({ ...profile, full_name: e.target.value }) }),
        h("label", null, "Phone"),
        h("input", { value: profile.phone || "", onInput: (e) => setProfile({ ...profile, phone: e.target.value }) }),
        h("label", null, "Address"),
        h("input", { value: profile.address || "", onInput: (e) => setProfile({ ...profile, address: e.target.value }) }),
        h("p", { className: "hint" }, `Editing user id=${profile.id}. Try PUT /api/users/{other_id} directly with devtools/Burp.`),
        h("button", { className: "btn primary" }, "Save"))),
    h("div", { className: "panel narrow" },
      h("h3", null, "Change password"),
      h("form", { onSubmit: changePassword },
        h("input", { type: "password", value: pw, onInput: (e) => setPw(e.target.value), placeholder: "New password" }),
        h("p", { className: "hint" }, "No current-password confirmation is required."),
        h("button", { className: "btn secondary" }, "Change password"))),
    sensitive && h("div", { className: "panel narrow" },
      h("h3", null, "Sensitive profile data (plaintext)"),
      h("pre", { className: "code-block" }, JSON.stringify(sensitive, null, 2))),
  );
}
