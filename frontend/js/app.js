

const NAV = [
  { path: "/dashboard", label: "Dashboard", icon: "\u2302" },
  { path: "/accounts", label: "Accounts", icon: "\u25A4" },
  { path: "/transfers", label: "Transfers", icon: "\u21C4" },
  { path: "/transactions", label: "Transactions", icon: "\u2630" },
  { path: "/beneficiaries", label: "Beneficiaries", icon: "\u2731" },
  { path: "/loans", label: "Loans", icon: "\u2696" },
  { path: "/documents", label: "Documents", icon: "\u2318" },
  { path: "/support", label: "Support", icon: "\u2605" },
  { path: "/profile", label: "Profile", icon: "\u25CE" },
  { path: "/admin", label: "Admin Dashboard", icon: "\u2699", role: true },
  { path: "/crypto-lab", label: "Crypto Lab", icon: "\u26D3" },
  { path: "/injection-lab", label: "Injection Lab", icon: "\u2623" },
  { path: "/supply-chain", label: "Supply Chain", icon: "\u2699" },
  { path: "/api-docs", label: "API Docs", icon: "\u2261" },
  { path: "/vulnerabilities", label: "Vulnerability Index", icon: "\u26A0" },
  { path: "/owasp", label: "OWASP Top 10 Portal", icon: "\u2691" },
  { path: "/academy", label: "Hands-On Labs (Academy)", icon: "\u2694" },
];

function Sidebar(props) {
  return h("nav", { className: "sidebar" },
    h("div", { className: "brand" }, h("span", { className: "brand-mark" }, "VB"), h("span", null, "VulnBank")),
    h("div", { className: "sidebar-links" },
      NAV.map((item) => h("a", {
        key: item.path, href: "#" + item.path,
        className: "sidebar-link" + (props.route === item.path ? " active" : ""),
      }, h("span", { className: "nav-icon" }, item.icon), item.label))),
    h("div", { className: "sidebar-footer" },
      h("div", { className: "lab-badge" }, "INTENTIONALLY VULNERABLE LAB"),
    ),
  );
}

function Topbar(props) {
  const user = Api.user();
  function logout() {
    Api.post("/api/auth/logout", {}).finally(() => {
      Api.setToken(""); Api.setUser(null); navigate("/login");
    });
  }
  return h("header", { className: "topbar" },
    h("div", { className: "topbar-title" }, props.title || ""),
    h("div", { className: "topbar-user" },
      user && h("span", null, `${user.full_name} (${user.role})`),
      h("button", { className: "btn small secondary", onClick: logout }, "Logout")),
  );
}

function parseRoute(route) {
  const segs = route.split("/").filter(Boolean);
  return segs;
}

function App() {
  const route = useHashRoute();
  const segs = parseRoute(route);
  const authed = !!Api.token();

  // OWASP Top 10 portal: its own layout + persistent category sidebar. Browsable
  // without the banking-app login gate; the Launch Lab runner authenticates
  // programmatically when a lab needs a session.
  if (segs[0] === "owasp") {
    let owaspPage, active = "home";
    if (segs[1] && segs[2]) { owaspPage = h(OwaspDetailPage, { cat: segs[1], vuln: segs[2] }); active = segs[1]; }
    else if (segs[1]) { owaspPage = h(OwaspCategoryPage, { slug: segs[1] }); active = segs[1]; }
    else { owaspPage = h(OwaspDashboard, {}); active = "home"; }
    return h("div", { className: "app-shell owasp-shell" },
      h(OwaspSidebar, { active }),
      h("div", { className: "main-area" }, h("main", { className: "content" }, owaspPage)));
  }

  // A lab workspace opened from a category page. Keeps the OWASP sidebar so the
  // category list never disappears while a lab is open (requirement Part 2).
  if (segs[0] === "lab" && segs[1]) {
    return h("div", { className: "app-shell owasp-shell" },
      h(OwaspSidebar, { active: "home" }),
      h("div", { className: "main-area" }, h("main", { className: "content" }, h(ChallengeWorkspace, { id: segs[1] }))));
  }

  // VulnBank Academy: hands-on challenge catalogue + instructor dashboard.
  if (segs[0] === "academy") {
    let page, active = "academy";
    if (segs[1] === "instructor") { page = h(InstructorDashboard, {}); active = "instructor"; }
    else if (segs[1]) { page = h(ChallengeWorkspace, { id: segs[1] }); }
    else { page = h(AcademyHome, {}); }
    return h("div", { className: "app-shell owasp-shell" },
      h(OwaspSidebar, { active }),
      h("div", { className: "main-area" }, h("main", { className: "content" }, page)));
  }

  if (!authed && !["login", "register", "forgot"].includes(segs[0])) {
    navigate("/login");
  }

  if (segs[0] === "login") return h(LoginPage, {});
  if (segs[0] === "register") return h(RegisterPage, {});
  if (segs[0] === "forgot") return h(ForgotPage, {});
  if (!authed) return h(LoginPage, {});

  let page, title = "VulnBank";
  if (segs[0] === undefined || segs[0] === "dashboard") { page = h(DashboardPage, {}); title = "Dashboard"; }
  else if (segs[0] === "accounts") { page = h(AccountsPage, {}); title = "Account Management"; }
  else if (segs[0] === "transfers") { page = h(TransfersPage, {}); title = "Fund Transfers"; }
  else if (segs[0] === "transactions" && segs[1]) { page = h(TransactionDetailPage, { id: segs[1] }); title = "Transaction detail"; }
  else if (segs[0] === "transactions") { page = h(TransactionsPage, {}); title = "Transaction History"; }
  else if (segs[0] === "beneficiaries") { page = h(BeneficiariesPage, {}); title = "Beneficiaries"; }
  else if (segs[0] === "loans") { page = h(LoansPage, {}); title = "Loans"; }
  else if (segs[0] === "documents") { page = h(DocumentsPage, {}); title = "Documents"; }
  else if (segs[0] === "support" && segs[1]) { page = h(TicketDetailPage, { id: segs[1] }); title = "Ticket"; }
  else if (segs[0] === "support") { page = h(SupportPage, {}); title = "Support"; }
  else if (segs[0] === "profile") { page = h(ProfilePage, {}); title = "Profile"; }
  else if (segs[0] === "admin") { page = h(AdminPage, {}); title = "Admin"; }
  else if (segs[0] === "crypto-lab") { page = h(CryptoLabPage, {}); title = "Crypto Lab"; }
  else if (segs[0] === "injection-lab") { page = h(InjectionLabPage, {}); title = "Injection Lab"; }
  else if (segs[0] === "supply-chain") { page = h(SupplyChainPage, {}); title = "Supply Chain"; }
  else if (segs[0] === "api-docs") { page = h(ApiDocsPage, {}); title = "API Docs"; }
  else if (segs[0] === "vulnerabilities") { page = h(VulnIndexPage, {}); title = "Vulnerability Index"; }
  else { page = h(DashboardPage, {}); title = "Dashboard"; }

  return h("div", { className: "app-shell" },
    h(Sidebar, { route: "/" + segs[0] }),
    h("div", { className: "main-area" }, h(Topbar, { title }), h("main", { className: "content" }, page)));
}

// Single persistent root. The App component uses useHashRoute() internally, so
// route changes trigger an in-place re-render (patch) rather than a full rebuild.
render(() => h(App, {}), document.getElementById("root"));
