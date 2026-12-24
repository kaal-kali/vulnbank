/*
 * VulnBank Academy - labs-only application shell.
 *
 * This build is the hands-on penetration-testing lab ONLY. The former banking
 * UI and the OWASP reference "website" have been removed; the app lands directly
 * on the challenge catalogue. All vulnerable functionality the labs exploit
 * still lives in the backend under /api/lab/... and is reached by the labs
 * (and by Burp/Postman/curl).
 *
 * Routes (hash):
 *   #/                 challenge catalogue
 *   #/lab/<id>         a single hands-on lab workspace
 *   #/instructor       instructor dashboard (key-gated)
 */

function App() {
  const route = useHashRoute();
  const segs = route.split("/").filter(Boolean);

  let page, active = "home";
  if (segs[0] === "instructor") { page = h(InstructorDashboard, {}); active = "instructor"; }
  else if (segs[0] === "lab" && segs[1]) { page = h(ChallengeWorkspace, { id: segs[1] }); active = "home"; }
  else { page = h(AcademyHome, {}); active = "home"; }

  return h("div", { className: "app-shell academy-shell" },
    h(LabsSidebar, { active }),
    h("div", { className: "main-area" }, h("main", { className: "content" }, page)));
}

render(() => h(App, {}), document.getElementById("root"));
