// Regression: clicking a lab link must open the lab workspace.
// Simulates a browser navigation (hash change + hashchange/popstate events)
// and asserts the router swaps the page to the ChallengeWorkspace.
const fs=require("fs"),path=require("path"),vm=require("vm");
const {install}=require("./fakedom"); install();
global.fetch=async(u)=>({ok:true,status:200,headers:{get:()=>"",forEach:()=>{}},
  text:async()=>JSON.stringify(u.includes("/api/challenges/")&&!u.endsWith("/api/challenges")
    ? {id:"sqli-auth-bypass",owasp:"A05",title:"SQL Injection - Authentication Bypass",objective:"obj",scenario:"sc",task:"t",target:"/api/lab/x",status:"in_progress",hint_count:3,unlocked_hints:[]}
    : {challenges:[{id:"sqli-auth-bypass",owasp:"A05",title:"SQL Injection - Authentication Bypass",objective:"o",difficulty:"apprentice",status:"not_started"}],categories:["A05"]}),
  json:async()=>({})});
global.btoa=s=>Buffer.from(s,"binary").toString("base64");global.atob=s=>Buffer.from(s,"base64").toString("binary");
global.prompt=()=>null;global.window.open=()=>{};
let FAIL=0;const ok=(c,m)=>{if(!c){console.error("FAIL:",m);FAIL++;}else console.log("ok:",m);};
const ctx=vm.createContext(global);
for(const f of ["vendor/mini-react.js","js/api.js","js/pages/academy.js","js/app.js"])
  vm.runInContext(fs.readFileSync(path.join(__dirname,"..","..","frontend",f),"utf8"),ctx,{filename:f});
function txt(n){if(!n)return"";const k=n.childNodes||[];if(k.length===0&&n.nodeValue!==undefined)return String(n.nodeValue);return k.map(txt).join("");}
function fire(ev){(global.__listeners[ev]||[]).forEach(fn=>fn());}
const tick=async()=>{for(let i=0;i<6;i++)await new Promise(r=>setTimeout(r,20));};
(async()=>{
  await tick();
  ok(txt(global.__root).includes("SQL Injection"),"home catalogue rendered a lab");
  // click a lab: browser sets hash then fires hashchange
  global.location.hash="#/lab/sqli-auth-bypass"; fire("hashchange");
  await tick();
  const t=txt(global.__root);
  ok(t.includes("Submit flag")&&t.includes("Objective"),"lab workspace opened after click (hashchange)");
  // back button: popstate to home
  global.location.hash="#/"; fire("popstate");
  await tick();
  ok(txt(global.__root).includes("SQL Injection")&&!txt(global.__root).includes("Submit flag"),"back navigation returns to catalogue (popstate)");
  if(FAIL){console.error("\nROUTING TEST FAILED");process.exit(1);}
  console.log("\nROUTING TEST PASSED");
})();
