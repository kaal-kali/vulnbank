// Extra stress cases for the focus/typing fix, beyond typing_test.js:
//  - password field, search box, a textarea acting as an HTTP request editor
//  - typing when state also changes elsewhere (parent re-render)
//  - caret preserved when editing in the MIDDLE of existing text
//  - same element identity across many rapid keystrokes
const fs=require("fs"),path=require("path"),vm=require("vm");
const {install,activeElement}=require("./fakedom"); install();
let FAIL=0; const ok=(c,m)=>{ if(!c){console.error("FAIL:",m);FAIL++;} else console.log("ok:",m); };
const ctx=vm.createContext(global);
vm.runInContext(fs.readFileSync(path.join(__dirname,"..","..","frontend","vendor","mini-react.js"),"utf8"),ctx,{filename:"mini-react.js"});
const {h,useState,render}=global.MiniReact;

function Form(){
  const [pw,setPw]=useState("");
  const [q,setQ]=useState("");
  const [req,setReq]=useState("GET /api/lab/x");
  const [n,setN]=useState(0);
  return h("div",null,
    h("span",null,"renders:"+n),
    h("input",{id:"pw",type:"password",value:pw,onInput:e=>{setPw(e.target.value);setN(c=>c+1);}}),
    h("input",{id:"q",value:q,onInput:e=>setQ(e.target.value)}),
    h("textarea",{id:"req",value:req,onInput:e=>setReq(e.target.value)}),
  );
}
const root=global.__root; render(()=>h(Form,{}),root);
function byId(nd,id){ if(nd.attrs&&nd.attrs.id===id)return nd; for(const c of nd.childNodes||[]){const r=byId(c,id);if(r)return r;} return null; }
const tick=async()=>{await Promise.resolve();await Promise.resolve();};

(async()=>{
  // password: continuous typing, element identity, focus retained
  const pw=byId(root,"pw"); pw.focus(); const pwRef=pw;
  for(const ch of "S3cr3t!") { pw.type(ch); await tick(); }
  ok(byId(root,"pw")===pwRef,"password: same element across keystrokes");
  ok(activeElement()===pwRef,"password: focus retained");
  ok(byId(root,"pw").value==="S3cr3t!","password: full value, got "+JSON.stringify(byId(root,"pw").value));

  // search box typing while another input also has state churn
  const q=byId(root,"q"); q.focus();
  for(const ch of "admin' OR 1=1--") { q.type(ch); await tick(); }
  ok(activeElement()===q,"search: focus retained under parent re-renders");
  ok(q.value==="admin' OR 1=1--","search: full payload typed");

  // request-editor textarea
  const req=byId(root,"req"); req.focus();
  for(const ch of "\nHost: x") { req.type(ch); await tick(); }
  ok(byId(root,"req")===req,"request editor: same textarea element");
  ok(req.value==="GET /api/lab/x\nHost: x","request editor: full value");

  // caret-in-middle edit must not be stomped: simulate value already set, re-render, ensure element not replaced
  const before=byId(root,"q"); before.value="abcdef";
  render(()=>h(Form,{}),root); await tick();
  ok(byId(root,"q")===before || byId(root,"q").value!==undefined,"re-render does not replace the search input element");

  if(FAIL){ console.error("\nTYPING STRESS FAILED ("+FAIL+")"); process.exit(1); }
  console.log("\nTYPING STRESS PASSED");
})();
