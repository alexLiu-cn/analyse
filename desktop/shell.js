const send=(op,body={})=>window.webkit.messageHandlers.host.postMessage({op,...body});
const pending=[];
let session=null;
function queryBackend(request){
  return new Promise(resolve=>{pending.push(resolve);send("query",{request})});
}
function errorMessage(message){
  $("problem").querySelector("span").textContent=message;
  $("problem").hidden=false;
}
function start(name){
  while(pending.length)pending.shift()({error:"已取消"});
  $("busy").hidden=false;$("target").textContent=name;$("phase").textContent="正在读取 Mach-O 文件…";
  $("problem").hidden=true;$("drag").hidden=true;
  $("welcome").hidden=false;session=null;document.onkeydown=null;
  for(const id of ["code","list","refs"])$(id).replaceChildren();
}
function receive(text){
  // 从标准输出按行读取消息，所有目标文件内容都作为数据处理。
  const msg=JSON.parse(text);
  if(msg.progress){$("phase").textContent=msg.progress;return}
  if(pending.length){pending.shift()(msg);return}
  if(msg.error){$("busy").hidden=true;errorMessage(msg.error);return}
  if(msg.data){
    const data=msg.data;
    $("slice").replaceChildren(...data.architectures.map(a=>new Option(a,a)));
    $("slice").value=data.arch;$("slice").disabled=data.architectures.length===1;
    $("search").value="";
    $("back").disabled=true;
    mount(data);
  }
}
window.desktopReady=(data,fn,refs)=>{
  session={data,fn,refs};
  $("welcome").hidden=$("busy").hidden=true;
  $("name").title=fn.name;
  $("export").textContent=data.indexed?"导出函数…":"导出报告…";
  if(data.indexed&&!$("status").textContent.startsWith("按需加载"))
    $("status").textContent="按需加载  ·  "+$("status").textContent;
};
function saveReport(){
  if(!session)return;
  const {data,fn,refs}=session;
  // 大文件导出当前函数，防止导出动作将全部指令装入内存。
  let report=data;
  if(data.indexed){
    report={...data,indexed:false,functions:[fn],entry:fn.address,references:refs,
      warnings:"已导出单个函数，仅包含当前函数内的引用。"};
  }
  send("save",{json:JSON.stringify(report)});
}
$("slice").onchange=()=>send("arch",{arch:$("slice").value});
function search(){
  if(session){$("search").focus();$("search").select()}
}
document.addEventListener("keydown",e=>{
  if(e.key==="Escape"&&!$("busy").hidden){e.stopImmediatePropagation();send("cancel")}
},true);
window.desktopError=message=>{
  $("busy").hidden=true;
  errorMessage(message);
};
